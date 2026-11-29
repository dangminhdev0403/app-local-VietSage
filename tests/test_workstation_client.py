import json
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from workstation_client import WorkstationAgent, WorkstationCredentialStore, _api_tls_context, request_json


class Adapter:
    def protect(self, value): return bytes(byte ^ 0xA5 for byte in value)
    def unprotect(self, value): return bytes(byte ^ 0xA5 for byte in value)


class WorkstationCredentialStoreTests(unittest.TestCase):
    def setUp(self):
        _api_tls_context.cache_clear()
        self.addCleanup(_api_tls_context.cache_clear)

    def test_persists_only_encrypted_token(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "credential.dpapi"
            store = WorkstationCredentialStore(path, Adapter())
            store.save("secret-token")
            self.assertNotIn(b"secret-token", path.read_bytes())
            self.assertEqual(store.load(), "secret-token")

    def test_agent_pairs_polls_command_and_submits_result(self):
        captured = {}

        class Api(BaseHTTPRequestHandler):
            def reply(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path.endswith("/pair"):
                    captured["pair"] = body
                    return self.reply({"token": "workstation-token", "hotelId": "hotel-1"}, 201)
                captured["complete"] = body
                captured["authorization"] = self.headers["Authorization"]
                self.reply({"accepted": True}, 202)

            def do_GET(self):
                captured["pollAuthorization"] = self.headers["Authorization"]
                self.reply({"command": {"scanRequestId": "scan-1", "expiresAt": 999999}})

            def log_message(self, *_args): pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Api)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as root:
                commands = []
                agent = WorkstationAgent(
                    f"http://127.0.0.1:{server.server_port}",
                    WorkstationCredentialStore(Path(root) / "credential.dpapi", Adapter()),
                    commands.append,
                    interval=0.01,
                )
                self.assertEqual(agent.pair("pair-once"), "hotel-1")
                worker = threading.Thread(target=agent.run, daemon=True)
                worker.start()
                for _ in range(100):
                    if commands: break
                    threading.Event().wait(0.01)
                agent.stop()
                worker.join(timeout=2)
                agent.submit("scan-1", {"schemaVersion": 1})
                self.assertEqual(captured["pair"], {"code": "pair-once"})
                self.assertEqual(captured["pollAuthorization"], "Bearer workstation-token")
                self.assertEqual(captured["authorization"], "Bearer workstation-token")
                self.assertEqual(commands[0]["scanRequestId"], "scan-1")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_request_json_normalizes_socket_timeout_for_agent_retry(self):
        with mock.patch("workstation_client._open_api", side_effect=TimeoutError("timed out")):
            with self.assertRaisesRegex(ValueError, "Không kết nối được VietSage") as caught:
                request_json("https://vietsage.example/commands")
        self.assertTrue(caught.exception.is_network_error)

    def test_https_uses_certifi_ca_bundle(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{}'
        context = mock.Mock()
        with mock.patch("workstation_client.certifi.where", return_value="certifi-ca.pem") as where, \
             mock.patch("workstation_client.ssl.create_default_context", return_value=context) as create_context, \
             mock.patch("workstation_client._open_api", return_value=response) as open_url:
            request_json("https://vietsage.example/commands")
        where.assert_called_once_with()
        create_context.assert_called_once_with()
        context.load_verify_locations.assert_any_call(cafile="certifi-ca.pem")
        self.assertIs(open_url.call_args.kwargs["context"], context)

    def test_private_https_uses_trusted_certificates(self):
        import ssl

        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{}'
        with mock.patch("workstation_client._open_api", return_value=response) as open_url:
            for url in ["https://vietsage.localhost:1355/commands", "https://site.ts.net/commands"]:
                request_json(url)
                context = open_url.call_args.kwargs["context"]
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_api_stops_at_redirect_and_does_not_send_another_request(self):
        requests = []

        class Api(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/unexpected")
                self.end_headers()

            def log_message(self, *_args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Api) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with self.assertRaises(ValueError) as caught:
                    request_json(f"http://127.0.0.1:{server.server_port}/commands", token="fixture")
                self.assertEqual(caught.exception.status, 302)
                self.assertEqual(requests, ["/commands"])
            finally:
                server.shutdown()
                thread.join(timeout=2)

    def test_request_identifies_workstation_instead_of_python_urllib(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{}'
        with mock.patch("workstation_client._open_api", return_value=response) as open_url:
            request_json("https://vietsage.example/commands")
        request = open_url.call_args.args[0]
        self.assertEqual(request.get_header("User-agent"), "VietSage-Biometric-Workstation/1.0")

    def test_agent_clears_stale_command_when_cloud_returns_none(self):
        store = mock.Mock()
        store.load.return_value = "token"
        store.is_pending_revocation.return_value = False
        store.is_disabled.return_value = False
        commands = []
        agent = WorkstationAgent("https://vietsage.example", store, commands.append, interval=0)
        responses = iter([{"command": {"scanRequestId": "scan-1"}}, {"command": None}])

        def request(*_args, **_kwargs):
            value = next(responses)
            if value["command"] is None:
                agent.stop()
            return value

        with mock.patch("workstation_client.request_json", side_effect=request):
            agent.run()

        self.assertEqual(commands, [{"scanRequestId": "scan-1"}, None])

    def test_agent_uploads_recognition_without_hotel_id(self):
        store = mock.Mock()
        store.load.return_value = "hotel-scoped-token"
        store.is_pending_revocation.return_value = False
        store.is_disabled.return_value = False
        agent = WorkstationAgent("https://vietsage.example", store, lambda _command: None)
        event = {"providerEventId": "event-1", "deviceId": "sn-1", "deviceUserId": "900000001", "occurredAt": "2026-08-01T10:00:00Z"}
        with mock.patch("workstation_client.request_json", return_value={"accepted": True}) as request:
            agent.upload_recognition(event)
        payload = request.call_args.kwargs["payload"]
        self.assertNotIn("hotelId", payload)
        self.assertEqual(request.call_args.kwargs["token"], "hotel-scoped-token")
        self.assertTrue(request.call_args.args[0].endswith("/api/biometric-workstations/recognitions"))

    def test_agent_drains_event_spool_and_acks_only_after_success(self):
        credentials = mock.Mock()
        credentials.load.return_value = "token"
        credentials.is_pending_revocation.return_value = False
        credentials.is_disabled.return_value = False
        spool = mock.Mock()
        event = {"providerEventId": "event-1", "deviceId": "sn-1", "deviceUserId": "900000001", "occurredAt": "2026-08-01T10:00:00Z"}
        spool.get_pending_events.return_value = [event]
        agent = WorkstationAgent("https://vietsage.example", credentials, lambda _command: None, interval=0, event_store=spool)
        responses = iter([{"command": None}, {"accepted": True}])
        with mock.patch("workstation_client.request_json", side_effect=lambda *_args, **_kwargs: next(responses)):
            original_upload = agent.upload_recognition
            def upload_once(payload):
                result = original_upload(payload)
                agent.stop()
                return result
            agent.upload_recognition = upload_once
            agent.run()
        spool.ack_event_uploaded.assert_called_once_with("event-1")

    def test_agent_uploads_spooled_events_when_command_poll_fails(self):
        credentials = mock.Mock()
        credentials.load.return_value = "token"
        credentials.is_pending_revocation.return_value = False
        credentials.is_disabled.return_value = False
        spool = mock.Mock()
        event = {"providerEventId": "event-1"}
        spool.get_pending_events.return_value = [event]
        agent = WorkstationAgent("https://vietsage.example", credentials, lambda _command: None, interval=0, event_store=spool)

        with mock.patch.object(agent, "poll_command", side_effect=ValueError("poll failed")), \
             mock.patch.object(agent, "upload_recognition", side_effect=lambda _event: agent.stop()):
            agent.run()

        spool.ack_event_uploaded.assert_called_once_with("event-1")


if __name__ == "__main__":
    unittest.main()
