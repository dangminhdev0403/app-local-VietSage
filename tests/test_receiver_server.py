import json
import tempfile
import threading
import unittest
from unittest import mock
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path

from receiver_server import (
    LISTEN_HOST,
    Handler,
    ROOT,
    WorkstationSettingsStore,
    build_intake_payload,
    queue_face_test_enrollment,
)


class ReceiverServerTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)

    def tearDown(self):
        self.connection.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_health_is_local_cccd_only(self):
        self.connection.request("GET", "/api/health")
        response = self.connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(json.loads(response.read()), {"status": "online", "mode": "cccd-only"})

    def test_face_readiness_reports_push_and_tcp_sdk(self):
        import receiver_server
        original_running = receiver_server.PUSH_SERVER._is_running
        original_probe = receiver_server.probe_tcp
        original_store = receiver_server.PUSH_STORE
        original_settings = receiver_server.FACE_SETTINGS
        try:
            with tempfile.TemporaryDirectory() as root:
                receiver_server.PUSH_STORE = __import__("security_push_store").SecurityPushStore(":memory:")
                receiver_server.FACE_SETTINGS = __import__("face_device_settings").FaceDeviceSettingsStore(Path(root) / "face_devices.json")
                receiver_server.PUSH_SERVER._is_running = True
                receiver_server.probe_tcp = lambda ip, port: True
                receiver_server.PUSH_STORE.record_push_ping("READY-SN")
                receiver_server.FACE_SETTINGS.save_device("READY-SN", "SenseFace", "192.168.55.11", 4370, 18081)
                self.connection.request("GET", "/api/face-readiness")
                response = self.connection.getresponse()
                self.assertEqual(response.status, 200)
                result = json.loads(response.read())
                self.assertTrue(result["ready"])
                self.assertTrue(result["pushListener"])
                self.assertTrue(result["pushActive"])
                self.assertTrue(result["tcpSdk"])
                self.assertEqual(result["deviceId"], "READY-SN")
                receiver_server.PUSH_STORE.close()
        finally:
            receiver_server.PUSH_SERVER._is_running = original_running
            receiver_server.probe_tcp = original_probe
            receiver_server.PUSH_STORE = original_store
            receiver_server.FACE_SETTINGS = original_settings

    def test_receiver_ui_stays_on_loopback(self):
        self.assertEqual(LISTEN_HOST, "127.0.0.1")

    def test_intake_payload_v2_schema_version(self):
        payload = build_intake_payload({
            "scanId": "33333333-3333-4333-8333-333333333333",
            "scannedAt": "2026-07-31T03:00:00.000Z",
            "personName": "Nguyễn Văn A",
            "idCode": "001234567890",
            "dateOfBirth": "01/01/2000",
            "gender": "Nam",
            "nationality": "Việt Nam",
            "race": "Kinh",
            "residencePlace": "Hà Nội",
            "chipAuthenticated": True,
            "sodVerified": True,
        })
        self.assertEqual(payload["schemaVersion"], 2)
        self.assertEqual(payload["guest"]["dateOfBirth"], "2000-01-01")
        self.assertEqual(payload["guest"]["race"], "Kinh")
        self.assertEqual(payload["guest"]["residencePlace"], "Hà Nội")
        self.assertTrue(payload["verification"]["chipAuthenticated"])
        self.assertTrue(payload["verification"]["sodVerified"])
        self.assertNotIn("faceMatched", payload.get("verification", {}))
        self.assertNotIn("photo", str(payload))

    def test_intake_payload_portrait_from_jpeg_data_url(self):
        import base64
        small_jpeg = b"\xff\xd8" + b"\x00" * 100
        b64 = base64.b64encode(small_jpeg).decode()
        payload = build_intake_payload({
            "scanId": "33333333-3333-4333-8333-333333333333",
            "scannedAt": "2026-07-31T03:00:00.000Z",
            "personName": "A",
            "idCode": "001234567890",
            "photo": f"data:image/jpeg;base64,{b64}",
        })
        self.assertIn("portrait", payload)
        self.assertEqual(payload["portrait"]["mimeType"], "image/jpeg")
        self.assertEqual(payload["portrait"]["base64"], b64)

    def test_legacy_browser_page_directs_to_native_scanner(self):
        self.connection.request("GET", "/")
        response = self.connection.getresponse()
        self.assertEqual(response.status, 200)
        self.assertIn("text/html", response.getheader("Content-Type"))
        html = response.read().decode("utf-8")
        self.assertIn("khay hệ thống Windows", html)
        for removed in ("FaceID", "SenseFace", "<form", "<button", "<script", 'role="tab"', "/api/"):
            with self.subTest(removed=removed):
                self.assertNotIn(removed, html)

    def test_browser_cannot_submit_a_headless_scan(self):
        self.connection.request("POST", "/api/workstation/complete", "{}")
        self.assertEqual(self.connection.getresponse().status, 404)

    def test_receiver_keeps_session_credentials_out_of_local_browser_endpoints(self):
        self.connection.request("GET", "/api/account/web-ticket")
        response = self.connection.getresponse()
        self.assertEqual(response.status, 404)
        response.read()

        self.connection.request("POST", "/api/account/refresh", "{}")
        response = self.connection.getresponse()
        self.assertEqual(response.status, 404)
        response.read()

        self.connection.request("GET", "/api/account/status", headers={
            "Host": "example.test",
        })
        self.assertEqual(self.connection.getresponse().status, 403)

    def test_vietsage_origin_is_saved_for_restart(self):
        with tempfile.TemporaryDirectory() as root:
            store = WorkstationSettingsStore(Path(root) / "workstation.json")
            store.save_base_url("https://vietsage.example")
            self.assertEqual(store.load_base_url(), "https://vietsage.example")

    def test_vietsage_origin_rejects_plain_http_ip(self):
        with tempfile.TemporaryDirectory() as root:
            store = WorkstationSettingsStore(Path(root) / "workstation.json")
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                store.save_base_url("http://192.168.1.22:3000")

    def test_settings_reports_pairing_without_exposing_credential(self):
        import receiver_server
        original_runtime = receiver_server.RUNTIME
        original_settings = receiver_server.SETTINGS
        try:
            with tempfile.TemporaryDirectory() as root:
                receiver_server.RUNTIME = Path(root)
                receiver_server.SETTINGS = WorkstationSettingsStore(Path(root) / "workstation.json")
                receiver_server.SETTINGS.save_base_url("https://vietsage.example")
                (receiver_server.RUNTIME / "workstation.dpapi").write_bytes(b"encrypted")
                self.connection.request("GET", "/api/workstation/settings")
                result = json.loads(self.connection.getresponse().read())
                self.assertTrue(result["paired"])
                self.assertNotIn("token", result)
                self.assertNotIn("credential", result)
        finally:
            receiver_server.RUNTIME = original_runtime
            receiver_server.SETTINGS = original_settings

    def test_face_devices_api_crud_and_connect(self):
        # 1. GET /api/face-devices initially returns list
        self.connection.request("GET", "/api/face-devices")
        resp = self.connection.getresponse()
        self.assertEqual(resp.status, 200)
        devices = json.loads(resp.read())
        self.assertIsInstance(devices, list)

        # 2. PUT /api/face-devices/DEV-SYNTHETIC-01 saves config
        body = json.dumps({
            "name": "Trạm SenseFace Thử Nghệ",
            "ip": "192.168.55.11",
            "tcpPort": 4370,
            "pushPort": 18081,
            "communicationKey": "secret123",
        })
        self.connection.request("PUT", "/api/face-devices/DEV-SYNTHETIC-01", body, {"Content-Type": "application/json"})
        resp = self.connection.getresponse()
        self.assertEqual(resp.status, 200)
        dev_res = json.loads(resp.read())
        self.assertEqual(dev_res["deviceId"], "DEV-SYNTHETIC-01")
        self.assertEqual(dev_res["ip"], "192.168.55.11")
        self.assertTrue(dev_res["hasCommunicationKey"])
        self.assertNotIn("communicationKey", dev_res)

        # 3. POST /api/face-devices/DEV-SYNTHETIC-01/connect probes LAN/TCP & reports keyAuth unavailable
        self.connection.request("POST", "/api/face-devices/DEV-SYNTHETIC-01/connect", "{}", {"Content-Type": "application/json"})
        resp = self.connection.getresponse()
        self.assertEqual(resp.status, 200)
        conn_res = json.loads(resp.read())
        self.assertEqual(conn_res["deviceId"], "DEV-SYNTHETIC-01")
        self.assertEqual(conn_res["keyAuth"], "unavailable")
        self.assertIn("tcpReachable", conn_res)
        self.assertIn("connected", conn_res)

    def test_face_test_enrollment_requires_connected_serial_pin_and_jpeg(self):
        import receiver_server
        original_store = receiver_server.PUSH_STORE
        try:
            receiver_server.PUSH_STORE = __import__("security_push_store").SecurityPushStore(":memory:")
            receiver_server.PUSH_STORE.record_push_ping("DEV-SN-SYNTHETIC-A")
            with self.assertRaisesRegex(ValueError, "PIN"):
                queue_face_test_enrollment("DEV-SN-SYNTHETIC-A", "", "Tester", "bad")
            with self.assertRaisesRegex(ValueError, "JPEG"):
                queue_face_test_enrollment("DEV-SN-SYNTHETIC-A", "12345", "Tester", "bad")
            with self.assertRaisesRegex(ValueError, "PUSH"):
                queue_face_test_enrollment("UNKNOWN", "12345", "Tester", "/9j/2Q==")
        finally:
            receiver_server.PUSH_STORE.close()
            receiver_server.PUSH_STORE = original_store

    def test_face_station_test_queues_real_hardware_command(self):
        import base64
        import receiver_server
        original_store = receiver_server.PUSH_STORE
        try:
            receiver_server.PUSH_STORE = __import__("security_push_store").SecurityPushStore(":memory:")
            serial = "DEV-SN-SYNTHETIC-A"
            receiver_server.PUSH_STORE.record_push_ping(serial)
            photo = base64.b64encode(b"\xff\xd8\x00\xff\xd9").decode()
            body = json.dumps({"deviceId": serial, "pin": "12345", "name": "Test User", "photo": photo})
            self.connection.request("POST", "/api/face-station/tests", body, {"Content-Type": "application/json"})
            resp = self.connection.getresponse()
            self.assertEqual(resp.status, 202)
            result = json.loads(resp.read())
            self.assertEqual(result["status"], "queued")
            self.assertTrue(result["hardwareCommanded"])
            self.assertNotIn("photo", str(result).lower())
            self.assertIn("DATA UPDATE user", receiver_server.PUSH_STORE.next_command(serial))
        finally:
            receiver_server.PUSH_STORE.close()
            receiver_server.PUSH_STORE = original_store

    def test_unified_entrypoint_wires_scanner_and_station_window(self):
        repo_root = ROOT.parents[1]
        launcher = (repo_root / "main.py").read_text(encoding="utf-8")
        requirements = (repo_root / "requirements.txt").read_text(encoding="utf-8")
        self.assertIn("receiver_server", launcher)
        self.assertIn("StationWindow", launcher)
        self.assertIn("ensure_hn212_plugin", launcher)
        self.assertIn("onnxruntime", requirements)

    def test_face_enrollment_api_generates_opaque_pin(self):
        import base64
        import receiver_server
        original_store = receiver_server.PUSH_STORE
        original_provision = receiver_server.provision_face_user
        provisioned = []
        try:
            receiver_server.PUSH_STORE = __import__("security_push_store").SecurityPushStore(":memory:")
            receiver_server.provision_face_user = lambda device, pin, name: provisioned.append((device["ip"], pin, name))
            serial = "DEV-SN-SYNTHETIC-A"
            receiver_server.PUSH_STORE.record_push_ping(serial)
            receiver_server.FACE_SETTINGS.save_device(serial, "SenseFace", "192.168.55.11", 4370, 18081)
            photo = base64.b64encode(b"\xff\xd8\x00\xff\xd9").decode()
            body = json.dumps({"deviceId": serial, "name": "Test User", "photo": photo})
            self.connection.request("POST", "/api/face-enrollments", body, {"Content-Type": "application/json"})
            resp = self.connection.getresponse()
            self.assertEqual(resp.status, 202)
            result = json.loads(resp.read())
            self.assertRegex(result["pin"], r"^9\d{8}$")
            self.assertEqual(result["baselineCompletedCount"], 0)
            self.assertEqual(result["userProvisionedVia"], "tcp-4370")
            self.assertEqual(provisioned, [("192.168.55.11", result["pin"], "Test User")])
            self.assertNotIn("identity", str(result).lower())
            command = receiver_server.PUSH_STORE.next_command(serial)
            self.assertIn("DATA UPDATE biophoto", command)
            self.assertIn(f"PIN={result['pin']}", command)
            self.assertNotIn("DATA UPDATE user", command)
        finally:
            receiver_server.PUSH_STORE.close()
            receiver_server.PUSH_STORE = original_store
            receiver_server.provision_face_user = original_provision

    def test_test_connection_endpoint(self):
        import receiver_server
        original_settings = receiver_server.SETTINGS
        try:
            with tempfile.TemporaryDirectory() as root:
                receiver_server.SETTINGS = WorkstationSettingsStore(Path(root) / "workstation.json")
                
                # Without base url configured
                conn1 = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
                conn1.request("GET", "/api/workstation/test-connection")
                resp = conn1.getresponse()
                self.assertEqual(resp.status, 400)
                data = json.loads(resp.read())
                conn1.close()
                self.assertFalse(data["ok"])
                self.assertIn("Chưa cấu hình", data["error"])

                # With base url configured
                receiver_server.SETTINGS.save_base_url("https://vietsage.example")
                with mock.patch("workstation_client.request_json", return_value={"status": "online"}):
                    conn2 = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
                    conn2.request("POST", "/api/workstation/test-connection", "{}", {"Content-Type": "application/json"})
                    resp = conn2.getresponse()
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read())
                    conn2.close()
                    self.assertTrue(data["ok"])
                    self.assertIn("https://vietsage.example", data["message"])
        finally:
            receiver_server.SETTINGS = original_settings

    def test_account_settings_get_and_put(self):
        import receiver_server
        import tempfile
        from account_client import AccountSettingsStore

        with tempfile.TemporaryDirectory() as tmp_dir:
            orig_settings = receiver_server.ACCOUNT_SETTINGS
            try:
                receiver_server.ACCOUNT_SETTINGS = AccountSettingsStore(Path(tmp_dir) / "account.json")

                # 1. GET default settings
                conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
                conn.request("GET", "/api/account/settings")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read())
                conn.close()
                self.assertFalse(data.get("autoOpenOnForeground"))

                # 2. PUT updated settings
                conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
                conn.request("PUT", "/api/account/settings", json.dumps({"autoOpenOnForeground": True}), {
                    "Content-Type": "application/json",
                    "Host": f"127.0.0.1:{self.server.server_port}",
                })
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read())
                conn.close()
                self.assertTrue(data.get("autoOpenOnForeground"))

                # 3. GET reflects updated settings
                conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
                conn.request("GET", "/api/account/settings")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read())
                conn.close()
                self.assertTrue(data.get("autoOpenOnForeground"))
            finally:
                receiver_server.ACCOUNT_SETTINGS = orig_settings


if __name__ == "__main__":
    unittest.main()
