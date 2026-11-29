import base64
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError, URLError

from account_client import AccountClient, AccountCredentialStore, AccountSettingsStore
from headless_scanner import HeadlessScannerEngine
from local_secrets import _RealDpapiAdapter, _dpapi_available
from local_storage import (
    atomic_write_bytes,
    atomic_write_text,
    clear_disconnect_marker,
    mark_explicit_disconnect,
    migrate_legacy_data,
)
from pkce_flow import (
    EphemeralCallbackServer,
    build_account_connect_flow,
    build_device_connect_flow,
    generate_pkce,
)
from receiver_server import Handler, WorkstationSettingsStore
from workstation_client import WorkstationAgent, WorkstationCredentialStore


class DummyDpapiAdapter:
    """Mock DPAPI adapter for non-Windows or isolated deterministic test environments."""
    def protect(self, plaintext_bytes: bytes) -> bytes:
        return b"ENC:" + plaintext_bytes

    def unprotect(self, blob: bytes) -> bytes:
        if not blob.startswith(b"ENC:"):
            raise ValueError("Corrupted DPAPI blob")
        return blob[4:]


class HeadlessScannerAndLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.adapter = DummyDpapiAdapter()

    def tearDown(self):
        self.temp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 1. DPAPI Persistence & Atomic Storage
    # -------------------------------------------------------------------------
    def test_dpapi_atomic_save_load_and_clear(self):
        cred_path = self.root / "workstation.dpapi"
        store = WorkstationCredentialStore(cred_path, adapter=self.adapter)

        # 1. Initially empty
        self.assertIsNone(store.load())
        self.assertIsNone(store.load_enrollment())

        # 2. Save token with metadata
        store.save(token="mock_token_abc", hotel_id="hotel_123", workstation_id="ws_456")
        self.assertTrue(cred_path.exists())

        # 3. Read back
        self.assertEqual(store.load(), "mock_token_abc")
        enrollment = store.load_enrollment()
        self.assertEqual(enrollment["token"], "mock_token_abc")
        self.assertEqual(enrollment["hotelId"], "hotel_123")
        self.assertEqual(enrollment["workstationId"], "ws_456")

        # 4. Clear
        store.clear()
        self.assertFalse(cred_path.exists())
        self.assertIsNone(store.load())

    def test_dpapi_legacy_migration_safety(self):
        legacy_dir = self.root / "legacy_runtime"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        target_dir = self.root / "appdata"

        legacy_dpapi = legacy_dir / "workstation.dpapi"
        legacy_dpapi.write_bytes(self.adapter.protect(b'{"token":"legacy_tok","hotelId":"h1"}'))
        legacy_json = legacy_dir / "workstation.json"
        legacy_json.write_text(json.dumps({"baseUrl": "https://vietsage.com"}), encoding="utf-8")

        # Invoke real migrate_legacy_data passing legacy_candidates=[legacy_dir]
        migrated = migrate_legacy_data(target_dir, adapter=self.adapter, legacy_candidates=[legacy_dir])
        self.assertTrue(migrated)

        store_target = WorkstationCredentialStore(target_dir / "workstation.dpapi", adapter=self.adapter)
        self.assertEqual(store_target.load(), "legacy_tok")
        self.assertEqual(store_target.load_enrollment()["hotelId"], "h1")
        self.assertTrue((target_dir / "workstation.json").exists())
        self.assertTrue((target_dir / ".migration_complete").exists())
        self.assertTrue(legacy_dpapi.exists())

    def test_disconnect_then_restart_with_old_legacy_files_present(self):
        """
        Verify that explicit disconnect writes a durable marker that blocks
        re-importing old legacy credentials across process restarts.
        """
        legacy_dir = self.root / "legacy_dir"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        target_dir = self.root / "appdata_clean"
        target_dir.mkdir(parents=True, exist_ok=True)

        legacy_dpapi = legacy_dir / "workstation.dpapi"
        legacy_dpapi.write_bytes(self.adapter.protect(b'{"token":"old_revoked_token"}'))
        legacy_json = legacy_dir / "workstation.json"
        legacy_json.write_text(json.dumps({"baseUrl": "https://vietsage.com"}), encoding="utf-8")

        # Simulate user explicitly disconnecting
        mark_explicit_disconnect(target_dir)

        # Restart happens: migrate_legacy_data is called
        with mock.patch("local_storage.Path.resolve", return_value=self.root):
            migrated = migrate_legacy_data(target_dir, adapter=self.adapter)

        # Must NOT migrate because disconnected marker is present
        self.assertFalse(migrated)
        self.assertFalse((target_dir / "workstation.dpapi").exists())

        # If user explicitly reconnects / pairs: marker is cleared
        clear_disconnect_marker(target_dir)
        self.assertFalse((target_dir / ".workstation_disconnected").exists())

    # -------------------------------------------------------------------------
    # 2. Headless Message Merging & Multi-Guest Association Guard
    # -------------------------------------------------------------------------
    def test_multi_guest_association_guard(self):
        active_cmd = {"scanRequestId": "req_guard_test", "expiresAt": int((time.time() + 60) * 1000)}
        engine = HeadlessScannerEngine(
            ws_url="ws://127.0.0.1:8000",
            get_active_command_fn=lambda: active_cmd,
        )

        # Guest 1 partial scan (ID: 001)
        engine._on_message({
            "id": "2",
            "data": {
                "idCode": "001",
                "personName": "NGUYEN VAN A",
                "dateOfBirth": "01/01/1990",
            }
        })
        self.assertEqual(engine._current_scan["idCode"], "001")
        self.assertEqual(engine._current_scan["personName"], "NGUYEN VAN A")
        self.assertFalse(engine._current_scan["complete"])

        # Guest 2 taps card (ID: 002) before Guest 1 photo arrived
        engine._on_message({
            "id": "2",
            "data": {
                "idCode": "002",
                "personName": "TRAN THI B",
                "dateOfBirth": "02/02/1995",
            }
        })

        # Multi-guest guard must reset state to Guest 2 and NOT keep Guest 1 data
        self.assertEqual(engine._current_scan["idCode"], "002")
        self.assertEqual(engine._current_scan["personName"], "TRAN THI B")
        self.assertNotEqual(engine._current_scan["personName"], "NGUYEN VAN A")

    def test_complete_scan_assembly_and_verification_flags(self):
        active_cmd = {"scanRequestId": "req_assembly_test", "expiresAt": int((time.time() + 60) * 1000)}
        engine = HeadlessScannerEngine(
            ws_url="ws://127.0.0.1:8000",
            get_active_command_fn=lambda: active_cmd,
        )

        engine._on_message({
            "id": "2",
            "data": {
                "idCode": "123456789012",
                "personName": "LE VAN C",
                "dateOfBirth": "10/10/1988",
            }
        })
        engine._on_message({"ChipAuthen": 1, "VerifySOD": 1})
        engine._on_message({
            "id": "4",
            "data": {
                "img_data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
            }
        })

        self.assertIsNone(engine._current_scan)
        self.assertGreater(engine._last_completed_at, 0)

    # -------------------------------------------------------------------------
    # 3. Exact-Once Submission & Two Consumers Race Guard
    # -------------------------------------------------------------------------
    def test_exact_once_submission_on_active_command(self):
        submitted = []
        mock_agent = mock.MagicMock()
        mock_agent.submit = lambda req_id, payload, **_: submitted.append((req_id, payload))

        pending_command = {
            "scanRequestId": "req_xyz_1",
            "expiresAt": int((time.time() + 60) * 1000),
        }
        lock = threading.Lock()

        def consume_cmd(expected_scan_request_id=None):
            nonlocal pending_command
            with lock:
                c = pending_command
                pending_command = None
                return c

        engine = HeadlessScannerEngine(
            ws_url="ws://127.0.0.1:8000",
            get_agent_fn=lambda: mock_agent,
            get_active_command_fn=lambda: pending_command,
            consume_command_fn=consume_cmd,
            build_payload_fn=lambda scan: {"mock_payload": scan["personName"]},
        )

        engine._on_message({
            "id": "2",
            "data": {"idCode": "001", "personName": "LE VAN D"}
        })
        engine._on_message({
            "id": "4",
            "data": {"img_data": "base64photo"}
        })

        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0][0], "req_xyz_1")
        self.assertEqual(submitted[0][1], {"mock_payload": "LE VAN D"})
        self.assertIsNone(pending_command)

        # Second complete scan arrives; command is already consumed -> NO double submit
        engine._on_message({
            "id": "2",
            "data": {"idCode": "002", "personName": "HOANG VAN E"}
        })
        engine._on_message({
            "id": "4",
            "data": {"img_data": "base64photo2"}
        })
        self.assertEqual(len(submitted), 1)

    def test_transient_upload_reuses_same_payload_and_expiry_budget(self):
        agent = mock.Mock()
        error = ValueError("Temporary cloud outage")
        error.status = 503
        agent.submit.side_effect = [error, {}]
        command = {"scanRequestId": "request-fixture", "expiresAt": int((time.time() + 3) * 1000)}
        payload = {"transferId": "transfer-fixture"}
        engine = HeadlessScannerEngine(
            get_agent_fn=lambda: agent,
            consume_command_fn=lambda **_: command,
        )
        with mock.patch.object(engine.stop_event, "wait", return_value=False):
            engine._handle_completed_scan(payload, command["scanRequestId"], 0)
        self.assertEqual(agent.submit.call_count, 2)
        for call in agent.submit.call_args_list:
            self.assertEqual(call.args, ("request-fixture", payload))
            self.assertIs(call.args[1], payload)
            self.assertGreater(call.kwargs["timeout"], 0)
            self.assertLessEqual(call.kwargs["timeout"], 3)

    def test_rejected_or_expired_scan_is_not_retried(self):
        for ttl_seconds, expected in [(5, 1), (-5, 0)]:
            with self.subTest(ttl_seconds=ttl_seconds):
                agent = mock.Mock()
                error = ValueError("Scan request no longer accepts data")
                error.status = 410
                agent.submit.side_effect = error
                command = {"scanRequestId": "request-fixture", "expiresAt": int((time.time() + ttl_seconds) * 1000)}
                engine = HeadlessScannerEngine(
                    get_agent_fn=lambda: agent,
                    consume_command_fn=lambda **_: command,
                )
                engine._handle_completed_scan({}, command["scanRequestId"], 0)
                self.assertEqual(agent.submit.call_count, expected)

    def test_card_collection_bound_to_active_request_and_stale_portrait_rejected(self):
        submitted = []
        mock_agent = mock.MagicMock()
        mock_agent.submit = lambda req_id, payload, **_: submitted.append((req_id, payload))

        active_cmd = None

        def consume_cmd(expected_scan_request_id=None):
            nonlocal active_cmd
            c = active_cmd
            active_cmd = None
            return c

        engine = HeadlessScannerEngine(
            ws_url="ws://127.0.0.1:8000",
            get_agent_fn=lambda: mock_agent,
            get_active_command_fn=lambda: active_cmd,
            consume_command_fn=consume_cmd,
            build_payload_fn=lambda scan: {"guest": scan["personName"], "id": scan["idCode"]},
        )

        # 1. Pre-request card tap arrives when NO command is active
        engine._on_message({
            "id": "2",
            "data": {"idCode": "pre_001", "personName": "PRE REQUEST GUEST"}
        })
        # Must be dropped immediately; no partial scan retained
        self.assertIsNone(engine._current_scan)

        # 2. Command req_1 arrives
        active_cmd = {"scanRequestId": "req_1", "expiresAt": int((time.time() + 60) * 1000)}

        # 3. An orphaned / stale portrait arrives (id=4) with no active card idCode
        engine._on_message({
            "id": "4",
            "data": {"img_data": "stale_photo_data"}
        })
        # Stale portrait rejected; no scan created
        self.assertIsNone(engine._current_scan)

        # 4. Partial card data arrives for req_1
        engine._on_message({
            "id": "2",
            "data": {"idCode": "card_req_1", "personName": "GUEST REQ 1"}
        })
        self.assertIsNotNone(engine._current_scan)
        self.assertEqual(engine._current_scan["idCode"], "card_req_1")

        # 5. Command req_1 expires!
        active_cmd = None

        # When reader sends any message after expiration, partial data resets
        engine._on_message({"ChipAuthen": 1})
        self.assertIsNone(engine._current_scan)

        # 6. New command req_2 arrives
        active_cmd = {"scanRequestId": "req_2", "expiresAt": int((time.time() + 60) * 1000)}

        # Ensure previous partial card from req_1 is NOT submitted
        self.assertIsNone(engine._current_scan)

        # Fresh card and photo for req_2
        engine._on_message({
            "id": "2",
            "data": {"idCode": "card_req_2", "personName": "GUEST REQ 2"}
        })
        engine._on_message({
            "id": "4",
            "data": {"img_data": "fresh_photo_req_2"}
        })

        # Exactly 1 submission for req_2 with GUEST REQ 2
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0][0], "req_2")
        self.assertEqual(submitted[0][1]["guest"], "GUEST REQ 2")
        self.assertEqual(submitted[0][1]["id"], "card_req_2")

    def test_expired_or_missing_command_rejected(self):
        submitted = []
        mock_agent = mock.MagicMock()
        mock_agent.submit = lambda req_id, payload, **_: submitted.append(req_id)

        expired_command = {
            "scanRequestId": "req_expired",
            "expiresAt": int((time.time() - 10) * 1000),
        }

        def consume_cmd():
            return None if expired_command["expiresAt"] <= int(time.time() * 1000) else expired_command

        engine = HeadlessScannerEngine(
            ws_url="ws://127.0.0.1:8000",
            get_agent_fn=lambda: mock_agent,
            consume_command_fn=consume_cmd,
        )

        engine._on_message({"id": "2", "data": {"idCode": "001", "personName": "TEST"}})
        engine._on_message({"id": "4", "data": {"img_data": "photo"}})

        self.assertEqual(len(submitted), 0)

    # -------------------------------------------------------------------------
    # 4. Device Wire PKCE Flow & Disconnect
    # -------------------------------------------------------------------------
    def test_device_wire_pkce_callback_and_enroll(self):
        flow = build_device_connect_flow("https://vietsage.com")
        self.assertIn("/scanner/connect?", flow["connectUrl"])
        self.assertEqual(flow["server"].port, flow["port"])

        import urllib.request
        bad_url = f"http://127.0.0.1:{flow['port']}/vietsage-scanner/connect?code=auth_code_1&state=wrong_state"
        try:
            urllib.request.urlopen(bad_url)
        except urllib.error.HTTPError as err:
            self.assertEqual(err.code, 400)

        good_url = f"http://127.0.0.1:{flow['port']}/vietsage-scanner/connect?code=auth_code_1&state={flow['state']}"
        with urllib.request.urlopen(good_url) as resp:
            self.assertEqual(resp.status, 200)

        res = flow["server"].wait_for_callback(timeout=5)
        self.assertEqual(res["code"], "auth_code_1")

        mock_store = WorkstationCredentialStore(self.root / "workstation.dpapi", adapter=self.adapter)
        agent = WorkstationAgent("https://vietsage.com", mock_store, lambda cmd: None)

        with mock.patch("workstation_client.request_json", return_value={"token": "t1", "hotelId": "h1", "workstationId": "ws1"}):
            enroll_res = agent.enroll(res["code"], flow["verifier"])
            self.assertEqual(enroll_res["token"], "t1")
            self.assertEqual(mock_store.load(), "t1")

        with mock.patch("workstation_client.request_json", return_value={}) as mock_del:
            agent.disconnect()
            mock_del.assert_called_with("https://vietsage.com/api/biometric-workstations/current", "DELETE", token="t1")
            self.assertIsNone(mock_store.load())

    # -------------------------------------------------------------------------
    # 5. Account Wire: Idempotency Key Persistence & Concurrency Lock
    # -------------------------------------------------------------------------
    def test_refresh_persists_one_idempotency_key_across_retry(self):
        account_store = AccountCredentialStore(self.root / "account.dpapi", adapter=self.adapter)
        account_client = AccountClient("https://vietsage.com", account_store)

        account_store.save({
            "accessToken": "old_token",
            "refreshToken": "refresh_secret_123",
            "email": "user@vietsage.com",
            "disabled": False,
            "pendingLogout": False,
        })

        captured_keys = []

        def mock_refresh_network(url, method, payload=None, **kwargs):
            key = payload.get("idempotencyKey")
            captured_keys.append(key)
            # Inspect that idempotency key was persisted in store BEFORE network returned
            saved_in_store = account_store.load().get("pendingRefreshIdempotencyKey")
            self.assertEqual(saved_in_store, key)
            if len(captured_keys) == 1:
                # First attempt times out
                raise ValueError("Simulated network timeout")
            return {
                "accessToken": "new_token",
                "refreshToken": "refresh_secret_123",
                "accessTokenExpiresAt": 1900000000,
                "email": "user@vietsage.com",
            }

        with mock.patch("account_client.request_json", side_effect=mock_refresh_network):
            # Attempt 1: fails with TimeoutError
            with self.assertRaises(ValueError):
                account_client.refresh()

            # Verify idempotency key was kept in encrypted store across failure/reboot
            persisted_key = account_store.load().get("pendingRefreshIdempotencyKey")
            self.assertIsNotNone(persisted_key)

            # Attempt 2: retry must reuse the EXACT SAME idempotency key
            account_client.refresh()
            self.assertEqual(len(captured_keys), 2)
            self.assertEqual(captured_keys[0], captured_keys[1])

            # After success, key is cleared
            self.assertIsNone(account_store.load().get("pendingRefreshIdempotencyKey"))
            self.assertEqual(account_store.load().get("accessToken"), "new_token")

    def test_logout_401_refreshes_and_finishes_logout(self):
        account_store = AccountCredentialStore(self.root / "account.dpapi", adapter=self.adapter)
        account_client = AccountClient("https://vietsage.com", account_store)

        account_store.save({
            "accessToken": "expired_acc_token",
            "refreshToken": "valid_refresh_token",
            "email": "user@vietsage.com",
            "disabled": False,
            "pendingLogout": False,
        })

        delete_calls = []

        def mock_req(url, method="GET", token=None, payload=None, **kwargs):
            if method == "DELETE":
                delete_calls.append(token)
                if token == "expired_acc_token":
                    err = ValueError("HTTP 401 Unauthorized")
                    err.status = 401
                    raise err
                return {"success": True}
            if "/refresh" in url:
                return {
                    "accessToken": "fresh_acc_token",
                    "refreshToken": "valid_refresh_token",
                    "accessTokenExpiresAt": 1900000000,
                    "email": "user@vietsage.com",
                }
            return {}

        with mock.patch("account_client.request_json", side_effect=mock_req):
            success = account_client.logout()
            self.assertTrue(success)
            # Verified delete was retried with refreshed token
            self.assertEqual(delete_calls, ["expired_acc_token", "fresh_acc_token"])
            self.assertIsNone(account_store.load())

    def test_maintenance_retries_durable_logout_without_restoring_session(self):
        store = AccountCredentialStore(self.root / "account.dpapi", adapter=self.adapter)
        store.save({"accessToken": "access-fixture", "refreshToken": "refresh-fixture"})
        account_client = AccountClient("https://vietsage.com", store)

        def network_failure(*_args, **_kwargs):
            self.assertTrue(store.load()["pendingLogout"])
            self.assertFalse(account_client.is_logged_in())
            raise ValueError("Offline")

        with mock.patch("account_client.request_json", side_effect=network_failure):
            self.assertFalse(account_client.logout())
        restarted = AccountClient("https://vietsage.com", store)
        self.assertFalse(restarted.is_logged_in())
        with mock.patch("account_client.request_json", return_value={"success": True}) as request:
            restarted.maintain_session()
        self.assertEqual(request.call_args.args[1], "DELETE")
        self.assertIsNone(store.load())

    def test_foreground_opens_vietsage_without_linking_account(self):
        import receiver_server

        settings = AccountSettingsStore(self.root / "account.json")
        settings.save({"autoOpenOnForeground": True})
        client = AccountClient(
            "https://vietsage.com", AccountCredentialStore(self.root / "account.dpapi", adapter=self.adapter), settings,
        )
        self.assertFalse(client.should_auto_open_on_foreground(is_silent_boot=True))
        with mock.patch.object(receiver_server, "ACCOUNT_CLIENT", client), mock.patch("webbrowser.open") as browser:
            receiver_server.open_foreground()
        browser.assert_called_once_with("https://vietsage.com/dangnhap")

    def test_web_ticket_strict_negative_cases(self):
        account_store = AccountCredentialStore(self.root / "account.dpapi", adapter=self.adapter)
        account_client = AccountClient("https://vietsage.com", account_store)
        account_store.save({"accessToken": "tok123"})

        # Valid ticket URL
        account_client.validate_web_ticket_url(
            "https://vietsage.com/scanner/account/restore#ticket=token_fixture_for_tests"
        )
        for suffix in (
            "/scanner/account/restore?ticket=token_fixture_for_tests",
            "/scanner/account/restore#ticket=token_fixture_for_tests&ticket=extra",
            "/desk#ticket=token_fixture_for_tests",
        ):
            with self.assertRaises(ValueError):
                account_client.validate_web_ticket_url(f"https://vietsage.com{suffix}")

        # 1. Reject raw HTTP
        with self.assertRaises(ValueError):
            account_client.validate_web_ticket_url("http://vietsage.com/desk")

        # 2. Reject username/password
        with self.assertRaises(ValueError):
            account_client.validate_web_ticket_url("https://admin:secret@vietsage.com/desk")

        # 3. Reject changed port
        with self.assertRaises(ValueError):
            account_client.validate_web_ticket_url("https://vietsage.com:8443/desk")

        # 4. Reject arbitrary subdomains
        with self.assertRaises(ValueError):
            account_client.validate_web_ticket_url("https://attacker.vietsage.com/desk")

        with self.assertRaises(ValueError):
            account_client.validate_web_ticket_url("https://phishing.vietsage.com/login")

        # 5. Reject external domain
        with self.assertRaises(ValueError):
            account_client.validate_web_ticket_url("https://evil.example.org/steal")

    # -------------------------------------------------------------------------
    # 6. Loopback Control Security & Foreground Signals
    # -------------------------------------------------------------------------
    def test_loopback_control_mutations_security(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            # 1. Reject non-loopback Host header
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("POST", "/api/workstation/foreground", "{}", {
                "Content-Type": "application/json",
                "Host": "attacker.com:8765",
            })
            resp = conn.getresponse()
            self.assertEqual(resp.status, 403)
            conn.close()

            # 2. Reject untrusted cross-origin
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("POST", "/api/workstation/foreground", "{}", {
                "Content-Type": "application/json",
                "Host": f"127.0.0.1:{port}",
                "Origin": "http://evil-tracker.com",
            })
            resp = conn.getresponse()
            self.assertEqual(resp.status, 403)
            conn.close()

            # 3. Reject cross-site Sec-Fetch-Site
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("POST", "/api/workstation/foreground", "{}", {
                "Content-Type": "application/json",
                "Host": f"127.0.0.1:{port}",
                "Sec-Fetch-Site": "cross-site",
            })
            resp = conn.getresponse()
            self.assertEqual(resp.status, 403)
            conn.close()

            # 4. Accept legitimate loopback request
            conn = HTTPConnection("127.0.0.1", port, timeout=3)
            with mock.patch("receiver_server.open_foreground"):
                conn.request("POST", "/api/workstation/foreground", "{}", {
                    "Content-Type": "application/json",
                    "Host": f"127.0.0.1:{port}",
                    "Origin": f"http://127.0.0.1:{port}",
                })
                resp = conn.getresponse()
                self.assertEqual(resp.status, 202)
                data = json.loads(resp.read().decode())
                self.assertTrue(data.get("ok"))
            conn.close()
        finally:
            server.shutdown()
            server.server_close()

    # -------------------------------------------------------------------------
    # 7. Transient Failure Resilience & Bounded Retry
    # -------------------------------------------------------------------------
    def test_transient_network_error_preserves_binding(self):
        mock_store = WorkstationCredentialStore(self.root / "workstation.dpapi", adapter=self.adapter)
        mock_store.save("my_token")

        agent = WorkstationAgent("https://vietsage.com", mock_store, lambda cmd: None, interval=0.01)

        transient_err = ValueError("502 Bad Gateway")
        transient_err.status = 502

        with mock.patch("workstation_client.request_json", side_effect=transient_err):
            token = agent.credential_store.load()
            self.assertEqual(token, "my_token")
            try:
                agent.poll_command(token)
            except ValueError:
                pass
            self.assertEqual(agent.credential_store.load(), "my_token")

        revoked_err = ValueError("401 Unauthorized")
        revoked_err.status = 401

        with mock.patch("workstation_client.request_json", side_effect=revoked_err):
            try:
                agent.poll_command(token)
            except ValueError as err:
                if getattr(err, "status", None) == 401:
                    agent.credential_store.clear()
            self.assertIsNone(agent.credential_store.load())

    def test_offline_disconnect_persists_pending_revocation_and_retries_on_recovery(self):
        mock_store = WorkstationCredentialStore(self.root / "workstation.dpapi", adapter=self.adapter)
        mock_store.save("token_offline_test", base_url="https://vietsage.com", hotel_id="hotel_xyz", workstation_id="ws_1")

        agent = WorkstationAgent("https://vietsage.com", mock_store, lambda cmd: None, interval=0.01)

        # 1. Offline disconnect failure (e.g. 504 Gateway Timeout or Network unreachable)
        with mock.patch("workstation_client.request_json", side_effect=ValueError("504 Gateway Timeout")):
            res = agent.disconnect()
            self.assertEqual(res, {"acknowledged": False, "pending": True})
            self.assertTrue(mock_store.is_pending_revocation())
            # Credential must be preserved for retry
            self.assertEqual(mock_store.load(), "token_offline_test")
            self.assertEqual(agent.status, "disconnected")

        # 2. Network recovers: retry_pending_disconnect succeeds and clears credentials
        with mock.patch("workstation_client.request_json", return_value={"ok": True}):
            success = agent.retry_pending_disconnect()
            self.assertTrue(success)
            self.assertIsNone(mock_store.load())
            self.assertFalse(mock_store.is_pending_revocation())

    def test_polling_401_never_deletes_device_credential_and_marks_unavailable(self):
        mock_store = WorkstationCredentialStore(self.root / "workstation.dpapi", adapter=self.adapter)
        mock_store.save("my_stable_token", base_url="https://vietsage.com")

        agent = WorkstationAgent("https://vietsage.com", mock_store, lambda cmd: None, interval=0.01)

        auth_err = ValueError("401 Unauthorized")
        auth_err.status = 401

        with mock.patch("workstation_client.request_json", side_effect=auth_err):
            thread = threading.Thread(target=agent.run, daemon=True)
            thread.start()
            time.sleep(0.05)
            agent.stop()
            thread.join(timeout=1.0)

        # Verify credential is NOT deleted, status is marked unavailable
        self.assertEqual(agent.status, "unavailable")
        self.assertIsNotNone(agent.last_auth_error)
        self.assertEqual(agent.last_auth_error, "Trạm chưa được VietSage xác thực")
        self.assertEqual(mock_store.load(), "my_stable_token")

    def test_explicit_disconnect_disables_scan_before_request_and_accepts_revoked_token(self):
        store = WorkstationCredentialStore(self.root / "workstation.dpapi", adapter=self.adapter)
        store.save("scanner-fixture", base_url="https://vietsage.com")
        commands = []
        agent = WorkstationAgent("https://vietsage.com", store, commands.append)

        def revoke(*_args, **_kwargs):
            self.assertTrue(store.is_pending_revocation())
            with self.assertRaises(ValueError):
                agent.submit("scan-fixture", {})
            error = ValueError("Already revoked")
            error.status = 401
            raise error

        with mock.patch("workstation_client.request_json", side_effect=revoke) as request:
            self.assertEqual(agent.disconnect(), {"acknowledged": True, "pending": False})
        request.assert_called_once()
        self.assertEqual(commands, [None])
        self.assertIsNone(store.load())


if __name__ == "__main__":
    unittest.main()
