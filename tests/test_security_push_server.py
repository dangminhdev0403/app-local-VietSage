import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

from security_push_server import SecurityPushHandler
from security_push_store import SecurityPushStore


class SecurityPushServerTests(unittest.TestCase):
    def setUp(self):
        self.store = SecurityPushStore(":memory:")
        handler = type("TestPushHandler", (SecurityPushHandler,), {"store": self.store})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        self.sn = "DEV-SN-SYNTHETIC-A"

    def tearDown(self):
        self.connection.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.store.close()

    def request(self, method, path, body=""):
        self.connection.request(method, path, body, {"Content-Type": "text/plain"})
        response = self.connection.getresponse()
        return response.status, response.read().decode()

    def test_registry_and_push_enable_realtime(self):
        for path in ("/iclock/registry", "/iclock/push"):
            status, body = self.request("GET", f"{path}?SN={self.sn}")
            self.assertEqual(status, 200)
            self.assertIn("Realtime=1", body)

    def test_devicecmd_ack_advances_user_to_face(self):
        self.store.enqueue("12345", "User One", b"\xff\xd8\x00\xff\xd9")
        _, user_command = self.request("GET", f"/iclock/getrequest?SN={self.sn}")
        self.assertIn("DATA UPDATE user", user_command)
        command_id = self.store.get_outstanding(self.sn)["id"]

        status, _ = self.request("POST", f"/iclock/devicecmd?SN={self.sn}", f"ID={command_id}&Return=0")
        self.assertEqual(status, 200)
        _, face_command = self.request("GET", f"/iclock/getrequest?SN={self.sn}")
        self.assertIn("DATA UPDATE biophoto", face_command)

    def test_querydata_event_is_deduplicated(self):
        body = "time=2026-08-01 12:00:00\tpin=12345\tevent=1\tverifytype=15\tindex=9"
        for _ in range(2):
            status, _ = self.request("POST", f"/iclock/querydata?SN={self.sn}&table=transaction", body)
            self.assertEqual(status, 200)
        self.assertEqual(len(self.store.get_events()), 1)


if __name__ == "__main__":
    unittest.main()