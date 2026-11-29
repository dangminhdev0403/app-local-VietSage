import os
import tempfile
import unittest
from security_push_store import SecurityPushStore


class TestSecurityPushStore(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_push.db")
        self.store = SecurityPushStore(self.db_path)
        self.sn = "DEV-SN-SYNTHETIC-A"
        self.valid_jpeg = b"\xff\xd8\x00\x00\xff\xd9"

    def tearDown(self):
        self.store.close()
        self.temp_dir.cleanup()

    def test_one_outstanding_command_per_device(self):
        self.store.enqueue("12345", "User One", self.valid_jpeg)

        cmd1 = self.store.next_command(self.sn)
        self.assertIsNotNone(cmd1)
        self.assertIn("DATA UPDATE user", cmd1)

        cmd2 = self.store.next_command(self.sn)
        self.assertIsNone(cmd2)

    def test_user_ack_zero_advances_to_type9_biophoto(self):
        self.store.enqueue("12345", "User One", self.valid_jpeg)

        user_cmd = self.store.next_command(self.sn)
        self.assertIsNotNone(user_cmd)
        parsed_cmd_id = self.store.get_outstanding(self.sn)["id"]

        self.store.ack(self.sn, f"ID={parsed_cmd_id}&Return=0")

        face_cmd = self.store.next_command(self.sn)
        self.assertIsNotNone(face_cmd)
        self.assertIn("DATA UPDATE biophoto", face_cmd)
        self.assertIn("Type=9", face_cmd)

    def test_tcp_provisioned_user_starts_with_face_only_and_clears_previous_user_error(self):
        self.store.enqueue("111111111", "Failed", self.valid_jpeg)
        self.store.next_command(self.sn)
        self.store.ack(self.sn, f"ID={self.store.get_outstanding(self.sn)['id']}&Return=-1004")

        self.store.enqueue_face_only(self.sn, "222222222", "User Two", self.valid_jpeg)

        command = self.store.next_command(self.sn)
        self.assertIn("DATA UPDATE biophoto", command)
        self.assertIn("PIN=222222222", command)
        self.assertNotIn("DATA UPDATE user", command)
        self.store.ack(self.sn, f"ID={self.store.get_outstanding(self.sn)['id']}&Return=0")
        state = self.store.get_device_state(self.sn)
        self.assertEqual(state["stage"], "face")
        self.assertEqual(state["completed_count"], 1)

    def test_nonzero_user_ack_blocks_face_command(self):
        self.store.enqueue("12345", "User One", self.valid_jpeg)

        user_cmd = self.store.next_command(self.sn)
        parsed_cmd_id = self.store.get_outstanding(self.sn)["id"]

        self.store.ack(self.sn, f"ID={parsed_cmd_id}&Return=-1")

        face_cmd = self.store.next_command(self.sn)
        self.assertIsNone(face_cmd)
        state = self.store.get_device_state(self.sn)
        self.assertIsNotNone(state["error"])
        self.assertIn("user return=-1", state["error"])
        row = self.store._conn.execute("SELECT name, photo FROM queue WHERE pin = '12345'").fetchone()
        self.assertEqual(row["name"], "")
        self.assertEqual(bytes(row["photo"]), b"")

    def test_deterministic_event_dedupe(self):
        event_line = "2026-08-01 12:00:00\t12345\t15\t1\t0\t0"

        added1 = self.store.add_event(self.sn, event_line)
        self.assertTrue(added1)

        added2 = self.store.add_event(self.sn, event_line)
        self.assertFalse(added2)

        events = self.store.get_events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["pin"], "12345")

    def test_record_and_get_last_push_seen(self):
        self.store.record_push_ping(self.sn)
        seen = self.store.get_last_push_seen(self.sn)
        self.assertIsNotNone(seen)
        self.assertGreater(seen, 0)

    def test_recent_push_serials_are_discoverable(self):
        self.store.record_push_ping("DEV-SN-SYNTHETIC-B")
        self.assertIn("DEV-SN-SYNTHETIC-B", self.store.list_recent_push_serials(max_age_seconds=60))

    def test_two_sequential_enrollments_return_to_user_stage(self):
        self.store.enqueue("12345", "User One", self.valid_jpeg)
        self.store.enqueue("12346", "User Two", self.valid_jpeg)

        for expected_pin in ("12345", "12346"):
            user_command = self.store.next_command(self.sn)
            self.assertIn("DATA UPDATE user", user_command)
            self.assertIn(f"Pin={expected_pin}", user_command)
            self.store.ack(self.sn, f"ID={self.store.get_outstanding(self.sn)['id']}&Return=0")

            face_command = self.store.next_command(self.sn)
            self.assertIn("DATA UPDATE biophoto", face_command)
            self.assertIn(f"PIN={expected_pin}", face_command)
            self.store.ack(self.sn, f"ID={self.store.get_outstanding(self.sn)['id']}&Return=0")

        state = self.store.get_device_state(self.sn)
        self.assertEqual(state["stage"], "user")
        self.assertEqual(state["completed_count"], 2)

    def test_successful_face_ack_purges_queued_photo(self):
        self.store.enqueue("12345", "User One", self.valid_jpeg)
        self.store.next_command(self.sn)
        self.store.ack(self.sn, f"ID={self.store.get_outstanding(self.sn)['id']}&Return=0")
        self.store.next_command(self.sn)
        self.store.ack(self.sn, f"ID={self.store.get_outstanding(self.sn)['id']}&Return=0")

        row = self.store._conn.execute("SELECT name, photo FROM queue WHERE pin = '12345'").fetchone()
        self.assertEqual(row["name"], "")
        self.assertEqual(bytes(row["photo"]), b"")

    def test_restart_restores_queue_and_event_spool(self):
        self.store.enqueue("12345", "User One", self.valid_jpeg)
        self.store.add_event(self.sn, "2026-08-01 12:00:00\t12345\t15\t1\t0\t0")
        self.store.close()

        self.store = SecurityPushStore(self.db_path)
        self.assertIn("DATA UPDATE user", self.store.next_command(self.sn))
        self.assertEqual(len(self.store.get_events()), 1)

    def test_pending_events_are_acknowledged_only_after_cloud_accepts(self):
        event = {"sn": self.sn, "pin": "900000001", "timestamp": "2026-08-01 10:00:00", "verifytype": "255", "event_code": "1", "source_table": "ATTLOG", "device_index": "7", "in_out_status": "0", "raw_line": "redacted"}
        self.assertTrue(self.store.add_event(self.sn, event))
        pending = self.store.get_pending_events()
        self.assertEqual(len(pending), 1)
        self.assertNotIn("raw_line", pending[0])
        self.store.ack_event_uploaded(pending[0]["providerEventId"])
        self.assertEqual(self.store.get_pending_events(), [])


if __name__ == "__main__":
    unittest.main()
