from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4

from app.camera.outbox import CameraOutbox


NOW = datetime(2026, 11, 30, 9, 15, 12, 500, tzinfo=timezone.utc)


class CameraOutboxTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "camera-events.sqlite3"
        self.queue = CameraOutbox(self.path)

    def test_persists_event_across_reopen_and_excludes_snapshot_from_payload(self):
        local_zone = timezone(timedelta(hours=7))
        snapshot = self.path.with_name("appearance.jpg")
        event = self.queue.enqueue("front-desk", 2, occurred_at=NOW.astimezone(local_zone), snapshot_path=snapshot)
        self.assertEqual(UUID(event.event_id).version, 4)

        [pending] = CameraOutbox(self.path).due(NOW)
        self.assertEqual(pending.event, event)
        self.assertEqual(pending.event.snapshot_path, str(snapshot))
        self.assertEqual(pending.attempts, 0)
        self.assertEqual(pending.next_attempt_at, NOW)
        self.assertEqual(pending.event.to_payload(), {
            "eventId": event.event_id,
            "cameraId": "front-desk",
            "type": "appearance",
            "occurredAt": "2026-11-30T09:15:12.000500Z",
            "delta": 2,
        })

    def test_retries_keep_event_and_cap_delay_after_restart(self):
        event = self.queue.enqueue("camera-1", occurred_at=NOW)
        self.assertEqual(self.queue.retry(event.event_id, now=NOW), NOW + timedelta(seconds=1))
        self.assertIsNone(self.queue.retry(event.event_id, now=NOW))
        self.assertEqual(self.queue.due(NOW), [])

        queue = CameraOutbox(self.path)
        due_at = NOW + timedelta(seconds=1)
        for attempts, delay in enumerate((2, 4, 8, 16, 32, 64, 128, 256, 300, 300), start=1):
            [pending] = queue.due(due_at)
            self.assertEqual(pending.event.to_payload(), event.to_payload())
            self.assertEqual(pending.attempts, attempts)
            next_attempt_at = due_at + timedelta(seconds=delay)
            self.assertEqual(queue.retry(event.event_id, now=due_at), next_attempt_at)
            due_at = next_attempt_at

    def test_acknowledgement_is_durable_and_duplicate_replay_stays_delivered(self):
        key = uuid4()
        event = self.queue.enqueue("camera-1", occurred_at=NOW, event_id=key)
        self.assertEqual(self.queue.enqueue("camera-1", occurred_at=NOW, event_id=key.hex), event)
        second = self.queue.enqueue("camera-2", occurred_at=NOW)
        self.assertEqual(len(self.queue.due(NOW)), 2)
        self.assertTrue(self.queue.acknowledge(key, now=NOW))

        queue = CameraOutbox(self.path)
        self.assertFalse(queue.acknowledge(key, now=NOW))
        self.assertIsNone(queue.retry(key, now=NOW))
        self.assertEqual(queue.enqueue("camera-1", occurred_at=NOW, event_id=key), event)
        self.assertEqual([pending.event for pending in queue.due(NOW)], [second])

    def test_conflicting_duplicate_leaves_original_event_intact(self):
        key = uuid4()
        event = self.queue.enqueue("camera-1", occurred_at=NOW, event_id=key)
        for values in ({"delta": 2}, {"camera_id": "camera-2"}, {"snapshot_path": "other.jpg"}):
            with self.subTest(values=values), self.assertRaisesRegex(ValueError, "different appearance event"):
                self.queue.enqueue(**({"camera_id": "camera-1", "occurred_at": NOW, "event_id": key} | values))
        self.assertEqual([pending.event for pending in self.queue.due(NOW)], [event])

    def test_limits_due_results_and_validates_inputs(self):
        future = NOW + timedelta(seconds=1)
        self.queue.enqueue("camera-later", occurred_at=future)
        current = self.queue.enqueue("camera-now", occurred_at=NOW)
        self.assertEqual(self.queue.due(NOW - timedelta(microseconds=1)), [])
        self.assertEqual([pending.event for pending in self.queue.due(future, limit=1)], [current])
        for invalid_delta in (0, -1, True, 1.0):
            with self.subTest(delta=invalid_delta), self.assertRaises(ValueError):
                self.queue.enqueue("camera-1", invalid_delta, occurred_at=NOW)
        with self.assertRaises(ValueError):
            self.queue.enqueue("camera-1", occurred_at=NOW.replace(tzinfo=None))

    def test_concurrent_retry_records_one_failure_for_the_same_due_attempt(self):
        event = self.queue.enqueue("camera-1", occurred_at=NOW)

        def retry(_):
            return self.queue.retry(event.event_id, now=NOW)

        with ThreadPoolExecutor(max_workers=4) as pool:
            scheduled = list(pool.map(retry, range(4)))
        due_at = NOW + timedelta(seconds=1)
        self.assertEqual(scheduled.count(due_at), 1)
        [pending] = self.queue.due(due_at)
        self.assertEqual(pending.attempts, 1)
