"""Tests for ONNX Runtime CPU detector, pure-NumPy tracker, isolated worker, and outbox wiring."""

from datetime import datetime, timezone
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest

import cv2
import numpy as np

from app.camera.detector import DEFAULT_MODEL_PATH, ONNXDetectorCPU
from app.camera.geometry import ROOT, Zone
from app.camera.outbox import CameraOutbox
from app.camera.runtime import CameraRuntime
from app.camera.tracker import PersonTracker


class CameraOnnxPipelineTests(unittest.TestCase):
    def test_zero_torch_import_and_person_detection_on_sample(self):
        sample = ROOT / "assets" / "bus.jpg"
        self.assertTrue(DEFAULT_MODEL_PATH.is_file(), f"Missing ONNX model at {DEFAULT_MODEL_PATH}")
        self.assertTrue(sample.is_file(), f"Missing sample image at {sample}")

        detector = ONNXDetectorCPU(model_path=DEFAULT_MODEL_PATH, conf_threshold=0.45, target_classes=(0,))
        self.assertTrue(detector.is_nms_free)
        self.assertNotIn("torch", sys.modules)
        self.assertNotIn("ultralytics", sys.modules)

        img = cv2.imread(str(sample))
        result = detector.detect(img)
        self.assertGreaterEqual(len(result.boxes), 4)
        self.assertTrue(np.all(result.class_ids == 0))
        self.assertTrue(np.all(result.scores >= 0.45))

    def test_tracker_preserves_ids_across_motion_and_low_conf_occlusion(self):
        tracker = PersonTracker(high_thresh=0.45, low_thresh=0.20, max_lost_frames=5)
        b1 = np.array([[100, 100, 200, 300], [400, 120, 500, 320]], dtype=np.float32)
        s1 = np.array([0.85, 0.80], dtype=np.float32)
        boxes1, scores1 = tracker.update(b1, s1)
        self.assertEqual(set(boxes1.keys()), {1, 2})
        self.assertAlmostEqual(scores1[1], 0.85, places=4)

        # Frame 2: track 1 drops to low confidence (0.30), track 2 moves slightly
        b2 = np.array([[105, 100, 205, 300], [410, 120, 510, 320]], dtype=np.float32)
        s2 = np.array([0.30, 0.82], dtype=np.float32)
        boxes2, _ = tracker.update(b2, s2)
        self.assertEqual(set(boxes2.keys()), {1, 2})

        # Frame 3: track 1 disappears for 1 frame then returns
        tracker.update(np.array([[420, 120, 520, 320]], dtype=np.float32), np.array([0.82], dtype=np.float32))
        b4 = np.array([[112, 100, 212, 300], [430, 120, 530, 320]], dtype=np.float32)
        s4 = np.array([0.78, 0.83], dtype=np.float32)
        boxes4, _ = tracker.update(b4, s4)
        self.assertEqual(set(boxes4.keys()), {1, 2})

    def test_runtime_persists_new_appearances_to_outbox(self):
        with TemporaryDirectory() as tmp:
            outbox = CameraOutbox(Path(tmp) / "outbox.db")
            runtime = CameraRuntime(camera_id="lobby-cam", outbox=outbox, isolated=False)

            class FakeSession:
                def __init__(self):
                    import queue
                    import threading
                    self.events = queue.Queue()
                    self.observations = queue.Queue(maxsize=300)
                    self.latest = queue.Queue(maxsize=1)
                    self.finished = threading.Event()

                def stop(self):
                    self.finished.set()

            session = FakeSession()
            runtime.session = session
            runtime.state = "live"

            sig = tuple([1.0 / (34 ** 0.5)] * 34)
            box = (200, 100, 300, 400)
            for idx in range(7):
                session.observations.put((10.0 + idx * 0.1, {1: box}, {1: sig}))

            runtime.poll(Zone(0, 0, 960, 540))
            self.assertEqual(runtime.counter.total, 1)
            self.assertEqual(outbox.pending_count(), 1)
            due = outbox.due(datetime.now(timezone.utc))
            self.assertEqual(len(due), 1)
            self.assertEqual(due[0].event.camera_id, "lobby-cam")
            self.assertEqual(due[0].event.delta, 1)

            # Resetting UI total must NOT drop durable outbox events
            runtime.reset()
            self.assertEqual(runtime.counter.total, 0)
            self.assertEqual(outbox.pending_count(), 1)

    def test_isolated_demo_worker_streams_live_frames_and_stops_cleanly(self):
        with TemporaryDirectory() as tmp:
            outbox = CameraOutbox(Path(tmp) / "demo-outbox.db")
            runtime = CameraRuntime(camera_id="demo-cam", outbox=outbox, isolated=True)
            runtime.start("demo", "")
            try:
                deadline = monotonic() + 20.0
                while runtime.state != "live" and monotonic() < deadline:
                    runtime.poll(None)
                    if runtime.state == "error":
                        self.fail(f"Isolated worker errored: {runtime.message}")
                    sleep(0.05)
                self.assertEqual(runtime.state, "live")
                self.assertIsNotNone(runtime.frame_bytes)
                self.assertEqual(len(runtime.frame_bytes), 960 * 540 * 3)
            finally:
                runtime.stop()
                deadline = monotonic() + 8.0
                while runtime.session is not None and monotonic() < deadline:
                    runtime.poll(None)
                    sleep(0.05)
                self.assertIsNone(runtime.session)


if __name__ == "__main__":
    unittest.main()
