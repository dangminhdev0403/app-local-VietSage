"""Runtime state for one camera, owned by the Tk event loop, backed by SQLite outbox."""

from dataclasses import dataclass
from datetime import datetime, timezone
from queue import Empty

from app.camera.capture import CaptureSession
from app.camera.geometry import HEIGHT, WIDTH, foot


def _dot(first, second) -> float:
    return float(sum(a * b for a, b in zip(first, second)))


@dataclass
class SeenPerson:
    last_seen: float
    position: tuple[int, int]
    signatures: tuple = ()


class AppearanceCounter:
    def __init__(self, retention_seconds: int = 60):
        self.total = 0
        self.retention_seconds = retention_seconds
        self.people = {}
        self.waiting = {}

    def update(self, now, observations):
        self.people = {
            track_id: person for track_id, person in self.people.items()
            if now - person.last_seen <= self.retention_seconds
        }
        self.waiting = {
            track_id: value for track_id, value in self.waiting.items()
            if track_id in observations and observations[track_id][0]
            and observations[track_id][1] is not None
        }
        for track_id, (_, signature, position) in observations.items():
            if track_id in self.people:
                self._observe(self.people[track_id], now, signature, position)

        for track_id, (in_region, signature, position) in observations.items():
            if not in_region or signature is None or track_id in self.people:
                continue
            frames = self.waiting.get(track_id, 0) + 1
            self.waiting[track_id] = frames
            if frames < 6:
                continue
            previous = self._match(now, signature, position, observations)
            if previous is None:
                person = SeenPerson(now, position)
                self.total += 1
            else:
                person = self.people.pop(previous)
            self._observe(person, now, signature, position)
            self.people[track_id] = person
            del self.waiting[track_id]

    def _match(self, now, signature, position, active):
        candidates = [
            (max(_dot(signature, sample) for sample in person.signatures), track_id, person)
            for track_id, person in self.people.items()
            if track_id not in active and person.signatures
        ]
        if not candidates:
            return None
        candidates.sort(key=lambda value: value[0], reverse=True)
        score, track_id, person = candidates[0]
        if score >= .89 and (len(candidates) == 1 or score - candidates[1][0] >= .04):
            return track_id

        nearby = [
            key for similarity, key, previous in candidates
            if now - previous.last_seen <= (12 if similarity >= .50 else 3)
            and abs(position[0] - previous.position[0]) <= WIDTH * .25
            and abs(position[1] - previous.position[1]) <= HEIGHT * .30
        ]
        return nearby[0] if len(nearby) == 1 else None

    @staticmethod
    def _observe(person, now, signature, position):
        person.last_seen = now
        if signature is None:
            return
        person.position = position
        saved = person.signatures
        if not saved or (len(saved) < 3 and max(_dot(signature, value) for value in saved) < .97):
            person.signatures = (*saved, signature)

    def clear_tracks(self):
        self.people.clear()
        self.waiting.clear()


class PhonePresenceCounter:
    """Count the largest simultaneous group until the view has been empty for 60 seconds."""

    def __init__(self, retention_seconds: int = 60):
        self.total = 0
        self.retention_seconds = retention_seconds
        self.clear_tracks()

    def clear_tracks(self):
        self.peak = 0
        self.last_seen = None
        self.streak = 0

    def update(self, now, boxes):
        if self.last_seen is not None and now - self.last_seen >= self.retention_seconds:
            self.clear_tracks()
        separate = []
        for box in sorted(boxes, key=box_area, reverse=True):
            if not any(overlapping_person(box, saved) for saved in separate):
                separate.append(box)
        count = len(separate)
        if count:
            self.last_seen = now
        if count <= self.peak:
            self.streak = 0
            return
        self.streak += 1
        if self.streak >= 8:
            self.total += 1
            self.peak += 1
            self.streak = 0


def box_area(box):
    x1, y1, x2, y2 = box
    return max(0, x2 - x1) * max(0, y2 - y1)


def overlapping_person(first, second):
    x1, y1, x2, y2 = first
    a1, b1, a2, b2 = second
    intersection = box_area((max(x1, a1), max(y1, b1), min(x2, a2), min(y2, b2)))
    return intersection >= .50 * min(box_area(first), box_area(second))


class CameraRuntime:
    def __init__(self, camera_id: str = "", outbox=None, *, isolated: bool = True):
        self.camera_id = camera_id
        self.outbox = outbox
        self.isolated = isolated
        self.session = None
        self.state = "idle"
        self.message = ""
        self.frame_bytes = None
        self.boxes = {}
        self.counter = AppearanceCounter()
        self.phone_mode = False
        self._counting_state = None
        self._polled_counting_state = False

    def start(self, mode: str, address: str = ""):
        if self.session is not None:
            return
        phone_mode = mode == "phone"
        if phone_mode != self.phone_mode:
            self.counter = PhonePresenceCounter() if phone_mode else AppearanceCounter()
            self.phone_mode = phone_mode
        self._clear_preview()
        self._polled_counting_state = False
        session = CaptureSession(mode, address, isolated=self.isolated)
        try:
            session.start()
        except (OSError, RuntimeError):
            self.state = "error"
            self.message = "Không thể khởi động tiến trình camera. Hãy thử lại."
            return
        self.session = session
        self.state = "connecting"
        self.message = "Đang khởi động tiến trình nhận diện ONNX…"

    def stop(self):
        if self.session is None or self.state == "stopping":
            return
        self.session.stop()
        self._clear_preview()
        self.state = "stopping"
        self.message = "Đang dừng camera…"

    def reset(self):
        self.counter.total = 0
        if self.session is not None:
            self._drain_observations(self.session, None, paused=True)

    def poll(self, region, *, paused: bool = False) -> bool:
        """Process observations even when this camera is not being shown."""
        session = self.session
        if session is None:
            return False

        finished = session.finished.is_set()
        state_before, message_before = self.state, self.message
        total_before = self.counter.total
        self._read_events(session)
        changed = self._update_counting_state(region, paused)
        if self.state != "stopping":
            self._drain_observations(session, region, paused=paused or changed)

        delta = self.counter.total - total_before
        if delta > 0 and self.outbox is not None and self.camera_id:
            try:
                self.outbox.enqueue(
                    self.camera_id,
                    delta,
                    occurred_at=datetime.now(timezone.utc),
                )
            except Exception:
                # Never interrupt live counting or Scanner if local disk is transiently busy.
                pass

        new_frame = False
        if self.state == "error" or self.state == "stopping" or finished:
            self._clear_preview()
            if finished:
                self.session = None
                if self.state != "error":
                    self.state = "idle"
                    self.message = "Đã dừng. Bấm Bắt đầu để kết nối lại."
        else:
            try:
                _, self.frame_bytes, self.boxes = session.latest.get_nowait()
            except Empty:
                pass
            else:
                new_frame = True
                if self.state != "live":
                    self.state = "live"
                    self.message = ""

        return (
            new_frame or (self.state, self.message) != (state_before, message_before)
            or self.counter.total != total_before
        )

    def _update_counting_state(self, region, paused):
        current = (region, paused)
        changed = self._polled_counting_state and self._counting_state != current
        if self._polled_counting_state and self._counting_state[0] != region:
            self.counter.clear_tracks()
        self._counting_state = current
        self._polled_counting_state = True
        return changed

    def _read_events(self, session):
        while True:
            try:
                kind, message = session.events.get_nowait()
            except Empty:
                return
            if self.state == "stopping":
                continue
            if kind == "error":
                self.state = "error"
                self.message = message
            elif kind == "status" and self.state == "connecting":
                self.message = message

    def _drain_observations(self, session, region, *, paused: bool):
        for _ in range(300):
            try:
                seen_at, boxes, signatures = session.observations.get_nowait()
            except Empty:
                return
            if paused:
                continue
            if self.phone_mode:
                self.counter.update(seen_at, [
                    box for track_id, box in boxes.items()
                    if track_id in signatures and (region is None or region.contains(*foot(box)))
                ])
            else:
                observations = {
                    track_id: (region is None or region.contains(*foot(box)), signatures.get(track_id), foot(box))
                    for track_id, box in boxes.items()
                }
                self.counter.update(seen_at, observations)

    def _clear_preview(self):
        self.frame_bytes = None
        self.boxes = {}
        self.counter.clear_tracks()
