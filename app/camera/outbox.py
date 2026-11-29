"""Persist appearance events locally until an uploader confirms delivery."""

from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from uuid import UUID, uuid4


RETRY_DELAYS_SECONDS = (1, 2, 4, 8, 16, 32, 64, 128, 256, 300)


def _utc_timestamp(value: datetime) -> str:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("A timezone-aware datetime is required")
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _event_id(value: UUID | str) -> str:
    return str(UUID(str(value)))


@dataclass(frozen=True)
class CameraEvent:
    event_id: str
    camera_id: str
    occurred_at: datetime
    delta: int
    snapshot_path: str | None = field(default=None, repr=False)

    def to_payload(self) -> dict[str, str | int]:
        return {
            "eventId": self.event_id,
            "cameraId": self.camera_id,
            "type": "appearance",
            "occurredAt": _utc_timestamp(self.occurred_at),
            "delta": self.delta,
        }


@dataclass(frozen=True)
class PendingCameraEvent:
    event: CameraEvent
    attempts: int
    next_attempt_at: datetime


def _read_event(row: sqlite3.Row) -> CameraEvent:
    return CameraEvent(
        row["event_id"], row["camera_id"], datetime.fromisoformat(row["occurred_at"]),
        row["delta"], row["snapshot_path"],
    )


class CameraOutbox:
    """Local queue for a single uploader. Stable IDs permit remote deduplication."""

    def __init__(self, database_path: Path | str):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS camera_outbox (
                    event_id TEXT PRIMARY KEY,
                    camera_id TEXT NOT NULL,
                    occurred_at TEXT NOT NULL,
                    delta INTEGER NOT NULL CHECK (delta > 0),
                    snapshot_path TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT NOT NULL,
                    delivered_at TEXT
                )
            """)
            connection.execute("""
                CREATE INDEX IF NOT EXISTS camera_outbox_due
                ON camera_outbox (next_attempt_at, occurred_at, event_id)
                WHERE delivered_at IS NULL
            """)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.database_path))
        connection.row_factory = sqlite3.Row
        return connection

    def enqueue(
        self,
        camera_id: str,
        delta: int = 1,
        *,
        occurred_at: datetime,
        event_id: UUID | str | None = None,
        snapshot_path: Path | str | None = None,
    ) -> CameraEvent:
        """Return the event only after it has been committed to disk."""
        if not isinstance(camera_id, str) or not camera_id.strip():
            raise ValueError("A camera profile ID is required")
        if type(delta) is not int or delta < 1:
            raise ValueError("Appearance delta must be a positive integer")

        key = str(uuid4()) if event_id is None else _event_id(event_id)
        occurred = _utc_timestamp(occurred_at)
        snapshot = str(snapshot_path) if snapshot_path is not None else None
        event = CameraEvent(key, camera_id, datetime.fromisoformat(occurred), delta, snapshot)
        with closing(self._connect()) as connection, connection:
            connection.execute("""
                INSERT INTO camera_outbox (
                    event_id, camera_id, occurred_at, delta, snapshot_path, next_attempt_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (event_id) DO NOTHING
            """, (key, camera_id, occurred, delta, snapshot, occurred))
            row = connection.execute(
                "SELECT * FROM camera_outbox WHERE event_id = ?", (key,),
            ).fetchone()
            if _read_event(row) != event:
                raise ValueError("Event ID is already associated with a different appearance event")
        return event

    def due(self, now: datetime, limit: int = 100) -> list[PendingCameraEvent]:
        """Read events ready to upload in due order without changing their state."""
        if type(limit) is not int or limit < 1:
            raise ValueError("Limit must be a positive integer")
        with closing(self._connect()) as connection:
            rows = connection.execute("""
                SELECT * FROM camera_outbox
                WHERE delivered_at IS NULL AND next_attempt_at <= ?
                ORDER BY next_attempt_at, occurred_at, event_id
                LIMIT ?
            """, (_utc_timestamp(now), limit)).fetchall()
        return [
            PendingCameraEvent(_read_event(row), row["attempts"], datetime.fromisoformat(row["next_attempt_at"]))
            for row in rows
        ]

    def pending_count(self) -> int:
        """Return count of events awaiting delivery acknowledgement."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS total FROM camera_outbox WHERE delivered_at IS NULL"
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    def retry(self, event_id: UUID | str, *, now: datetime) -> datetime | None:
        """Reschedule a due event after a failed upload, if it is still pending."""
        key = _event_id(event_id)
        timestamp = _utc_timestamp(now)
        with closing(self._connect()) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("""
                SELECT attempts FROM camera_outbox
                WHERE event_id = ? AND delivered_at IS NULL AND next_attempt_at <= ?
            """, (key, timestamp)).fetchone()
            if row is None:
                return None
            index = min(row["attempts"], len(RETRY_DELAYS_SECONDS) - 1)
            next_attempt = datetime.fromisoformat(timestamp) + timedelta(seconds=RETRY_DELAYS_SECONDS[index])
            connection.execute("""
                UPDATE camera_outbox
                SET attempts = attempts + 1, next_attempt_at = ?
                WHERE event_id = ?
            """, (_utc_timestamp(next_attempt), key))
        return next_attempt

    def acknowledge(self, event_id: UUID | str, *, now: datetime) -> bool:
        """Mark an event as delivered after explicit confirmation from the receiver."""
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute("""
                UPDATE camera_outbox SET delivered_at = ?
                WHERE event_id = ? AND delivered_at IS NULL
            """, (_utc_timestamp(now), _event_id(event_id)))
            return cursor.rowcount == 1
