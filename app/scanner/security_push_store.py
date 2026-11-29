import hashlib
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from security_push_protocol import (
    build_biophoto_command,
    build_user_command,
    parse_ack,
    parse_rtlog_or_transaction,
    sanitize_name,
    validate_jpeg,
    validate_pin,
)


class SecurityPushStore:
    """
    SQLite-backed state engine for Security PUSH protocol.
    Persists enrollment queue, device ACK state, command IDs, PUSH pings, and event spools.
    """

    def __init__(self, db_path: str = None):
        if db_path is None:
            root = Path(__file__).resolve().parent.parent
            db_path = str(root / ".runtime" / "security_push.db")
        self.db_path = db_path
        self._lock = threading.Lock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pin TEXT NOT NULL,
                    name TEXT NOT NULL,
                    photo BLOB NOT NULL
                );

                CREATE TABLE IF NOT EXISTS device_state (
                    sn TEXT PRIMARY KEY,
                    queue_index INTEGER NOT NULL DEFAULT 0,
                    stage TEXT NOT NULL DEFAULT 'user',
                    mode TEXT NOT NULL DEFAULT 'full',
                    outstanding_id INTEGER DEFAULT NULL,
                    outstanding_stage TEXT DEFAULT NULL,
                    outstanding_pin TEXT DEFAULT NULL,
                    error TEXT DEFAULT NULL,
                    completed_count INTEGER NOT NULL DEFAULT 0,
                    last_push_seen REAL DEFAULT NULL
                );

                CREATE TABLE IF NOT EXISTS event_spool (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dedupe_key TEXT UNIQUE NOT NULL,
                    sn TEXT NOT NULL,
                    pin TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    verifytype TEXT NOT NULL,
                    event_code TEXT NOT NULL,
                    source_table TEXT NOT NULL DEFAULT '',
                    device_index TEXT NOT NULL DEFAULT '',
                    in_out_status TEXT NOT NULL DEFAULT '',
                    raw_line TEXT NOT NULL,
                    uploaded_at REAL DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS test_plans (
                    device_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    details TEXT,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS cmd_counter (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    last_cmd_id INTEGER NOT NULL DEFAULT 0
                );

                INSERT OR IGNORE INTO cmd_counter (id, last_cmd_id) VALUES (1, 0);
                """
            )
            columns = {row[1] for row in self._conn.execute("PRAGMA table_info(device_state)")}
            if "mode" not in columns:
                self._conn.execute("ALTER TABLE device_state ADD COLUMN mode TEXT NOT NULL DEFAULT 'full'")
            event_columns = {row[1] for row in self._conn.execute("PRAGMA table_info(event_spool)")}
            if "uploaded_at" not in event_columns:
                self._conn.execute("ALTER TABLE event_spool ADD COLUMN uploaded_at REAL DEFAULT NULL")

    def _get_next_cmd_id(self) -> int:
        cur = self._conn.cursor()
        cur.execute("UPDATE cmd_counter SET last_cmd_id = last_cmd_id + 1 WHERE id = 1")
        cur.execute("SELECT last_cmd_id FROM cmd_counter WHERE id = 1")
        row = cur.fetchone()
        return row["last_cmd_id"]

    def record_push_ping(self, sn: str) -> None:
        with self._lock, self._conn:
            now = time.time()
            self._get_or_create_device_state(sn)
            cur = self._conn.cursor()
            cur.execute("UPDATE device_state SET last_push_seen = ? WHERE sn = ?", (now, sn))

    def get_last_push_seen(self, sn: str) -> Optional[float]:
        with self._lock:
            state = self._get_or_create_device_state(sn)
            return state.get("last_push_seen")

    def list_recent_push_serials(self, max_age_seconds: float = 300) -> List[str]:
        cutoff = time.time() - max_age_seconds
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                "SELECT sn FROM device_state WHERE last_push_seen >= ? ORDER BY last_push_seen DESC",
                (cutoff,),
            )
            return [row["sn"] for row in cur.fetchall()]

    def enqueue(self, pin: Any, name: Any, photo: bytes) -> int:
        valid_pin = validate_pin(pin)
        clean_name = sanitize_name(name)
        validate_jpeg(photo)

        with self._lock, self._conn:
            cur = self._conn.cursor()
            cur.execute(
                "INSERT INTO queue (pin, name, photo) VALUES (?, ?, ?)",
                (valid_pin, clean_name, photo),
            )
            return cur.lastrowid

    def enqueue_face_only(self, sn: str, pin: Any, name: Any, photo: bytes) -> int:
        valid_pin = validate_pin(pin)
        clean_name = sanitize_name(name)
        validate_jpeg(photo)
        with self._lock, self._conn:
            cur = self._conn.cursor()
            state = self._get_or_create_device_state(sn)
            if state["error"]:
                failed = cur.execute(
                    "SELECT id FROM queue ORDER BY id ASC LIMIT 1 OFFSET ?",
                    (state["queue_index"],),
                ).fetchone()
                if failed:
                    cur.execute("UPDATE queue SET name = '', photo = X'' WHERE id = ?", (failed["id"],))
            queue_index = cur.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            cur.execute(
                "INSERT INTO queue (pin, name, photo) VALUES (?, ?, ?)",
                (valid_pin, clean_name, photo),
            )
            queue_id = cur.lastrowid
            cur.execute(
                """
                UPDATE device_state
                SET queue_index = ?, stage = 'face', mode = 'face-only', outstanding_id = NULL,
                    outstanding_stage = NULL, outstanding_pin = NULL, error = NULL
                WHERE sn = ?
                """,
                (queue_index, sn),
            )
            return queue_id

    def _get_or_create_device_state(self, sn: str) -> dict:
        cur = self._conn.cursor()
        cur.execute("SELECT * FROM device_state WHERE sn = ?", (sn,))
        row = cur.fetchone()
        if row:
            return dict(row)

        cur.execute(
            "INSERT INTO device_state (sn, queue_index, stage) VALUES (?, 0, 'user')",
            (sn,),
        )
        return {
            "sn": sn,
            "queue_index": 0,
            "stage": "user",
            "mode": "full",
            "outstanding_id": None,
            "outstanding_stage": None,
            "outstanding_pin": None,
            "error": None,
            "completed_count": 0,
            "last_push_seen": None,
        }

    def next_command(self, sn: str) -> Optional[str]:
        with self._lock, self._conn:
            state = self._get_or_create_device_state(sn)

            if state["error"] or state["outstanding_id"] is not None:
                return None

            cur = self._conn.cursor()
            cur.execute(
                "SELECT id, pin, name, photo FROM queue ORDER BY id ASC LIMIT 1 OFFSET ?",
                (state["queue_index"],),
            )
            profile = cur.fetchone()
            if not profile:
                return None

            cmd_id = self._get_next_cmd_id()
            stage = state["stage"]

            if stage == "user":
                cmd_str = build_user_command(cmd_id, profile["pin"], profile["name"])
            else:
                cmd_str = build_biophoto_command(cmd_id, profile["pin"], bytes(profile["photo"]))

            cur.execute(
                """
                UPDATE device_state
                SET outstanding_id = ?, outstanding_stage = ?, outstanding_pin = ?
                WHERE sn = ?
                """,
                (cmd_id, stage, profile["pin"], sn),
            )

            return cmd_str

    def ack(self, sn: str, ack_body_or_dict: Union[str, dict]) -> None:
        if isinstance(ack_body_or_dict, str):
            parsed = parse_ack(ack_body_or_dict)
        elif isinstance(ack_body_or_dict, dict):
            parsed = ack_body_or_dict
        else:
            parsed = None

        if not parsed or "cmd_id" not in parsed or "return_code" not in parsed:
            return

        cmd_id = parsed["cmd_id"]
        return_code = parsed["return_code"]

        with self._lock, self._conn:
            state = self._get_or_create_device_state(sn)
            outstanding_id = state["outstanding_id"]

            if outstanding_id is None or cmd_id != outstanding_id:
                return

            outstanding_stage = state["outstanding_stage"]
            cur = self._conn.cursor()

            if return_code != 0:
                error_msg = f"{outstanding_stage} return={return_code}"
                cur.execute(
                    "UPDATE queue SET name = '', photo = X'' WHERE pin = ?",
                    (state["outstanding_pin"],),
                )
                cur.execute(
                    """
                    UPDATE device_state
                    SET outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL, error = ?
                    WHERE sn = ?
                    """,
                    (error_msg, sn),
                )
            else:
                if outstanding_stage == "user":
                    cur.execute(
                        """
                        UPDATE device_state
                        SET outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL, stage = 'face'
                        WHERE sn = ?
                        """,
                        (sn,),
                    )
                else:
                    cur.execute(
                        "UPDATE queue SET name = '', photo = X'' WHERE pin = ?",
                        (state["outstanding_pin"],),
                    )
                    cur.execute(
                        """
                        UPDATE device_state
                        SET outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL,
                            stage = CASE WHEN mode = 'face-only' THEN 'face' ELSE 'user' END,
                            queue_index = queue_index + 1, completed_count = completed_count + 1
                        WHERE sn = ?
                        """,
                        (sn,),
                    )

    def add_event(self, sn: str, event_line_or_dict: Union[str, dict]) -> bool:
        if isinstance(event_line_or_dict, str):
            event = parse_rtlog_or_transaction(event_line_or_dict, sn=sn)
        else:
            event = dict(event_line_or_dict)
            if "sn" not in event:
                event["sn"] = sn

        dedupe_parts = (
            event.get("sn"), event.get("source_table"), event.get("device_index"),
            event.get("timestamp"), event.get("pin"), event.get("event_code"),
            event.get("verifytype"), event.get("in_out_status"),
        )
        dedupe_str = "\x1f".join(str(part or "") for part in dedupe_parts)
        dedupe_key = hashlib.sha256(dedupe_str.encode("utf-8")).hexdigest()

        with self._lock:
            try:
                with self._conn:
                    cur = self._conn.cursor()
                    cur.execute(
                        """
                        INSERT INTO event_spool (
                            dedupe_key, sn, pin, timestamp, verifytype, event_code,
                            source_table, device_index, in_out_status, raw_line
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            dedupe_key,
                            event.get("sn", sn),
                            event.get("pin", ""),
                            event.get("timestamp", ""),
                            str(event.get("verifytype", "")),
                            str(event.get("event_code", "")),
                            str(event.get("source_table", "")),
                            str(event.get("device_index", "")),
                            str(event.get("in_out_status", "")),
                            event.get("raw_line", str(event_line_or_dict)),
                        ),
                    )
                return True
            except sqlite3.IntegrityError:
                return False

    def get_events(self) -> List[Dict[str, Any]]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("""
                SELECT sn, pin, timestamp, verifytype, event_code, source_table,
                       device_index, in_out_status, raw_line
                FROM event_spool ORDER BY id ASC
            """)
            return [dict(r) for r in cur.fetchall()]

    def get_pending_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """SELECT dedupe_key, sn, pin, timestamp, verifytype, event_code,
                          source_table, device_index, in_out_status
                   FROM event_spool WHERE uploaded_at IS NULL ORDER BY id ASC LIMIT ?""",
                (limit,),
            ).fetchall()
            return [{
                "providerEventId": row["dedupe_key"], "deviceId": row["sn"],
                "deviceUserId": row["pin"], "occurredAt": row["timestamp"],
                "verifyType": row["verifytype"], "eventCode": row["event_code"],
                "sourceTable": row["source_table"], "deviceIndex": row["device_index"],
                "inOutStatus": row["in_out_status"],
            } for row in rows]

    def ack_event_uploaded(self, provider_event_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE event_spool SET uploaded_at = ? WHERE dedupe_key = ?",
                (time.time(), provider_event_id),
            )

    def create_pending_test_plan(self, device_id: str, details: str = "Chờ dữ liệu ảnh JPEG kiểm thử") -> dict:
        with self._lock, self._conn:
            cur = self._conn.cursor()
            now = time.time()
            cur.execute(
                """
                INSERT OR REPLACE INTO test_plans (device_id, status, details, created_at)
                VALUES (?, 'pending', ?, ?)
                """,
                (device_id, details, now),
            )
            return {"deviceId": device_id, "status": "pending", "details": details, "createdAt": now}

    def get_test_plan(self, device_id: str) -> Optional[dict]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("SELECT * FROM test_plans WHERE device_id = ?", (device_id,))
            row = cur.fetchone()
            if not row:
                return None
            return {
                "deviceId": row["device_id"],
                "status": row["status"],
                "details": row["details"],
                "createdAt": row["created_at"],
            }

    def get_device_state(self, sn: str) -> Dict[str, Any]:
        with self._lock:
            return self._get_or_create_device_state(sn)

    def get_outstanding(self, sn: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            state = self._get_or_create_device_state(sn)
            if state["outstanding_id"] is None:
                return None
            return {
                "id": state["outstanding_id"],
                "stage": state["outstanding_stage"],
                "pin": state["outstanding_pin"],
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
