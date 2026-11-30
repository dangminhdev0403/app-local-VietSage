//! Persist camera appearance events locally in SQLite until an uploader confirms delivery.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const RETRY_DELAYS_SECONDS: &[i64] = &[1, 2, 4, 8, 16, 32, 64, 128, 256, 300];

pub fn utc_timestamp(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

fn parse_utc(raw: &str) -> Result<DateTime<Utc>, String> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| format!("Invalid UTC timestamp '{raw}': {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraEvent {
    pub event_id: String,
    pub camera_id: String,
    pub occurred_at: DateTime<Utc>,
    pub delta: i64,
    pub snapshot_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CameraEventPayload {
    pub event_id: String,
    pub camera_id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub occurred_at: String,
    pub delta: i64,
}

impl CameraEvent {
    pub fn to_payload(&self) -> CameraEventPayload {
        CameraEventPayload {
            event_id: self.event_id.clone(),
            camera_id: self.camera_id.clone(),
            event_type: "appearance".to_string(),
            occurred_at: utc_timestamp(self.occurred_at),
            delta: self.delta,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCameraEvent {
    pub event: CameraEvent,
    pub attempts: i64,
    pub next_attempt_at: DateTime<Utc>,
}

pub struct CameraOutbox {
    pub database_path: PathBuf,
    conn: Mutex<Connection>,
}

impl CameraOutbox {
    pub fn new(database_path: impl AsRef<Path>) -> Result<Self, String> {
        let path = database_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Không tạo được thư mục outbox: {e}"))?;
        }
        let conn = Connection::open(&path)
            .map_err(|e| format!("Không mở được SQLite camera_outbox: {e}"))?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS camera_outbox (
                event_id TEXT PRIMARY KEY,
                hotel_id TEXT NOT NULL DEFAULT '',
                camera_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                delta INTEGER NOT NULL CHECK (delta > 0),
                snapshot_path TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT NOT NULL,
                delivered_at TEXT
            );
            CREATE INDEX IF NOT EXISTS camera_outbox_due
            ON camera_outbox (next_attempt_at, occurred_at, event_id)
            WHERE delivered_at IS NULL;
            ",
        )
        .map_err(|e| format!("Không khởi tạo được bảng camera_outbox: {e}"))?;
        Self::ensure_hotel_id_column(&conn)?;
        Ok(Self {
            database_path: path,
            conn: Mutex::new(conn),
        })
    }

    fn ensure_hotel_id_column(conn: &Connection) -> Result<(), String> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(camera_outbox)")
            .map_err(|e| format!("Không kiểm tra được schema camera_outbox: {e}"))?;
        let cols: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| format!("Không đọc được schema camera_outbox: {e}"))?
            .flatten()
            .collect();
        if !cols.iter().any(|c| c == "hotel_id") {
            conn.execute(
                "ALTER TABLE camera_outbox ADD COLUMN hotel_id TEXT NOT NULL DEFAULT ''",
                [],
            )
            .map_err(|e| format!("Không cập nhật được cột hotel_id cho camera_outbox: {e}"))?;
        }
        Ok(())
    }

    pub fn clear_all_pending(&self) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        conn.execute("DELETE FROM camera_outbox WHERE delivered_at IS NULL", [])
            .map_err(|e| format!("Không xóa được hàng đợi camera cũ: {e}"))
    }

    pub fn clear_other_hotels(&self, active_hotel_id: &str) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        conn.execute(
            "DELETE FROM camera_outbox WHERE delivered_at IS NULL AND hotel_id != ?1",
            params![active_hotel_id],
        )
        .map_err(|e| format!("Không cô lập được hàng đợi camera theo khách sạn: {e}"))
    }

    pub fn enqueue(
        &self,
        camera_id: &str,
        delta: i64,
        occurred_at: DateTime<Utc>,
        event_id: Option<&str>,
        snapshot_path: Option<&str>,
    ) -> Result<CameraEvent, String> {
        self.enqueue_for_hotel("", camera_id, delta, occurred_at, event_id, snapshot_path)
    }

    pub fn enqueue_for_hotel(
        &self,
        hotel_id: &str,
        camera_id: &str,
        delta: i64,
        occurred_at: DateTime<Utc>,
        event_id: Option<&str>,
        snapshot_path: Option<&str>,
    ) -> Result<CameraEvent, String> {
        if camera_id.trim().is_empty() {
            return Err("A camera profile ID is required".to_string());
        }
        if delta < 1 {
            return Err("Appearance delta must be a positive integer".to_string());
        }
        let key = match event_id {
            Some(id) => Uuid::parse_str(id)
                .map_err(|_| "Invalid event UUID".to_string())?
                .to_string(),
            None => Uuid::new_v4().to_string(),
        };
        let occurred_str = utc_timestamp(occurred_at);
        let occurred_parsed = parse_utc(&occurred_str)?;
        let snapshot = snapshot_path.map(|s| s.to_string());
        let event = CameraEvent {
            event_id: key.clone(),
            camera_id: camera_id.to_string(),
            occurred_at: occurred_parsed,
            delta,
            snapshot_path: snapshot.clone(),
        };

        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO camera_outbox (
                event_id, hotel_id, camera_id, occurred_at, delta, snapshot_path, next_attempt_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (event_id) DO NOTHING",
            params![key, hotel_id, camera_id, occurred_str, delta, snapshot, occurred_str],
        )
        .map_err(|e| format!("Outbox insert failed: {e}"))?;

        let existing: CameraEvent = conn
            .query_row(
                "SELECT event_id, camera_id, occurred_at, delta, snapshot_path
                 FROM camera_outbox WHERE event_id = ?1",
                params![key],
                |row| {
                    let occ: String = row.get(2)?;
                    Ok(CameraEvent {
                        event_id: row.get(0)?,
                        camera_id: row.get(1)?,
                        occurred_at: parse_utc(&occ).unwrap_or(occurred_parsed),
                        delta: row.get(3)?,
                        snapshot_path: row.get(4)?,
                    })
                },
            )
            .map_err(|e| format!("Outbox verify failed: {e}"))?;

        if existing != event {
            return Err("Event ID is already associated with a different appearance event".to_string());
        }
        Ok(event)
    }

    pub fn due(&self, now: DateTime<Utc>, limit: i64) -> Result<Vec<PendingCameraEvent>, String> {
        if limit < 1 {
            return Err("Limit must be a positive integer".to_string());
        }
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT event_id, camera_id, occurred_at, delta, snapshot_path, attempts, next_attempt_at
                 FROM camera_outbox
                 WHERE delivered_at IS NULL AND next_attempt_at <= ?1
                 ORDER BY next_attempt_at, occurred_at, event_id
                 LIMIT ?2",
            )
            .map_err(|e| format!("Outbox due query failed: {e}"))?;
        let rows = stmt
            .query_map(params![utc_timestamp(now), limit], |row| {
                let occ: String = row.get(2)?;
                let next_str: String = row.get(6)?;
                Ok(PendingCameraEvent {
                    event: CameraEvent {
                        event_id: row.get(0)?,
                        camera_id: row.get(1)?,
                        occurred_at: parse_utc(&occ).unwrap_or(now),
                        delta: row.get(3)?,
                        snapshot_path: row.get(4)?,
                    },
                    attempts: row.get(5)?,
                    next_attempt_at: parse_utc(&next_str).unwrap_or(now),
                })
            })
            .map_err(|e| format!("Outbox due read failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Outbox row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn pending_count(&self) -> Result<i64, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        conn.query_row(
            "SELECT COUNT(*) FROM camera_outbox WHERE delivered_at IS NULL",
            [],
            |row| row.get(0),
        )
        .map_err(|e| format!("Outbox count failed: {e}"))
    }

    pub fn retry(&self, event_id: &str, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>, String> {
        let key = Uuid::parse_str(event_id)
            .map_err(|_| "Invalid event UUID".to_string())?
            .to_string();
        let now_str = utc_timestamp(now);
        let now_parsed = parse_utc(&now_str)?;

        let mut conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("Outbox retry tx failed: {e}"))?;

        let attempts: Option<i64> = tx
            .query_row(
                "SELECT attempts FROM camera_outbox
                 WHERE event_id = ?1 AND delivered_at IS NULL AND next_attempt_at <= ?2",
                params![key, now_str],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Outbox retry lookup failed: {e}"))?;

        let Some(att) = attempts else {
            return Ok(None);
        };

        let idx = (att.max(0) as usize).min(RETRY_DELAYS_SECONDS.len() - 1);
        let next_attempt = now_parsed + Duration::seconds(RETRY_DELAYS_SECONDS[idx]);
        tx.execute(
            "UPDATE camera_outbox SET attempts = attempts + 1, next_attempt_at = ?1 WHERE event_id = ?2",
            params![utc_timestamp(next_attempt), key],
        )
        .map_err(|e| format!("Outbox retry update failed: {e}"))?;
        tx.commit().map_err(|e| format!("Outbox retry commit failed: {e}"))?;
        Ok(Some(next_attempt))
    }

    pub fn acknowledge(&self, event_id: &str, now: DateTime<Utc>) -> Result<bool, String> {
        let key = Uuid::parse_str(event_id)
            .map_err(|_| "Invalid event UUID".to_string())?
            .to_string();
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let changed = conn
            .execute(
                "UPDATE camera_outbox SET delivered_at = ?1 WHERE event_id = ?2 AND delivered_at IS NULL",
                params![utc_timestamp(now), key],
            )
            .map_err(|e| format!("Outbox ack failed: {e}"))?;
        Ok(changed == 1)
    }
}
