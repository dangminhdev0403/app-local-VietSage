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
    pub direction: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
}

impl CameraEvent {
    pub fn to_payload(&self) -> CameraEventPayload {
        CameraEventPayload {
            event_id: self.event_id.clone(),
            camera_id: self.camera_id.clone(),
            event_type: "appearance".to_string(),
            occurred_at: utc_timestamp(self.occurred_at),
            delta: self.delta,
            direction: self.direction.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCameraEvent {
    pub event: CameraEvent,
    pub attempts: i64,
    pub next_attempt_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCameraPhoto {
    pub event_id: String,
    pub hotel_id: String,
    pub camera_id: String,
    pub occurred_at: DateTime<Utc>,
    pub direction: Option<String>,
    pub jpeg_bytes: Vec<u8>,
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
                delivered_at TEXT,
                direction TEXT
            );
            CREATE INDEX IF NOT EXISTS camera_outbox_due
            ON camera_outbox (next_attempt_at, occurred_at, event_id)
            WHERE delivered_at IS NULL;
            CREATE TABLE IF NOT EXISTS daily_camera_captures (
                hotel_id TEXT NOT NULL,
                scope_key TEXT NOT NULL,
                local_date TEXT NOT NULL,
                camera_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (hotel_id, scope_key, local_date)
            );
            CREATE INDEX IF NOT EXISTS idx_daily_camera_captures_date
            ON daily_camera_captures (local_date);
            CREATE TABLE IF NOT EXISTS camera_photo_outbox (
                event_id TEXT PRIMARY KEY,
                hotel_id TEXT NOT NULL,
                camera_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                direction TEXT,
                jpeg_bytes BLOB NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS camera_photo_outbox_due
            ON camera_photo_outbox (hotel_id, next_attempt_at, occurred_at, event_id);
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
        if !cols.iter().any(|c| c == "direction") {
            conn.execute(
                "ALTER TABLE camera_outbox ADD COLUMN direction TEXT",
                [],
            )
            .map_err(|e| format!("Không cập nhật được cột direction cho camera_outbox: {e}"))?;
        }
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS camera_outbox_due_hotel
             ON camera_outbox (hotel_id, next_attempt_at, occurred_at, event_id)
             WHERE delivered_at IS NULL",
        )
        .map_err(|e| format!("Không tạo được chỉ mục hàng đợi camera: {e}"))?;
        Ok(())
    }

    pub fn clear_all_pending(&self) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let removed = conn
            .execute("DELETE FROM camera_outbox WHERE delivered_at IS NULL", [])
            .map_err(|e| format!("Không xóa được hàng đợi camera cũ: {e}"))?;
        let _ = conn.execute("DELETE FROM camera_photo_outbox", []);
        Ok(removed)
    }

    pub fn clear_other_hotels(&self, active_hotel_id: &str) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let removed = conn
            .execute(
                "DELETE FROM camera_outbox WHERE delivered_at IS NULL AND hotel_id != ?1",
                params![active_hotel_id],
            )
            .map_err(|e| format!("Không cô lập được hàng đợi camera theo khách sạn: {e}"))?;
        let _ = conn.execute(
            "DELETE FROM camera_photo_outbox WHERE hotel_id != ?1",
            params![active_hotel_id],
        );
        Ok(removed)
    }

    pub fn enqueue(
        &self,
        camera_id: &str,
        delta: i64,
        occurred_at: DateTime<Utc>,
        event_id: Option<&str>,
        snapshot_path: Option<&str>,
    ) -> Result<CameraEvent, String> {
        self.enqueue_directional_for_hotel("", camera_id, delta, occurred_at, event_id, snapshot_path, None)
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
        self.enqueue_directional_for_hotel(hotel_id, camera_id, delta, occurred_at, event_id, snapshot_path, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_directional_for_hotel(
        &self,
        hotel_id: &str,
        camera_id: &str,
        delta: i64,
        occurred_at: DateTime<Utc>,
        event_id: Option<&str>,
        snapshot_path: Option<&str>,
        direction: Option<&str>,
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
        let dir = direction.map(|d| d.to_string());
        let event = CameraEvent {
            event_id: key.clone(),
            camera_id: camera_id.to_string(),
            occurred_at: occurred_parsed,
            delta,
            snapshot_path: snapshot.clone(),
            direction: dir.clone(),
        };

        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO camera_outbox (
                event_id, hotel_id, camera_id, occurred_at, delta, snapshot_path, next_attempt_at, direction
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT (event_id) DO NOTHING",
            params![key, hotel_id, camera_id, occurred_str, delta, snapshot, occurred_str, dir],
        )
        .map_err(|e| format!("Outbox insert failed: {e}"))?;

        let existing: CameraEvent = conn
            .query_row(
                "SELECT event_id, camera_id, occurred_at, delta, snapshot_path, direction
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
                        direction: row.get(5)?,
                    })
                },
            )
            .map_err(|e| format!("Outbox verify failed: {e}"))?;

        if existing != event {
            return Err("Event ID is already associated with a different appearance event".to_string());
        }
        Ok(event)
    }

    pub fn has_daily_capture(
        &self,
        hotel_id: &str,
        scope_key: &str,
        camera_id: &str,
        local_date: &str,
    ) -> Result<bool, String> {
        let fallback_scope = format!("camera:{camera_id}");
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM daily_camera_captures
                 WHERE hotel_id = ?1 AND local_date = ?2
                   AND (scope_key = ?3 OR scope_key = ?4)
                 LIMIT 1",
                params![hotel_id, local_date, scope_key, fallback_scope],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Daily capture check failed: {e}"))?;
        Ok(found.is_some())
    }

    pub fn mark_daily_capture_recorded(
        &self,
        hotel_id: &str,
        scope_key: &str,
        local_date: &str,
        camera_id: &str,
        event_id: &str,
        recorded_at: DateTime<Utc>,
    ) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO daily_camera_captures (
                    hotel_id, scope_key, local_date, camera_id, event_id, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    hotel_id,
                    scope_key,
                    local_date,
                    camera_id,
                    event_id,
                    utc_timestamp(recorded_at)
                ],
            )
            .map_err(|e| format!("Daily capture mark failed: {e}"))?;
        Ok(changed == 1)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_daily_unique_for_hotel(
        &self,
        hotel_id: &str,
        camera_id: &str,
        scope_key: &str,
        local_date: &str,
        delta: i64,
        occurred_at: DateTime<Utc>,
        event_id: Option<&str>,
        snapshot_path: Option<&str>,
        direction: Option<&str>,
    ) -> Result<Option<CameraEvent>, String> {
        if camera_id.trim().is_empty() {
            return Err("A camera profile ID is required".to_string());
        }
        if scope_key.trim().is_empty() || local_date.trim().is_empty() {
            return Err("Daily dedup scope and date are required".to_string());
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
        let dir = direction.map(|d| d.to_string());
        let fallback_scope = format!("camera:{camera_id}");

        let mut conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("Outbox daily tx failed: {e}"))?;

        let already_recorded: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM daily_camera_captures
                 WHERE hotel_id = ?1 AND local_date = ?2
                   AND (scope_key = ?3 OR scope_key = ?4)
                 LIMIT 1",
                params![hotel_id, local_date, scope_key, fallback_scope],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Daily capture lookup failed: {e}"))?;

        if already_recorded.is_some() {
            tx.commit()
                .map_err(|e| format!("Outbox daily tx commit failed: {e}"))?;
            return Ok(None);
        }

        let claimed = tx
            .execute(
                "INSERT OR IGNORE INTO daily_camera_captures (
                    hotel_id, scope_key, local_date, camera_id, event_id, recorded_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![hotel_id, scope_key, local_date, camera_id, key, occurred_str],
            )
            .map_err(|e| format!("Daily capture insert failed: {e}"))?;

        if claimed == 0 {
            tx.commit()
                .map_err(|e| format!("Outbox daily tx commit failed: {e}"))?;
            return Ok(None);
        }

        tx.execute(
            "INSERT INTO camera_outbox (
                event_id, hotel_id, camera_id, occurred_at, delta, snapshot_path, next_attempt_at, direction
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT (event_id) DO NOTHING",
            params![key, hotel_id, camera_id, occurred_str, delta, snapshot, occurred_str, dir],
        )
        .map_err(|e| format!("Outbox insert failed: {e}"))?;

        // Prune stale daily dedup markers older than 35 days to keep SQLite compact
        let cutoff = (occurred_at - Duration::days(35))
            .format("%Y-%m-%d")
            .to_string();
        let _ = tx.execute(
            "DELETE FROM daily_camera_captures WHERE local_date < ?1",
            params![cutoff],
        );

        tx.commit()
            .map_err(|e| format!("Outbox daily tx commit failed: {e}"))?;

        Ok(Some(CameraEvent {
            event_id: key,
            camera_id: camera_id.to_string(),
            occurred_at: occurred_parsed,
            delta,
            snapshot_path: snapshot,
            direction: dir,
        }))
    }

    pub fn due(&self, now: DateTime<Utc>, limit: i64) -> Result<Vec<PendingCameraEvent>, String> {
        if limit < 1 {
            return Err("Limit must be a positive integer".to_string());
        }
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT event_id, camera_id, occurred_at, delta, snapshot_path, attempts, next_attempt_at, direction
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
                        direction: row.get(7)?,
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

    pub fn due_for_hotel(
        &self,
        hotel_id: &str,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<PendingCameraEvent>, String> {
        if limit < 1 {
            return Err("Limit must be a positive integer".to_string());
        }
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT event_id, camera_id, occurred_at, delta, snapshot_path, attempts, next_attempt_at, direction
                 FROM camera_outbox
                 WHERE delivered_at IS NULL AND next_attempt_at <= ?1 AND hotel_id = ?2
                 ORDER BY next_attempt_at, occurred_at, event_id
                 LIMIT ?3",
            )
            .map_err(|e| format!("Outbox due query failed: {e}"))?;
        let rows = stmt
            .query_map(params![utc_timestamp(now), hotel_id, limit], |row| {
                let occ: String = row.get(2)?;
                let next_str: String = row.get(6)?;
                Ok(PendingCameraEvent {
                    event: CameraEvent {
                        event_id: row.get(0)?,
                        camera_id: row.get(1)?,
                        occurred_at: parse_utc(&occ).unwrap_or(now),
                        delta: row.get(3)?,
                        snapshot_path: row.get(4)?,
                        direction: row.get(7)?,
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

    pub fn enqueue_photo(
        &self,
        hotel_id: &str,
        event_id: &str,
        camera_id: &str,
        occurred_at: DateTime<Utc>,
        direction: Option<&str>,
        jpeg_bytes: &[u8],
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let ts = utc_timestamp(occurred_at);
        conn.execute(
            "INSERT INTO camera_photo_outbox (
                event_id, hotel_id, camera_id, occurred_at, direction, jpeg_bytes, next_attempt_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT (event_id) DO NOTHING",
            params![event_id, hotel_id, camera_id, ts, direction, jpeg_bytes, utc_timestamp(Utc::now())],
        )
        .map_err(|e| format!("Không xếp hàng đợi ảnh camera: {e}"))?;
        Ok(())
    }

    pub fn due_photos_for_hotel(
        &self,
        hotel_id: &str,
        now: DateTime<Utc>,
        limit: i64,
    ) -> Result<Vec<PendingCameraPhoto>, String> {
        if limit < 1 {
            return Err("Limit must be a positive integer".to_string());
        }
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT event_id, hotel_id, camera_id, occurred_at, direction, jpeg_bytes, attempts, next_attempt_at
                 FROM camera_photo_outbox
                 WHERE hotel_id = ?1 AND next_attempt_at <= ?2
                 ORDER BY next_attempt_at, occurred_at, event_id
                 LIMIT ?3",
            )
            .map_err(|e| format!("Photo outbox query failed: {e}"))?;
        let rows = stmt
            .query_map(params![hotel_id, utc_timestamp(now), limit], |row| {
                let occ: String = row.get(3)?;
                let next_str: String = row.get(7)?;
                Ok(PendingCameraPhoto {
                    event_id: row.get(0)?,
                    hotel_id: row.get(1)?,
                    camera_id: row.get(2)?,
                    occurred_at: parse_utc(&occ).unwrap_or(now),
                    direction: row.get(4)?,
                    jpeg_bytes: row.get(5)?,
                    attempts: row.get(6)?,
                    next_attempt_at: parse_utc(&next_str).unwrap_or(now),
                })
            })
            .map_err(|e| format!("Photo outbox read failed: {e}"))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| format!("Photo outbox row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn acknowledge_photo(&self, event_id: &str) -> Result<bool, String> {
        let conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let removed = conn
            .execute(
                "DELETE FROM camera_photo_outbox WHERE event_id = ?1",
                params![event_id],
            )
            .map_err(|e| format!("Không xóa được ảnh tạm khỏi outbox: {e}"))?;
        Ok(removed == 1)
    }

    pub fn retry_photo(&self, event_id: &str, now: DateTime<Utc>) -> Result<(), String> {
        let now_str = utc_timestamp(now);
        let now_parsed = parse_utc(&now_str)?;
        let mut conn = self.conn.lock().map_err(|_| "Outbox lock poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("Photo outbox retry tx failed: {e}"))?;
        let attempts: Option<i64> = tx
            .query_row(
                "SELECT attempts FROM camera_photo_outbox WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| format!("Photo outbox retry lookup failed: {e}"))?;
        let Some(att) = attempts else {
            return Ok(());
        };
        if att >= 20 {
            let _ = tx.execute(
                "DELETE FROM camera_photo_outbox WHERE event_id = ?1",
                params![event_id],
            );
        } else {
            let idx = (att.max(0) as usize).min(RETRY_DELAYS_SECONDS.len() - 1);
            let next_attempt = now_parsed + Duration::seconds(RETRY_DELAYS_SECONDS[idx]);
            let _ = tx.execute(
                "UPDATE camera_photo_outbox SET attempts = attempts + 1, next_attempt_at = ?1 WHERE event_id = ?2",
                params![utc_timestamp(next_attempt), event_id],
            );
        }
        tx.commit()
            .map_err(|e| format!("Photo outbox retry commit failed: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_existing_outbox_without_hotel_column() {
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("legacy.db");
        Connection::open(&path).unwrap().execute_batch(
            "CREATE TABLE camera_outbox (
                event_id TEXT PRIMARY KEY,
                camera_id TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                delta INTEGER NOT NULL,
                snapshot_path TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT NOT NULL,
                delivered_at TEXT
             );",
        ).unwrap();

        let outbox = CameraOutbox::new(path).unwrap();
        assert!(outbox.due_for_hotel("hotel-a", Utc::now(), 10).unwrap().is_empty());
    }
}
