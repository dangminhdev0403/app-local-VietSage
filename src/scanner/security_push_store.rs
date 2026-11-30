//! SQLite-backed state engine for ZKTeco Security PUSH protocol.

use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scanner::security_push_protocol::{
    build_biophoto_command, build_user_command, parse_ack, parse_rtlog_or_transaction,
    sanitize_name, validate_jpeg, validate_pin, ParsedPushEvent, PushAck, DEFAULT_MAX_JPEG_BYTES,
};

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePushState {
    pub sn: String,
    pub queue_index: i64,
    pub stage: String,
    pub mode: String,
    pub outstanding_id: Option<i64>,
    pub outstanding_stage: Option<String>,
    pub outstanding_pin: Option<String>,
    pub error: Option<String>,
    pub completed_count: i64,
    pub last_push_seen: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutstandingCommand {
    pub id: i64,
    pub stage: Option<String>,
    pub pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredPushEvent {
    pub sn: String,
    pub pin: String,
    pub timestamp: String,
    pub verifytype: String,
    pub event_code: String,
    pub source_table: String,
    pub device_index: String,
    pub in_out_status: String,
    pub raw_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingRecognitionEvent {
    pub provider_event_id: String,
    pub device_id: String,
    pub device_user_id: String,
    pub occurred_at: String,
    pub verify_type: String,
    pub event_code: String,
    pub source_table: String,
    pub device_index: String,
    pub in_out_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestPlan {
    pub device_id: String,
    pub status: String,
    pub details: String,
    pub created_at: f64,
}

pub struct SecurityPushStore {
    conn: Mutex<Connection>,
}

impl SecurityPushStore {
    pub fn open(db_path: &str) -> Result<Self, String> {
        if db_path != ":memory:" {
            if let Some(parent) = Path::new(db_path).parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Không tạo được thư mục security_push.db: {e}"))?;
            }
        }
        let conn = if db_path == ":memory:" {
            Connection::open_in_memory()
        } else {
            Connection::open(db_path)
        }
        .map_err(|e| format!("Không mở được security_push.db: {e}"))?;

        conn.execute_batch(
            "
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
            ",
        )
        .map_err(|e| format!("Lỗi khởi tạo schema security_push.db: {e}"))?;

        // Backwards-compatible column migrations
        let has_mode = Self::table_has_column(&conn, "device_state", "mode");
        if !has_mode {
            let _ = conn.execute(
                "ALTER TABLE device_state ADD COLUMN mode TEXT NOT NULL DEFAULT 'full'",
                [],
            );
        }
        let has_uploaded = Self::table_has_column(&conn, "event_spool", "uploaded_at");
        if !has_uploaded {
            let _ = conn.execute(
                "ALTER TABLE event_spool ADD COLUMN uploaded_at REAL DEFAULT NULL",
                [],
            );
        }
        let has_hotel = Self::table_has_column(&conn, "event_spool", "hotel_id");
        if !has_hotel {
            let _ = conn.execute(
                "ALTER TABLE event_spool ADD COLUMN hotel_id TEXT NOT NULL DEFAULT ''",
                [],
            );
        }

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn clear_pending_events(&self) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute("DELETE FROM event_spool WHERE uploaded_at IS NULL", []);
        }
    }

    pub fn clear_pending_for_other_hotels(&self, active_hotel_id: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "DELETE FROM event_spool WHERE uploaded_at IS NULL AND hotel_id != ?1",
                params![active_hotel_id],
            );
        }
    }

    fn table_has_column(conn: &Connection, table: &str, col: &str) -> bool {
        let sql = format!("PRAGMA table_info({table})");
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return false;
        };
        let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
            return false;
        };
        let mut found = false;
        for name in rows.flatten() {
            if name == col {
                found = true;
                break;
            }
        }
        found
    }

    fn next_cmd_id(conn: &Connection) -> Result<i64, String> {
        conn.execute(
            "UPDATE cmd_counter SET last_cmd_id = last_cmd_id + 1 WHERE id = 1",
            [],
        )
        .map_err(|e| e.to_string())?;
        conn.query_row("SELECT last_cmd_id FROM cmd_counter WHERE id = 1", [], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())
    }

    fn get_or_create_device_state_locked(
        conn: &Connection,
        sn: &str,
    ) -> Result<DevicePushState, String> {
        let existing = conn
            .query_row(
                "SELECT sn, queue_index, stage, mode, outstanding_id, outstanding_stage,
                        outstanding_pin, error, completed_count, last_push_seen
                 FROM device_state WHERE sn = ?1",
                params![sn],
                |row| {
                    Ok(DevicePushState {
                        sn: row.get(0)?,
                        queue_index: row.get(1)?,
                        stage: row.get(2)?,
                        mode: row.get(3)?,
                        outstanding_id: row.get(4)?,
                        outstanding_stage: row.get(5)?,
                        outstanding_pin: row.get(6)?,
                        error: row.get(7)?,
                        completed_count: row.get(8)?,
                        last_push_seen: row.get(9)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;

        if let Some(state) = existing {
            return Ok(state);
        }
        conn.execute(
            "INSERT INTO device_state (sn, queue_index, stage) VALUES (?1, 0, 'user')",
            params![sn],
        )
        .map_err(|e| e.to_string())?;
        Ok(DevicePushState {
            sn: sn.to_string(),
            queue_index: 0,
            stage: "user".to_string(),
            mode: "full".to_string(),
            outstanding_id: None,
            outstanding_stage: None,
            outstanding_pin: None,
            error: None,
            completed_count: 0,
            last_push_seen: None,
        })
    }

    pub fn record_push_ping(&self, sn: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = Self::get_or_create_device_state_locked(&conn, sn);
            let _ = conn.execute(
                "UPDATE device_state SET last_push_seen = ?1 WHERE sn = ?2",
                params![now_secs(), sn],
            );
        }
    }

    pub fn get_last_push_seen(&self, sn: &str) -> Option<f64> {
        let conn = self.conn.lock().ok()?;
        Self::get_or_create_device_state_locked(&conn, sn)
            .ok()
            .and_then(|s| s.last_push_seen)
    }

    pub fn list_recent_push_serials(&self, max_age_seconds: f64) -> Vec<String> {
        let cutoff = now_secs() - max_age_seconds;
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT sn FROM device_state WHERE last_push_seen >= ?1 ORDER BY last_push_seen DESC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![cutoff], |r| r.get::<_, String>(0)) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn enqueue(&self, pin: &str, name: &str, photo: &[u8]) -> Result<i64, String> {
        let valid_pin = validate_pin(pin)?;
        let clean_name = sanitize_name(name);
        validate_jpeg(photo, DEFAULT_MAX_JPEG_BYTES)?;
        let conn = self.conn.lock().map_err(|_| "Store lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO queue (pin, name, photo) VALUES (?1, ?2, ?3)",
            params![valid_pin, clean_name, photo],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn enqueue_face_only(
        &self,
        sn: &str,
        pin: &str,
        name: &str,
        photo: &[u8],
    ) -> Result<i64, String> {
        let valid_pin = validate_pin(pin)?;
        let clean_name = sanitize_name(name);
        validate_jpeg(photo, DEFAULT_MAX_JPEG_BYTES)?;
        let conn = self.conn.lock().map_err(|_| "Store lock poisoned".to_string())?;
        let state = Self::get_or_create_device_state_locked(&conn, sn)?;
        if state.error.is_some() {
            let failed_id: Option<i64> = conn
                .query_row(
                    "SELECT id FROM queue ORDER BY id ASC LIMIT 1 OFFSET ?1",
                    params![state.queue_index],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(fid) = failed_id {
                let _ = conn.execute(
                    "UPDATE queue SET name = '', photo = X'' WHERE id = ?1",
                    params![fid],
                );
            }
        }
        let queue_index: i64 = conn
            .query_row("SELECT COUNT(*) FROM queue", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO queue (pin, name, photo) VALUES (?1, ?2, ?3)",
            params![valid_pin, clean_name, photo],
        )
        .map_err(|e| e.to_string())?;
        let queue_id = conn.last_insert_rowid();
        conn.execute(
            "UPDATE device_state
             SET queue_index = ?1, stage = 'face', mode = 'face-only',
                 outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL, error = NULL
             WHERE sn = ?2",
            params![queue_index, sn],
        )
        .map_err(|e| e.to_string())?;
        Ok(queue_id)
    }

    pub fn next_command(&self, sn: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "Store lock poisoned".to_string())?;
        let state = Self::get_or_create_device_state_locked(&conn, sn)?;
        if state.error.is_some() || state.outstanding_id.is_some() {
            return Ok(None);
        }
        let profile: Option<(i64, String, String, Vec<u8>)> = conn
            .query_row(
                "SELECT id, pin, name, photo FROM queue ORDER BY id ASC LIMIT 1 OFFSET ?1",
                params![state.queue_index],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let Some((_id, pin, name, photo)) = profile else {
            return Ok(None);
        };
        let cmd_id = Self::next_cmd_id(&conn)?;
        let cmd_str = if state.stage == "user" {
            build_user_command(cmd_id, &pin, &name)?
        } else {
            build_biophoto_command(cmd_id, &pin, &photo, DEFAULT_MAX_JPEG_BYTES)?
        };
        conn.execute(
            "UPDATE device_state
             SET outstanding_id = ?1, outstanding_stage = ?2, outstanding_pin = ?3
             WHERE sn = ?4",
            params![cmd_id, state.stage, pin, sn],
        )
        .map_err(|e| e.to_string())?;
        Ok(Some(cmd_str))
    }

    pub fn ack_body(&self, sn: &str, body: &str) {
        if let Some(parsed) = parse_ack(body) {
            self.ack(sn, &parsed);
        }
    }

    pub fn ack(&self, sn: &str, ack: &PushAck) {
        let Ok(conn) = self.conn.lock() else {
            return;
        };
        let Ok(state) = Self::get_or_create_device_state_locked(&conn, sn) else {
            return;
        };
        if state.outstanding_id != Some(ack.cmd_id) {
            return;
        }
        let outstanding_stage = state.outstanding_stage.as_deref().unwrap_or("user");
        let outstanding_pin = state.outstanding_pin.as_deref().unwrap_or("");

        if ack.return_code != 0 {
            let err_msg = format!("{outstanding_stage} return={}", ack.return_code);
            let _ = conn.execute(
                "UPDATE queue SET name = '', photo = X'' WHERE pin = ?1",
                params![outstanding_pin],
            );
            let _ = conn.execute(
                "UPDATE device_state
                 SET outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL, error = ?1
                 WHERE sn = ?2",
                params![err_msg, sn],
            );
        } else if outstanding_stage == "user" {
            let _ = conn.execute(
                "UPDATE device_state
                 SET outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL, stage = 'face'
                 WHERE sn = ?1",
                params![sn],
            );
        } else {
            let _ = conn.execute(
                "UPDATE queue SET name = '', photo = X'' WHERE pin = ?1",
                params![outstanding_pin],
            );
            let _ = conn.execute(
                "UPDATE device_state
                 SET outstanding_id = NULL, outstanding_stage = NULL, outstanding_pin = NULL,
                     stage = CASE WHEN mode = 'face-only' THEN 'face' ELSE 'user' END,
                     queue_index = queue_index + 1,
                     completed_count = completed_count + 1
                 WHERE sn = ?1",
                params![sn],
            );
        }
    }

    pub fn add_event_line(&self, sn: &str, line: &str, source_table: &str) -> bool {
        let parsed = parse_rtlog_or_transaction(line, Some(sn), source_table);
        self.add_event(&parsed)
    }

    pub fn add_event(&self, event: &ParsedPushEvent) -> bool {
        let dedupe_str = [
            event.sn.as_str(),
            event.source_table.as_str(),
            event.device_index.as_str(),
            event.timestamp.as_str(),
            event.pin.as_str(),
            event.event_code.as_str(),
            event.verifytype.as_str(),
            event.in_out_status.as_str(),
        ]
        .join("\x1f");
        let dedupe_key = hex::encode(Sha256::digest(dedupe_str.as_bytes()));

        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.execute(
            "INSERT INTO event_spool (
                dedupe_key, sn, pin, timestamp, verifytype, event_code,
                source_table, device_index, in_out_status, raw_line
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                dedupe_key,
                event.sn,
                event.pin,
                event.timestamp,
                event.verifytype,
                event.event_code,
                event.source_table,
                event.device_index,
                event.in_out_status,
                event.raw_line,
            ],
        )
        .is_ok()
    }

    pub fn get_events(&self) -> Vec<StoredPushEvent> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT sn, pin, timestamp, verifytype, event_code, source_table,
                    device_index, in_out_status, raw_line
             FROM event_spool ORDER BY id ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |row| {
            Ok(StoredPushEvent {
                sn: row.get(0)?,
                pin: row.get(1)?,
                timestamp: row.get(2)?,
                verifytype: row.get(3)?,
                event_code: row.get(4)?,
                source_table: row.get(5)?,
                device_index: row.get(6)?,
                in_out_status: row.get(7)?,
                raw_line: row.get(8)?,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn get_pending_events(&self, limit: i64) -> Vec<PendingRecognitionEvent> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT dedupe_key, sn, pin, timestamp, verifytype, event_code,
                    source_table, device_index, in_out_status
             FROM event_spool WHERE uploaded_at IS NULL ORDER BY id ASC LIMIT ?1",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![limit], |row| {
            Ok(PendingRecognitionEvent {
                provider_event_id: row.get(0)?,
                device_id: row.get(1)?,
                device_user_id: row.get(2)?,
                occurred_at: row.get(3)?,
                verify_type: row.get(4)?,
                event_code: row.get(5)?,
                source_table: row.get(6)?,
                device_index: row.get(7)?,
                in_out_status: row.get(8)?,
            })
        }) else {
            return Vec::new();
        };
        rows.flatten().collect()
    }

    pub fn ack_event_uploaded(&self, provider_event_id: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE event_spool SET uploaded_at = ?1 WHERE dedupe_key = ?2",
                params![now_secs(), provider_event_id],
            );
        }
    }

    pub fn create_pending_test_plan(&self, device_id: &str, details: &str) -> TestPlan {
        let now = now_secs();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT OR REPLACE INTO test_plans (device_id, status, details, created_at)
                 VALUES (?1, 'pending', ?2, ?3)",
                params![device_id, details, now],
            );
        }
        TestPlan {
            device_id: device_id.to_string(),
            status: "pending".to_string(),
            details: details.to_string(),
            created_at: now,
        }
    }

    pub fn get_test_plan(&self, device_id: &str) -> Option<TestPlan> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT device_id, status, details, created_at FROM test_plans WHERE device_id = ?1",
            params![device_id],
            |row| {
                Ok(TestPlan {
                    device_id: row.get(0)?,
                    status: row.get(1)?,
                    details: row.get(2)?,
                    created_at: row.get(3)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn get_device_state(&self, sn: &str) -> DevicePushState {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::get_or_create_device_state_locked(&conn, sn).unwrap_or(DevicePushState {
            sn: sn.to_string(),
            queue_index: 0,
            stage: "user".to_string(),
            mode: "full".to_string(),
            outstanding_id: None,
            outstanding_stage: None,
            outstanding_pin: None,
            error: None,
            completed_count: 0,
            last_push_seen: None,
        })
    }

    pub fn get_outstanding(&self, sn: &str) -> Option<OutstandingCommand> {
        let state = self.get_device_state(sn);
        state.outstanding_id.map(|id| OutstandingCommand {
            id,
            stage: state.outstanding_stage,
            pin: state.outstanding_pin,
        })
    }
}
