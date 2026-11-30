//! Headless HN-212 scanner engine.
//!
//! Guarantees:
//! - Strict in-memory card assembly (never persists CCCD PII to disk or logs).
//! - Active scan request binding (drops fragments when no fresh command is active).
//! - Multi-guest mixing guard (resets partial card if a different `idCode` is tapped).
//! - Orphaned portrait rejection (requires `idCode` for the current `scanRequestId`).
//! - Exact-once submission with bounded retries within command expiration window.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{SecondsFormat, Utc};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::scanner::hn212_client::{Hn212Client, LocalState};
use crate::scanner::workstation_client::ApiError;

const SCAN_FRESHNESS_WINDOW_S: f64 = 30.0;

#[derive(Debug, Clone)]
pub struct ActiveCommand {
    pub scan_request_id: String,
    pub expires_at_ms: i64,
}

pub trait ScanSubmitter: Send + Sync {
    fn submit_scan(
        &self,
        scan_request_id: &str,
        payload: &Value,
        timeout_secs: f64,
    ) -> Result<Value, ApiError>;
    fn identity_ptr(&self) -> usize;
}

struct EngineInner {
    current_scan: Option<Map<String, Value>>,
    active_request_id: Option<String>,
    reader_epoch: Option<Instant>,
    reset_epoch: u64,
    submitted_request_id: Option<String>,
    last_completed_at: f64,
}

pub type AgentGetter = Arc<dyn Fn() -> Option<Arc<dyn ScanSubmitter>> + Send + Sync>;
pub type CommandGetter = Arc<dyn Fn() -> Option<ActiveCommand> + Send + Sync>;
pub type CommandConsumer = Arc<dyn Fn(Option<&str>) -> Option<ActiveCommand> + Send + Sync>;
pub type EnsurePluginFn = Arc<dyn Fn() + Send + Sync>;
pub type PayloadBuilder = Arc<dyn Fn(&Map<String, Value>) -> Value + Send + Sync>;

pub struct HeadlessScannerEngine {
    ws_url: String,
    pub state: Arc<LocalState>,
    stop_flag: Arc<AtomicBool>,
    enabled_flag: Arc<AtomicBool>,
    inner: Mutex<EngineInner>,
    get_agent_fn: AgentGetter,
    get_active_command_fn: CommandGetter,
    consume_command_fn: CommandConsumer,
    ensure_plugin_fn: Option<EnsurePluginFn>,
    build_payload_fn: PayloadBuilder,
}

fn unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

impl HeadlessScannerEngine {
    pub fn new(
        ws_url: String,
        get_agent_fn: AgentGetter,
        get_active_command_fn: CommandGetter,
        consume_command_fn: CommandConsumer,
        ensure_plugin_fn: Option<EnsurePluginFn>,
        build_payload_fn: PayloadBuilder,
    ) -> Arc<Self> {
        Arc::new(Self {
            ws_url,
            state: Arc::new(LocalState::new()),
            stop_flag: Arc::new(AtomicBool::new(false)),
            enabled_flag: Arc::new(AtomicBool::new(true)),
            inner: Mutex::new(EngineInner {
                current_scan: None,
                active_request_id: None,
                reader_epoch: None,
                reset_epoch: 0,
                submitted_request_id: None,
                last_completed_at: 0.0,
            }),
            get_agent_fn,
            get_active_command_fn,
            consume_command_fn,
            ensure_plugin_fn,
            build_payload_fn,
        })
    }

    pub fn reset(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.current_scan = None;
            guard.active_request_id = None;
            guard.submitted_request_id = None;
            guard.reset_epoch += 1;
        }
        self.state.clear_last_card();
    }

    pub fn start(self: &Arc<Self>) {
        let engine_for_client = Arc::clone(self);
        let client = Hn212Client::new(
            self.ws_url.clone(),
            Arc::clone(&self.state),
            Arc::clone(&self.stop_flag),
            Arc::new(move |msg| engine_for_client.on_message(&msg)),
        );
        thread::spawn(move || client.run());

        if let Some(ensure_fn) = self.ensure_plugin_fn.clone() {
            let engine_for_wd = Arc::clone(self);
            thread::spawn(move || engine_for_wd.watchdog_loop(&*ensure_fn));
        }
    }

    pub fn set_enabled(&self, enabled: bool) {
        let was_enabled = self.enabled_flag.swap(enabled, Ordering::Relaxed);
        if was_enabled && !enabled {
            self.reset();
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled_flag.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    fn watchdog_loop(&self, ensure_plugin: &(dyn Fn() + Send + Sync)) {
        let mut retry_count = 0usize;
        let max_retries = 5usize;
        while !self.stop_flag.load(Ordering::Relaxed) {
            if !self.enabled_flag.load(Ordering::Relaxed) {
                retry_count = 0;
                self.sleep_interruptible(Duration::from_secs(2));
                continue;
            }
            let st = self.state.get();
            if !st.online {
                if retry_count < max_retries {
                    retry_count += 1;
                    ensure_plugin();
                } else {
                    self.sleep_interruptible(Duration::from_secs(10));
                    retry_count = 0;
                }
            } else {
                retry_count = 0;
            }

            if let Ok(mut guard) = self.inner.lock() {
                if guard.active_request_id.is_some() && (self.get_active_command_fn)().is_none() {
                    guard.current_scan = None;
                    guard.active_request_id = None;
                }
            }
            self.sleep_interruptible(Duration::from_secs(3));
        }
    }

    fn sleep_interruptible(&self, duration: Duration) {
        let end = Instant::now() + duration;
        while Instant::now() < end && !self.stop_flag.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn on_message(&self, message: &Value) {
        if !self.enabled_flag.load(Ordering::Relaxed) {
            return;
        }
        let Some(obj) = message.as_object() else {
            return;
        };
        let msg_id = match obj.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        let data = obj.get("data").and_then(|v| v.as_object());

        let completed: Option<(Map<String, Value>, String, u64)>;
        {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };

            let reader_epoch = self.state.get().connected_at;
            if reader_epoch != guard.reader_epoch {
                guard.current_scan = None;
                guard.active_request_id = None;
                guard.reader_epoch = reader_epoch;
            }

            let Some(active_cmd) = (self.get_active_command_fn)() else {
                guard.current_scan = None;
                guard.active_request_id = None;
                return;
            };
            let cmd_id = active_cmd.scan_request_id;
            if cmd_id.is_empty() || guard.submitted_request_id.as_deref() == Some(cmd_id.as_str()) {
                guard.current_scan = None;
                guard.active_request_id = None;
                return;
            }

            if let Some(ref prev_id) = guard.active_request_id {
                if prev_id != &cmd_id {
                    guard.current_scan = None;
                }
            }
            guard.active_request_id = Some(cmd_id.clone());

            if msg_id == "2" {
                if let Some(data_map) = data {
                    let new_id_code = data_map
                        .get("idCode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim();
                    if let Some(ref existing) = guard.current_scan {
                        let existing_id = existing
                            .get("idCode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        if !new_id_code.is_empty()
                            && !existing_id.is_empty()
                            && new_id_code != existing_id
                        {
                            guard.current_scan = None;
                        }
                    }

                    if guard.current_scan.is_none() {
                        let mut scan = Map::new();
                        scan.insert("scanId".to_string(), Value::String(Uuid::new_v4().to_string()));
                        scan.insert("scanRequestId".to_string(), Value::String(cmd_id.clone()));
                        scan.insert(
                            "scannedAt".to_string(),
                            Value::String(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)),
                        );
                        scan.insert("complete".to_string(), Value::Bool(false));
                        guard.current_scan = Some(scan);
                    }
                    if let Some(ref mut scan) = guard.current_scan {
                        for (k, v) in data_map {
                            scan.insert(k.clone(), v.clone());
                        }
                    }
                }
            } else if msg_id == "4" {
                if let Some(data_map) = data {
                    let valid_target = guard.current_scan.as_ref().map(|s| {
                        let has_id = s
                            .get("idCode")
                            .and_then(|v| v.as_str())
                            .map(|v| !v.is_empty())
                            .unwrap_or(false);
                        let same_req = s.get("scanRequestId").and_then(|v| v.as_str())
                            == Some(cmd_id.as_str());
                        has_id && same_req
                    });
                    if valid_target != Some(true) {
                        return;
                    }
                    let raw_b64 = data_map
                        .get("img_data")
                        .or_else(|| data_map.get("dg2"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if !raw_b64.is_empty() {
                        let normalized = if raw_b64.starts_with("data:") {
                            raw_b64.to_string()
                        } else {
                            format!("data:image/jpeg;base64,{raw_b64}")
                        };
                        if let Some(ref mut scan) = guard.current_scan {
                            scan.insert("photo".to_string(), Value::String(normalized.clone()));
                            scan.insert("photoDataUrl".to_string(), Value::String(normalized));
                        }
                    }
                }
            }

            if let Some(ref mut scan) = guard.current_scan {
                if scan.get("scanRequestId").and_then(|v| v.as_str()) == Some(cmd_id.as_str()) {
                    if let Some(val) = obj.get("ChipAuthen") {
                        let ok = val == &Value::Bool(true) || val.as_i64() == Some(1);
                        scan.insert("chipAuthenticated".to_string(), Value::Bool(ok));
                    }
                    if let Some(val) = obj.get("VerifySOD") {
                        let ok = val == &Value::Bool(true) || val.as_i64() == Some(1);
                        scan.insert("sodVerified".to_string(), Value::Bool(ok));
                    }
                }
            }

            let is_complete = guard
                .current_scan
                .as_ref()
                .map(|s| {
                    let non_empty = |k: &str| {
                        s.get(k)
                            .and_then(|v| v.as_str())
                            .map(|v| !v.is_empty())
                            .unwrap_or(false)
                    };
                    non_empty("personName") && non_empty("idCode") && non_empty("photo")
                })
                .unwrap_or(false);

            if is_complete {
                if let Some(mut scan) = guard.current_scan.take() {
                    scan.insert("complete".to_string(), Value::Bool(true));
                    guard.last_completed_at = unix_secs();
                    guard.active_request_id = None;
                    completed = Some((scan, cmd_id, guard.reset_epoch));
                } else {
                    completed = None;
                }
            } else {
                completed = None;
            }
        }

        if let Some((scan, expected_id, reset_epoch)) = completed {
            self.handle_completed_scan(&scan, &expected_id, reset_epoch);
        }
    }

    fn handle_completed_scan(
        &self,
        scan: &Map<String, Value>,
        expected_request_id: &str,
        reset_epoch: u64,
    ) {
        let Some(agent) = (self.get_agent_fn)() else {
            return;
        };
        let Some(command) = (self.consume_command_fn)(Some(expected_request_id)) else {
            return;
        };
        if command.scan_request_id.is_empty() {
            return;
        }
        {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            if guard.reset_epoch != reset_epoch {
                return;
            }
            guard.submitted_request_id = Some(command.scan_request_id.clone());
        }

        let deadline = (command.expires_at_ms as f64 / 1000.0).min(unix_secs() + SCAN_FRESHNESS_WINDOW_S);
        let payload = (self.build_payload_fn)(scan);

        for delay_ms in [0u64, 500, 1000] {
            if delay_ms > 0 {
                self.sleep_interruptible(Duration::from_millis(delay_ms));
                if self.stop_flag.load(Ordering::Relaxed) {
                    return;
                }
            }
            let remaining = deadline - unix_secs();
            if remaining <= 0.0 || self.stop_flag.load(Ordering::Relaxed) {
                return;
            }
            let current_agent_same = (self.get_agent_fn)()
                .map(|a| a.identity_ptr() == agent.identity_ptr())
                .unwrap_or(false);
            if !current_agent_same {
                return;
            }
            if let Ok(guard) = self.inner.lock() {
                if guard.reset_epoch != reset_epoch {
                    return;
                }
            }
            match agent.submit_scan(&command.scan_request_id, &payload, remaining.min(5.0)) {
                Ok(_) => return,
                Err(err) => {
                    let status = err.status.unwrap_or(0);
                    let retryable =
                        err.is_network_error || status == 408 || status == 429 || (500..600).contains(&status);
                    if !retryable {
                        return;
                    }
                }
            }
        }
    }
}
