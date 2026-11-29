//! Workstation DPAPI credential store, HTTPS JSON client, and background polling agent.

use std::env;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use reqwest::{Certificate, Method};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::Url;

use crate::camera::outbox::CameraOutbox;
use crate::scanner::headless_scanner::{ActiveCommand, ScanSubmitter};
use crate::scanner::local_secrets::{DpapiAdapter, RealDpapiAdapter};
use crate::scanner::local_storage::atomic_write_bytes;
use crate::scanner::security_push_store::SecurityPushStore;

#[derive(Debug, Clone)]
pub struct ApiError {
    pub message: String,
    pub status: Option<u16>,
    pub is_network_error: bool,
}

impl ApiError {
    pub fn value(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: None,
            is_network_error: false,
        }
    }

    pub fn http(status: u16, msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: Some(status),
            is_network_error: false,
        }
    }

    pub fn network(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: None,
            is_network_error: true,
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct WorkstationEnrollment {
    pub token: Option<String>,
    pub hotel_id: Option<String>,
    pub workstation_id: Option<String>,
    pub base_url: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub pending_revocation: bool,
}

pub struct WorkstationCredentialStore {
    pub path: PathBuf,
    adapter: Arc<dyn DpapiAdapter>,
}

impl WorkstationCredentialStore {
    pub fn new(path: PathBuf, adapter: Option<Arc<dyn DpapiAdapter>>) -> Self {
        Self {
            path,
            adapter: adapter.unwrap_or_else(|| Arc::new(RealDpapiAdapter)),
        }
    }

    pub fn save_enrollment(&self, enrollment: &WorkstationEnrollment) -> Result<(), ApiError> {
        let raw = serde_json::to_vec(enrollment)
            .map_err(|e| ApiError::value(format!("Lỗi mã hóa thông tin trạm: {e}")))?;
        let encrypted = self
            .adapter
            .protect(&raw)
            .map_err(|e| ApiError::value(e.to_string()))?;
        atomic_write_bytes(&self.path, &encrypted)
            .map_err(|e| ApiError::value(format!("Không ghi được thông tin trạm: {e}")))
    }

    pub fn save_token(
        &self,
        token: &str,
        hotel_id: Option<String>,
        workstation_id: Option<String>,
        base_url: Option<String>,
    ) -> Result<(), ApiError> {
        let enrollment = WorkstationEnrollment {
            token: Some(token.to_string()),
            hotel_id,
            workstation_id,
            base_url,
            disabled: false,
            pending_revocation: false,
        };
        self.save_enrollment(&enrollment)
    }

    pub fn load_enrollment(&self) -> Option<WorkstationEnrollment> {
        if !self.path.exists() {
            return None;
        }
        let encrypted = fs::read(&self.path).ok()?;
        let decrypted = self.adapter.unprotect(&encrypted).ok()?;
        let text = String::from_utf8(decrypted).ok()?;
        if let Ok(parsed) = serde_json::from_str::<WorkstationEnrollment>(&text) {
            return Some(parsed);
        }
        Some(WorkstationEnrollment {
            token: Some(text),
            ..Default::default()
        })
    }

    pub fn load(&self) -> Option<String> {
        self.load_enrollment().and_then(|e| e.token)
    }

    pub fn mark_pending_revocation(&self, base_url: Option<&str>) -> Result<(), ApiError> {
        let mut enrollment = self.load_enrollment().unwrap_or_default();
        enrollment.pending_revocation = true;
        enrollment.disabled = true;
        if let Some(u) = base_url {
            enrollment.base_url = Some(u.to_string());
        }
        self.save_enrollment(&enrollment)
    }

    pub fn is_pending_revocation(&self) -> bool {
        self.load_enrollment()
            .map(|e| e.pending_revocation)
            .unwrap_or(false)
    }

    pub fn is_disabled(&self) -> bool {
        self.load_enrollment()
            .map(|e| e.disabled || e.pending_revocation)
            .unwrap_or(false)
    }

    pub fn clear(&self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[must_use]
pub fn is_local_dev_mode() -> bool {
    #[cfg(any(debug_assertions, feature = "local-dev"))]
    {
        env::var("VIETSAGE_LOCAL_DEV").as_deref() == Ok("1")
    }
    #[cfg(not(any(debug_assertions, feature = "local-dev")))]
    {
        false
    }
}

#[must_use]
pub fn is_local_dev_host(host: &str) -> bool {
    let clean = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    clean == "localhost"
        || clean.ends_with(".localhost")
        || matches!(clean.as_str(), "127.0.0.1" | "::1")
}

fn resolve_ca_file(host: &str) -> Option<PathBuf> {
    if let Ok(ca_path) = env::var("VIETSAGE_CA_FILE") {
        let trimmed = ca_path.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if is_local_dev_mode() && is_local_dev_host(host) {
        if let Ok(profile) = env::var("USERPROFILE") {
            let portless_ca = PathBuf::from(profile).join(".portless").join("ca.pem");
            if portless_ca.is_file() {
                return Some(portless_ca);
            }
        }
    }
    None
}

pub fn request_json(
    url_str: &str,
    method: &str,
    token: Option<&str>,
    payload: Option<&Value>,
    timeout_secs: f64,
) -> Result<Value, ApiError> {
    let parsed = Url::parse(url_str).map_err(|_| ApiError::value("Địa chỉ VietSage không hợp lệ"))?;
    let host = parsed.host_str().unwrap_or("");
    if !parsed.username().is_empty() || parsed.password().is_some() || host.is_empty() {
        return Err(ApiError::value("Địa chỉ VietSage không hợp lệ"));
    }
    if parsed.scheme() == "https" {
        // OK
    } else if parsed.scheme() == "http"
        && (matches!(host, "127.0.0.1" | "::1" | "[::1]")
            || (is_local_dev_mode() && is_local_dev_host(host)))
    {
        // Loopback test HTTP or local-dev localhost/portless HTTP allowed
    } else {
        return Err(ApiError::value("Địa chỉ VietSage phải dùng HTTPS"));
    }

    let mut builder = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs_f64(timeout_secs.max(0.5)))
        .user_agent("VietSage-Biometric-Workstation/1.0");

    if parsed.scheme() == "https" {
        if let Some(ca_path) = resolve_ca_file(host) {
            let pem = fs::read(&ca_path).map_err(|_| {
                ApiError::value("Không đọc được chứng chỉ tin cậy của VietSage")
            })?;
            let cert = Certificate::from_pem(&pem).map_err(|_| {
                ApiError::value("Không đọc được chứng chỉ tin cậy của VietSage")
            })?;
            builder = builder.add_root_certificate(cert);
        }
    }

    let client = builder
        .build()
        .map_err(|e| ApiError::network(format!("Không khởi tạo được HTTP client: {e}")))?;

    let req_method = Method::from_bytes(method.as_bytes())
        .map_err(|_| ApiError::value(format!("HTTP method không hợp lệ: {method}")))?;
    let mut req = client
        .request(req_method, parsed)
        .header("Accept", "application/json");
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    if let Some(body) = payload {
        let bytes = serde_json::to_vec(body)
            .map_err(|e| ApiError::value(format!("Không mã hóa được JSON: {e}")))?;
        req = req
            .header("Content-Type", "application/json")
            .body(bytes);
    }

    let resp = req
        .send()
        .map_err(|e| ApiError::network(format!("Không kết nối được VietSage ({e})")))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .map_err(|e| ApiError::network(format!("Không đọc được phản hồi VietSage ({e})")))?;

    if !status.is_success() {
        let raw_body = String::from_utf8_lossy(&bytes[..bytes.len().min(16_384)]);
        let detail = serde_json::from_str::<Value>(&raw_body)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .or_else(|| v.get("message"))
                    .and_then(|m| m.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(ApiError::http(
            status.as_u16(),
            format!("VietSage từ chối ({}): {detail}", status.as_u16()),
        ));
    }

    let trimmed = std::str::from_utf8(&bytes).unwrap_or("").trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if bytes.len() > 262_144 {
        return Err(ApiError::value("VietSage trả về dữ liệu không hợp lệ"));
    }
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::value("VietSage trả về dữ liệu không hợp lệ"))?;
    if !val.is_object() {
        return Err(ApiError::value("VietSage trả về dữ liệu không hợp lệ"));
    }
    Ok(val)
}

#[derive(Debug, Clone)]
pub struct DisconnectResult {
    pub acknowledged: bool,
    pub pending: bool,
}

struct AgentState {
    status: String,
    last_auth_error: Option<String>,
}

pub struct WorkstationAgent {
    pub base_url: String,
    pub credential_store: Arc<WorkstationCredentialStore>,
    on_command: Arc<dyn Fn(Option<ActiveCommand>) + Send + Sync>,
    interval: Duration,
    event_store: Option<Arc<SecurityPushStore>>,
    camera_outbox: Option<Arc<CameraOutbox>>,
    stop_flag: Arc<AtomicBool>,
    revocation_lock: Mutex<()>,
    state: Mutex<AgentState>,
}

impl WorkstationAgent {
    pub fn new(
        base_url: &str,
        credential_store: Arc<WorkstationCredentialStore>,
        on_command: Arc<dyn Fn(Option<ActiveCommand>) + Send + Sync>,
        interval: Duration,
        event_store: Option<Arc<SecurityPushStore>>,
        camera_outbox: Option<Arc<CameraOutbox>>,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            credential_store,
            on_command,
            interval,
            event_store,
            camera_outbox,
            stop_flag: Arc::new(AtomicBool::new(false)),
            revocation_lock: Mutex::new(()),
            state: Mutex::new(AgentState {
                status: "online".to_string(),
                last_auth_error: None,
            }),
        }
    }

    pub fn status(&self) -> String {
        self.state
            .lock()
            .map(|s| s.status.clone())
            .unwrap_or_else(|_| "offline".to_string())
    }

    pub fn last_auth_error(&self) -> Option<String> {
        self.state.lock().ok().and_then(|s| s.last_auth_error.clone())
    }

    fn set_status(&self, status: &str, auth_error: Option<&str>) {
        if let Ok(mut s) = self.state.lock() {
            s.status = status.to_string();
            s.last_auth_error = auth_error.map(|e| e.to_string());
        }
    }

    pub fn pair(&self, code: &str) -> Result<String, ApiError> {
        let result = request_json(
            &format!("{}/api/biometric-workstations/pair", self.base_url),
            "POST",
            None,
            Some(&json!({ "code": code })),
            10.0,
        )?;
        let token = result
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::value("Thiếu token từ VietSage"))?;
        let hotel_id = result
            .get("hotelId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        self.credential_store
            .save_token(token, hotel_id.clone(), None, Some(self.base_url.clone()))?;
        self.set_status("online", None);
        Ok(hotel_id.unwrap_or_default())
    }

    pub fn enroll(&self, code: &str, verifier: &str) -> Result<Value, ApiError> {
        let result = request_json(
            &format!("{}/api/biometric-workstations/enroll", self.base_url),
            "POST",
            None,
            Some(&json!({ "code": code, "verifier": verifier })),
            10.0,
        )?;
        let token = result
            .get("token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::value("Thiếu token từ VietSage"))?;
        let hotel_id = result
            .get("hotelId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let workstation_id = result
            .get("workstationId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        self.credential_store.save_token(
            token,
            hotel_id,
            workstation_id,
            Some(self.base_url.clone()),
        )?;
        self.set_status("online", None);
        Ok(result)
    }

    pub fn disconnect(&self) -> DisconnectResult {
        let _guard = self
            .revocation_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.set_status("disconnected", None);
        if self.credential_store.load().is_none() {
            self.credential_store.clear();
            return DisconnectResult {
                acknowledged: true,
                pending: false,
            };
        }
        let _ = self
            .credential_store
            .mark_pending_revocation(Some(&self.base_url));
        (self.on_command)(None);
        let acknowledged = self.retry_pending_disconnect_locked();
        DisconnectResult {
            acknowledged,
            pending: !acknowledged,
        }
    }

    pub fn retry_pending_disconnect(&self) -> bool {
        let _guard = self
            .revocation_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.retry_pending_disconnect_locked()
    }

    fn retry_pending_disconnect_locked(&self) -> bool {
        let Some(enrollment) = self.credential_store.load_enrollment() else {
            return true;
        };
        if !enrollment.pending_revocation {
            return true;
        }
        let base_url = enrollment
            .base_url
            .as_deref()
            .unwrap_or(&self.base_url)
            .trim_end_matches('/');
        if let Some(ref token) = enrollment.token {
            match request_json(
                &format!("{base_url}/api/biometric-workstations/current"),
                "DELETE",
                Some(token),
                None,
                10.0,
            ) {
                Ok(_) => {}
                Err(err) if err.status == Some(401) => {}
                Err(_) => return false,
            }
        }
        self.credential_store.clear();
        true
    }

    pub fn submit(
        &self,
        scan_request_id: &str,
        payload: &Value,
        timeout_secs: f64,
    ) -> Result<Value, ApiError> {
        let token = self
            .credential_store
            .load()
            .filter(|_| !self.credential_store.is_disabled())
            .ok_or_else(|| ApiError::value("Trạm chưa kết nối VietSage"))?;
        request_json(
            &format!(
                "{}/api/biometric-workstations/scans/{scan_request_id}/complete",
                self.base_url
            ),
            "POST",
            Some(&token),
            Some(payload),
            timeout_secs,
        )
    }

    pub fn upload_recognition(&self, payload: &Value) -> Result<Value, ApiError> {
        let token = self
            .credential_store
            .load()
            .filter(|_| !self.credential_store.is_disabled())
            .ok_or_else(|| ApiError::value("Trạm chưa ghép nối VietSage"))?;
        let mut safe = payload.clone();
        if let Some(map) = safe.as_object_mut() {
            map.remove("hotelId");
        }
        request_json(
            &format!("{}/api/biometric-workstations/recognitions", self.base_url),
            "POST",
            Some(&token),
            Some(&safe),
            10.0,
        )
    }

    pub fn poll_command(&self, token: &str) -> Result<(), ApiError> {
        let resp = request_json(
            &format!("{}/api/biometric-workstations/commands", self.base_url),
            "GET",
            Some(token),
            None,
            10.0,
        )?;
        if !self.credential_store.is_disabled()
            && self.credential_store.load().as_deref() == Some(token)
        {
            let cmd = resp.get("command").and_then(|c| {
                let id = c.get("scanRequestId")?.as_str()?.to_string();
                let exp = c.get("expiresAt")?.as_i64()?;
                Some(ActiveCommand {
                    scan_request_id: id,
                    expires_at_ms: exp,
                })
            });
            (self.on_command)(cmd);
        }
        Ok(())
    }

    pub fn upload_camera_events(
        &self,
        events: &[Value],
        timeout_secs: f64,
    ) -> Result<Value, ApiError> {
        let token = self
            .credential_store
            .load()
            .filter(|_| !self.credential_store.is_disabled())
            .ok_or_else(|| ApiError::value("Trạm chưa ghép nối VietSage"))?;
        request_json(
            &format!("{}/api/camera-events/batch", self.base_url),
            "POST",
            Some(&token),
            Some(&json!({ "events": events })),
            timeout_secs,
        )
    }

    pub fn drain_events(&self) -> Result<(), ApiError> {
        let Some(ref store) = self.event_store else {
            return Ok(());
        };
        for ev in store.get_pending_events(50) {
            let val = serde_json::to_value(&ev)
                .map_err(|e| ApiError::value(e.to_string()))?;
            self.upload_recognition(&val)?;
            store.ack_event_uploaded(&ev.provider_event_id);
        }
        Ok(())
    }

    pub fn drain_camera_events(
        &self,
        now: Option<DateTime<Utc>>,
        batch_size: i64,
    ) -> Result<usize, ApiError> {
        let Some(ref outbox) = self.camera_outbox else {
            return Ok(0);
        };
        let current = now.unwrap_or_else(Utc::now);
        let pending = outbox
            .due(current, batch_size)
            .map_err(ApiError::value)?;
        if pending.is_empty() {
            return Ok(0);
        }
        let payloads: Vec<Value> = pending
            .iter()
            .map(|p| serde_json::to_value(p.event.to_payload()).unwrap_or(Value::Null))
            .collect();
        match self.upload_camera_events(&payloads, 10.0) {
            Ok(_) => {
                let ack_at = now.unwrap_or_else(Utc::now);
                for item in &pending {
                    let _ = outbox.acknowledge(&item.event.event_id, ack_at);
                }
                Ok(pending.len())
            }
            Err(err) => {
                let retry_at = now.unwrap_or_else(Utc::now);
                for item in &pending {
                    let _ = outbox.retry(&item.event.event_id, retry_at);
                }
                Err(err)
            }
        }
    }

    pub fn run(&self) {
        while !self.stop_flag.load(Ordering::Relaxed) {
            if self.credential_store.is_pending_revocation() {
                let _ = self.retry_pending_disconnect();
                self.sleep_interruptible((self.interval * 5).min(Duration::from_secs(10)));
                continue;
            }

            if let Some(token) = self.credential_store.load() {
                if !self.credential_store.is_disabled() {
                    match self.poll_command(&token) {
                        Ok(_) => self.set_status("online", None),
                        Err(err) => {
                            if matches!(err.status, Some(401 | 403)) {
                                self.set_status("unavailable", Some("Trạm chưa được VietSage xác thực"));
                                self.sleep_interruptible(
                                    (self.interval * 5).min(Duration::from_secs(10)),
                                );
                                continue;
                            }
                            self.set_status("offline", None);
                        }
                    }
                    if let Err(err) = self.drain_events() {
                        if err.status == Some(401) {
                            self.set_status("unavailable", Some("Trạm chưa được VietSage xác thực"));
                        }
                    }
                    if let Err(err) = self.drain_camera_events(None, 50) {
                        if err.status == Some(401) {
                            self.set_status("unavailable", Some("Trạm chưa được VietSage xác thực"));
                        }
                    }
                }
            }
            self.sleep_interruptible(self.interval);
        }
    }

    fn sleep_interruptible(&self, dur: Duration) {
        let steps = (dur.as_millis() / 100).max(1);
        for _ in 0..steps {
            if self.stop_flag.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }
}

impl ScanSubmitter for WorkstationAgent {
    fn submit_scan(
        &self,
        scan_request_id: &str,
        payload: &Value,
        timeout_secs: f64,
    ) -> Result<Value, ApiError> {
        self.submit(scan_request_id, payload, timeout_secs)
    }

    fn identity_ptr(&self) -> usize {
        self as *const WorkstationAgent as usize
    }
}
