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
    pub body: Option<Value>,
}

impl ApiError {
    pub fn value(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: None,
            is_network_error: false,
            body: None,
        }
    }

    pub fn http(status: u16, msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: Some(status),
            is_network_error: false,
            body: None,
        }
    }

    pub fn http_with_body(status: u16, msg: impl Into<String>, body: Option<Value>) -> Self {
        Self {
            message: msg.into(),
            status: Some(status),
            is_network_error: false,
            body,
        }
    }

    pub fn network(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            status: None,
            is_network_error: true,
            body: None,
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
    pub hotel_name: Option<String>,
    pub workstation_id: Option<String>,
    pub base_url: Option<String>,
    pub account_user_id: Option<String>,
    pub auth_session_id: Option<String>,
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
            hotel_name: None,
            workstation_id,
            base_url,
            account_user_id: None,
            auth_session_id: None,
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

fn is_unfriendly_error_message(msg: &str) -> bool {
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "unauthorized"
            | "forbidden"
            | "bad request"
            | "not found"
            | "conflict"
            | "too many requests"
            | "throttlerexception: too many requests"
            | "internal server error"
            | "bad gateway"
            | "service unavailable"
            | "gateway timeout"
            | "unprocessable entity"
            | "request timeout"
            | "internal error"
    ) {
        return true;
    }
    [
        "prisma",
        "postgres",
        "sqlstate",
        "does not exist",
        "column \"",
        "relation \"",
        "econnrefused",
        "etimedout",
        "enotfound",
        "traceback",
        "typeerror",
        "referenceerror",
        "syntaxerror",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn value_to_message(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Array(items) => {
            let parts: Vec<&str> = items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            (!parts.is_empty()).then(|| parts.join("; "))
        }
        _ => None,
    }
}

fn extract_clean_error_message(parsed: Option<&Value>) -> Option<String> {
    let root = parsed?;
    let candidates = [
        root.get("message"),
        root.get("data").and_then(|d| d.get("message")),
        root.get("error").and_then(|e| e.get("message")),
        root.get("error"),
    ];
    for candidate in candidates.into_iter().flatten() {
        if let Some(msg) = value_to_message(candidate)
            && !is_unfriendly_error_message(&msg)
        {
            return Some(msg);
        }
    }
    None
}

fn extract_error_code(parsed: Option<&Value>) -> Option<&str> {
    let root = parsed?;
    root.get("code")
        .or_else(|| root.get("data").and_then(|d| d.get("code")))
        .or_else(|| root.get("error"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn format_http_error(status: u16, body: Option<&Value>) -> String {
    if let Some(clean) = extract_clean_error_message(body) {
        return clean;
    }
    match extract_error_code(body) {
        Some("WORKSTATION_ALREADY_CONNECTED") => {
            return "Khách sạn đã có trạm hoạt động. Hãy ngắt kết nối hoặc thay thế trạm cũ."
                .to_string();
        }
        Some("AUTH_SCANNER_FORBIDDEN") => {
            return "Tài khoản này chưa được phân quyền sử dụng VietSage Trạm lễ tân."
                .to_string();
        }
        Some("SCANNER_AUTH_UNAVAILABLE") => {
            return "Dịch vụ xác thực VietSage tạm thời bận. Vui lòng thử lại sau ít giây."
                .to_string();
        }
        Some("INVALID_CREDENTIALS") => {
            return "Email hoặc mật khẩu không đúng.".to_string();
        }
        Some("AUTH_TICKET_INVALID" | "AUTH_TICKET_EXPIRED" | "AUTH_TICKET_ALREADY_USED") => {
            return "Liên kết xác thực đã hết hạn hoặc không hợp lệ. Vui lòng thử lại.".to_string();
        }
        _ => {}
    }
    match status {
        400 | 422 => "Thông tin gửi lên không hợp lệ. Vui lòng kiểm tra lại.".to_string(),
        401 => "Thông tin xác thực không đúng hoặc phiên làm việc đã hết hạn.".to_string(),
        403 => "Tài khoản hoặc khách sạn chưa được cấp quyền cho thao tác này.".to_string(),
        404 => "Không tìm thấy dữ liệu hoặc phiên làm việc tương ứng trên VietSage.".to_string(),
        409 => "Trạng thái hiện tại đang xung đột với dữ liệu trên VietSage.".to_string(),
        429 => "Bạn thử quá nhiều lần. Vui lòng đợi ít phút rồi thử lại.".to_string(),
        502..=504 => {
            "Máy chủ VietSage tạm thời chưa phản hồi. Vui lòng thử lại sau ít giây.".to_string()
        }
        500..=599 => format!(
            "Máy chủ VietSage đang gặp sự cố tạm thời (mã {status}). Vui lòng thử lại sau."
        ),
        _ => format!("Yêu cầu chưa được VietSage chấp nhận (mã {status})."),
    }
}

fn format_reqwest_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "Kết nối tới VietSage quá thời gian chờ. Vui lòng kiểm tra mạng và thử lại.".to_string()
    } else if err.is_connect() {
        "Không thể kết nối tới máy chủ VietSage. Hãy kiểm tra mạng hoặc dịch vụ đang chạy."
            .to_string()
    } else {
        "Mất kết nối khi trao đổi dữ liệu với VietSage. Vui lòng thử lại.".to_string()
    }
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
        .map_err(|_| ApiError::network("Không khởi tạo được kết nối mạng tới VietSage."))?;

    let req_method = Method::from_bytes(method.as_bytes())
        .map_err(|_| ApiError::value("Phương thức HTTP không hợp lệ"))?;
    let mut req = client
        .request(req_method, parsed)
        .header("Accept", "application/json");
    if let Some(t) = token {
        req = req.header("Authorization", format!("Bearer {t}"));
    }
    if let Some(body) = payload {
        let bytes = serde_json::to_vec(body)
            .map_err(|_| ApiError::value("Không thể đóng gói dữ liệu gửi lên VietSage."))?;
        req = req
            .header("Content-Type", "application/json")
            .body(bytes);
    }

    let resp = req
        .send()
        .map_err(|e| ApiError::network(format_reqwest_error(&e)))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .map_err(|e| ApiError::network(format_reqwest_error(&e)))?;

    if !status.is_success() {
        let raw_body = String::from_utf8_lossy(&bytes[..bytes.len().min(16_384)]);
        let parsed_err = serde_json::from_str::<Value>(&raw_body).ok();
        let message = format_http_error(status.as_u16(), parsed_err.as_ref());
        return Err(ApiError::http_with_body(
            status.as_u16(),
            message,
            parsed_err,
        ));
    }

    let trimmed = std::str::from_utf8(&bytes).unwrap_or("").trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    if bytes.len() > 262_144 {
        return Err(ApiError::value("Máy chủ VietSage trả về dữ liệu quá lớn."));
    }
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::value("Máy chủ VietSage trả về phản hồi không đúng định dạng."))?;
    if !val.is_object() {
        return Err(ApiError::value("Máy chủ VietSage trả về phản hồi không đúng định dạng."));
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

pub type OnFeaturesFn = Arc<dyn Fn(Option<String>, Vec<String>) + Send + Sync>;
pub type OnAuthRejectedFn = Arc<dyn Fn() + Send + Sync>;

pub struct WorkstationAgent {
    pub base_url: String,
    pub credential_store: Arc<WorkstationCredentialStore>,
    on_command: Arc<dyn Fn(Option<ActiveCommand>) + Send + Sync>,
    on_features: Option<OnFeaturesFn>,
    on_auth_rejected: Option<OnAuthRejectedFn>,
    camera_enabled: Arc<AtomicBool>,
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
            on_features: None,
            on_auth_rejected: None,
            camera_enabled: Arc::new(AtomicBool::new(true)),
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

    pub fn with_entitlement_hooks(
        mut self,
        camera_enabled: Arc<AtomicBool>,
        on_features: OnFeaturesFn,
        on_auth_rejected: OnAuthRejectedFn,
    ) -> Self {
        self.camera_enabled = camera_enabled;
        self.on_features = Some(on_features);
        self.on_auth_rejected = Some(on_auth_rejected);
        self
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
            if let Some(features_arr) = resp.get("enabledFeatures").and_then(Value::as_array) {
                let features: Vec<String> = features_arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
                if let Some(ref cb) = self.on_features {
                    let hotel_id = self
                        .credential_store
                        .load_enrollment()
                        .and_then(|e| e.hotel_id);
                    cb(hotel_id, features);
                }
            }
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
                                if let Some(ref cb) = self.on_auth_rejected {
                                    cb();
                                }
                                self.sleep_interruptible(
                                    (self.interval * 5).min(Duration::from_secs(10)),
                                );
                                continue;
                            }
                            self.set_status("offline", None);
                        }
                    }
                    self.handle_drain_result(self.drain_events());
                    if self.camera_enabled.load(Ordering::Relaxed) {
                        self.handle_drain_result(self.drain_camera_events(None, 50));
                    }
                }
            }
            self.sleep_interruptible(self.interval);
        }
    }

    fn handle_drain_result<T>(&self, res: Result<T, ApiError>) {
        if let Err(err) = res
            && matches!(err.status, Some(401 | 403))
        {
            self.set_status("unavailable", Some("Trạm chưa được VietSage xác thực"));
            if let Some(ref cb) = self.on_auth_rejected {
                cb();
            }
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
