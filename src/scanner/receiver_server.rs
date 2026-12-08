//! Local loopback HTTP control plane (127.0.0.1:8765) for VietSage Trạm lễ tân.
//!
//! Preserves 100% of endpoint paths, status codes, JSON shapes, and strict loopback
//! Host / Origin / Sec-Fetch-Site protection.

use std::env;
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::NaiveDate;
use rand::Rng;
use serde_json::{json, Map, Value};
use url::Url;

use crate::camera::inventory::CameraInventoryTracker;
use crate::camera::live::{LiveAnswerSubmitter, LiveSessionManager};
use crate::camera::outbox::CameraOutbox;
use crate::camera::photo_vault::PhotoVaultManager;
use crate::camera::photos::{
    legacy_desktop_photos_root, resolve_photos_root, PhotoContextStore, PhotoStore, PhotoWriter,
};
use crate::scanner::face_device_settings::FaceDeviceSettingsStore;
use crate::scanner::headless_scanner::{ActiveCommand, HeadlessScannerEngine, ScanSubmitter};
use crate::scanner::hn212_client::READER_STATE_FRESHNESS_S;
use crate::scanner::local_secrets::DpapiAdapter;
use crate::scanner::local_storage::{
    atomic_write_text, clear_disconnect_marker, mark_explicit_disconnect, migrate_legacy_data,
    DISCONNECT_MARKER,
};
use crate::scanner::pkce_flow::{build_device_connect_flow, ConnectFlow};
use crate::scanner::security_push_protocol::{
    validate_jpeg, validate_pin, DEFAULT_MAX_JPEG_BYTES,
};
use crate::scanner::security_push_server::{
    SecurityPushServer, DEFAULT_PUSH_HOST, DEFAULT_PUSH_PORT,
};
use crate::scanner::security_push_store::SecurityPushStore;
use crate::scanner::service_alerts::{CURSOR_FILE, ServiceAlertFeed};
use crate::scanner::workstation_client::{
    is_local_dev_host, is_local_dev_mode, request_json, WorkstationAgent,
    WorkstationCredentialStore, WorkstationEnrollment, FEATURE_CAMERA_INTEGRATION, FEATURE_CCCD_SCANNER,
};
use crate::updater::{UpdateManager, UpdaterConfig, APP_VERSION, DEFAULT_UPDATE_MANIFEST_URL};

pub const LISTEN_HOST: &str = "127.0.0.1";
pub const LISTEN_PORT: u16 = 8765;
pub const MAX_JSON_BYTES: usize = 1_048_576;
pub const DEFAULT_BASE_URL: &str = "https://vietsage.com";

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>VietSage Scanner</title>
  <style>
    body {
      margin: 0;
      background: #f8f5ee;
      color: #192e26;
      font: 16px/1.55 "Segoe UI", system-ui, sans-serif;
    }
    main {
      max-width: 36rem;
      margin: clamp(2rem, 12vh, 7rem) auto;
      padding: 0 1.5rem;
    }
    h1 {
      margin: 0 0 .75rem;
      font-size: clamp(1.75rem, 5vw, 2.25rem);
      line-height: 1.2;
      text-wrap: balance;
    }
    p {
      margin: 0;
      text-wrap: pretty;
    }
  </style>
</head>
<body>
  <main>
    <h1>VietSage Scanner</h1>
    <p>Mở VietSage Scanner từ khay hệ thống Windows để kiểm tra và kết nối máy quét.</p>
  </main>
</body>
</html>"#;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub struct WorkstationSettingsStore {
    pub path: PathBuf,
    local_dev_override: Option<bool>,
}

impl WorkstationSettingsStore {
    #[must_use]
    pub const fn new(path: PathBuf) -> Self {
        Self {
            path,
            local_dev_override: None,
        }
    }

    #[must_use]
    pub const fn new_with_local_dev(path: PathBuf, local_dev: bool) -> Self {
        Self {
            path,
            local_dev_override: Some(local_dev),
        }
    }

    fn effective_local_dev(&self) -> bool {
        self.local_dev_override.unwrap_or_else(is_local_dev_mode)
    }

    pub fn validate_stored_url(&self, value: &str) -> Result<String, String> {
        Self::validate_base_url_with_dev(value, self.effective_local_dev())
    }

    pub fn validate_base_url(value: &str) -> Result<String, String> {
        Self::validate_base_url_with_dev(value, is_local_dev_mode())
    }

    pub fn validate_base_url_with_dev(value: &str, local_dev: bool) -> Result<String, String> {
        let parsed = Url::parse(value.trim())
            .map_err(|_| "Địa chỉ VietSage phải là URL HTTPS".to_string())?;
        let host = parsed.host_str().unwrap_or("");
        let scheme = parsed.scheme();
        if host.is_empty() || !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("Địa chỉ VietSage phải là URL HTTPS".to_string());
        }
        let scheme_ok =
            scheme == "https" || (local_dev && scheme == "http" && is_local_dev_host(host));
        if !scheme_ok {
            return Err("Địa chỉ VietSage phải là URL HTTPS".to_string());
        }
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if !local_dev
            && let Ok(ip) = clean_host.parse::<IpAddr>()
            && ip.is_loopback()
        {
            return Err("VietSage không được dùng localhost".to_string());
        }
        if let Some(port) = parsed.port() {
            Ok(format!("{scheme}://{host}:{port}"))
        } else {
            Ok(format!("{scheme}://{host}"))
        }
    }

    pub fn save_base_url(&self, value: &str) -> Result<String, String> {
        let origin = self.validate_stored_url(value)?;
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let payload =
            serde_json::to_string(&json!({ "baseUrl": origin })).map_err(|e| e.to_string())?;
        atomic_write_text(&self.path, &payload).map_err(|e| e.to_string())?;
        Ok(origin)
    }

    #[must_use]
    pub fn load_base_url(&self) -> Option<String> {
        if is_local_dev_mode()
            && let Ok(env_url) = env::var("VIETSAGE_BASE_URL")
            && !env_url.trim().is_empty()
        {
            return Some(env_url.trim().to_string());
        }
        if self.path.exists()
            && let Ok(raw) = fs::read_to_string(&self.path)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && let Some(s) = v.get("baseUrl").and_then(Value::as_str)
            && !s.is_empty()
        {
            return Some(s.to_string());
        }
        env::var("VIETSAGE_BASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn clear(&self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[must_use]
pub fn is_port_in_use(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

#[must_use]
pub fn probe_tcp(ip: &str, port: u16, timeout: Duration) -> bool {
    let addr_str = format!("{ip}:{port}");
    let Ok(mut addrs) = std::net::ToSocketAddrs::to_socket_addrs(&addr_str) else {
        return false;
    };
    let Some(sock) = addrs.next() else {
        return false;
    };
    TcpStream::connect_timeout(&sock, timeout).is_ok()
}

fn iso_date(value: Option<&str>) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    for fmt in ["%d/%m/%Y", "%Y-%m-%d"] {
        if let Ok(d) = NaiveDate::parse_from_str(raw, fmt) {
            return Some(d.format("%Y-%m-%d").to_string());
        }
    }
    None
}

fn iso_utc_z(value: Option<&str>) -> String {
    let raw = value.unwrap_or("").trim();
    if raw.is_empty() {
        return String::new();
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return dt
            .with_timezone(&chrono::Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    }
    raw.to_string()
}

fn encode_portrait(photo_data_url: Option<&str>) -> Option<Value> {
    let data = photo_data_url?.trim();
    if data.is_empty() {
        return None;
    }
    let (mime_type, raw_b64) = if data.starts_with("data:") {
        let (header, b64) = data.split_once(',')?;
        let mime = if header.contains("image/jpeg") {
            "image/jpeg"
        } else if header.contains("image/png") {
            "image/png"
        } else {
            return None;
        };
        (mime, b64)
    } else {
        ("image/jpeg", data)
    };
    let clean_b64: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
    if clean_b64.is_empty() {
        return None;
    }
    let decoded = STANDARD.decode(clean_b64.as_bytes()).ok()?;
    if decoded.len() > 512 * 1024 {
        return None;
    }
    Some(json!({
        "mimeType": mime_type,
        "base64": STANDARD.encode(&decoded),
    }))
}

#[must_use]
pub fn build_intake_payload(profile: &Map<String, Value>) -> Value {
    let str_field = |key: &str| -> String {
        profile
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };

    let mut guest = Map::new();
    guest.insert(
        "displayName".to_string(),
        Value::String(str_field("personName")),
    );
    guest.insert(
        "identityNumber".to_string(),
        Value::String(str_field("idCode")),
    );

    let opt_pairs: [(&str, Option<String>); 7] = [
        (
            "dateOfBirth",
            iso_date(profile.get("dateOfBirth").and_then(Value::as_str)),
        ),
        ("gender", Some(str_field("gender")).filter(|s| !s.is_empty())),
        (
            "nationality",
            Some(str_field("nationality")).filter(|s| !s.is_empty()),
        ),
        (
            "identityIssueDate",
            iso_date(profile.get("issueDate").and_then(Value::as_str)),
        ),
        (
            "identityExpiryDate",
            iso_date(profile.get("expiryDate").and_then(Value::as_str)),
        ),
        ("race", Some(str_field("race")).filter(|s| !s.is_empty())),
        (
            "residencePlace",
            Some(str_field("residencePlace")).filter(|s| !s.is_empty()),
        ),
    ];
    for (k, v) in opt_pairs {
        if let Some(val) = v {
            guest.insert(k.to_string(), Value::String(val));
        }
    }

    let mut verification = Map::new();
    if let Some(v) = profile.get("chipAuthenticated")
        && !v.is_null()
    {
        verification.insert(
            "chipAuthenticated".to_string(),
            Value::Bool(v == &Value::Bool(true)),
        );
    }
    if let Some(v) = profile.get("sodVerified")
        && !v.is_null()
    {
        verification.insert(
            "sodVerified".to_string(),
            Value::Bool(v == &Value::Bool(true)),
        );
    }

    let portrait = encode_portrait(
        profile
            .get("photo")
            .or_else(|| profile.get("photoDataUrl"))
            .and_then(Value::as_str),
    );

    let mut payload = Map::new();
    payload.insert("schemaVersion".to_string(), Value::Number(2.into()));
    payload.insert("transferId".to_string(), Value::String(str_field("scanId")));
    payload.insert(
        "capturedAt".to_string(),
        Value::String(iso_utc_z(profile.get("scannedAt").and_then(Value::as_str))),
    );
    payload.insert("guest".to_string(), Value::Object(guest));
    if !verification.is_empty() {
        payload.insert("verification".to_string(), Value::Object(verification));
    }
    if let Some(p) = portrait {
        payload.insert("portrait".to_string(), p);
    }
    Value::Object(payload)
}

struct WorkstationFeatures {
    token: String,
    scanner: bool,
    camera: bool,
}

pub struct ScannerRuntime {
    pub runtime_dir: PathBuf,
    pub listen_port: u16,
    pub adapter: Option<Arc<dyn DpapiAdapter>>,
    pub settings: Arc<WorkstationSettingsStore>,
    pub face_settings: Arc<FaceDeviceSettingsStore>,
    pub push_store: Arc<SecurityPushStore>,
    pub push_server: Arc<SecurityPushServer>,
    pub camera_outbox: Arc<CameraOutbox>,
    pub camera_inventory: Arc<CameraInventoryTracker>,
    pub live_session_manager: Arc<LiveSessionManager>,
    pub photo_vault: Arc<PhotoVaultManager>,
    pub photo_store: Option<Arc<PhotoStore>>,
    pub photo_context_store: Arc<PhotoContextStore>,
    pub photo_writer: Option<Arc<PhotoWriter>>,
    base_url: String,
    workstation_suspended: AtomicBool,
    workstation_features: Mutex<Option<WorkstationFeatures>>,
    workstation_transition: Mutex<()>,
    pub headless_engine: Arc<HeadlessScannerEngine>,
    pub updater: Arc<UpdateManager>,
    camera_enabled: Arc<AtomicBool>,
    camera_workstation_hotel: Mutex<Option<String>>,
    camera_workstation_id: Mutex<Option<String>>,
    pending_command: Arc<Mutex<Option<ActiveCommand>>>,
    agent: Arc<Mutex<Option<Arc<WorkstationAgent>>>>,
    plugin_process: Arc<Mutex<Option<Child>>>,
    workstation_flow: Arc<Mutex<Option<Arc<ConnectFlow>>>>,
    workstation_flow_error: Arc<Mutex<Option<String>>>,
    show_window_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    stop_flag: Arc<AtomicBool>,
}

impl ScannerRuntime {
    pub fn new(
        runtime_dir: PathBuf,
        listen_port: u16,
        adapter: Option<Arc<dyn DpapiAdapter>>,
        show_window_cb: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Arc<Self>, String> {
        Self::new_internal(runtime_dir, listen_port, adapter, show_window_cb, None)
    }

    pub fn new_for_test_origin(
        runtime_dir: PathBuf,
        listen_port: u16,
        adapter: Option<Arc<dyn DpapiAdapter>>,
        base_url: &str,
    ) -> Result<Arc<Self>, String> {
        Self::new_internal(runtime_dir, listen_port, adapter, None, Some(base_url))
    }

    fn new_internal(
        runtime_dir: PathBuf,
        listen_port: u16,
        adapter: Option<Arc<dyn DpapiAdapter>>,
        show_window_cb: Option<Arc<dyn Fn() + Send + Sync>>,
        test_origin: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        let _ = fs::create_dir_all(&runtime_dir);
        migrate_legacy_data(&runtime_dir, adapter.clone(), None);

        let settings = if let Some(origin) = test_origin {
            let s = WorkstationSettingsStore::new_with_local_dev(
                runtime_dir.join("workstation.json"),
                true,
            );
            s.save_base_url(origin)?;
            Arc::new(s)
        } else {
            Arc::new(WorkstationSettingsStore::new(
                runtime_dir.join("workstation.json"),
            ))
        };
        let face_settings = Arc::new(FaceDeviceSettingsStore::new(
            runtime_dir.join("face_devices.json"),
            adapter.clone(),
        ));
        let push_store = Arc::new(SecurityPushStore::open(
            &runtime_dir.join("security_push.db").to_string_lossy(),
        )?);
        let push_server = Arc::new(SecurityPushServer::new(
            DEFAULT_PUSH_HOST.to_string(),
            DEFAULT_PUSH_PORT,
            &runtime_dir,
            Arc::clone(&push_store),
        ));
        let camera_outbox = Arc::new(CameraOutbox::new(runtime_dir.join("camera_outbox.db"))?);
        let base_url = settings
            .load_base_url()
            .and_then(|url| settings.validate_stored_url(&url).ok())
            .unwrap_or_else(|| {
                if is_local_dev_mode() {
                    "https://vietsage.localhost".to_string()
                } else {
                    DEFAULT_BASE_URL.to_string()
                }
            });

        let pending_command: Arc<Mutex<Option<ActiveCommand>>> = Arc::new(Mutex::new(None));
        let agent: Arc<Mutex<Option<Arc<WorkstationAgent>>>> = Arc::new(Mutex::new(None));
        let plugin_process: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));

        let agent_for_engine = Arc::clone(&agent);
        let cmd_for_read = Arc::clone(&pending_command);
        let cmd_for_consume = Arc::clone(&pending_command);
        let plugin_for_engine = Arc::clone(&plugin_process);

        let headless_engine = HeadlessScannerEngine::new(
            "ws://127.0.0.1:8000".to_string(),
            Arc::new(move || {
                lock_unpoisoned(&agent_for_engine)
                    .clone()
                    .map(|a| a as Arc<dyn ScanSubmitter>)
            }),
            Arc::new(move || {
                lock_unpoisoned(&cmd_for_read)
                    .as_ref()
                    .filter(|c| c.expires_at_ms > now_ms())
                    .cloned()
            }),
            Arc::new(move |expected_id| {
                let mut guard = lock_unpoisoned(&cmd_for_consume);
                let valid = guard.as_ref().is_some_and(|c| c.expires_at_ms > now_ms());
                if !valid {
                    *guard = None;
                    return None;
                }
                if let Some(exp) = expected_id
                    && guard.as_ref().map(|c| c.scan_request_id.as_str()) != Some(exp)
                {
                    return None;
                }
                guard.take()
            }),
            Some(Arc::new(move || ensure_hn212_plugin_locked(&plugin_for_engine))),
            Arc::new(build_intake_payload),
        );

        headless_engine.set_enabled(false);

        let updater_cfg = if test_origin.is_some() {
            UpdaterConfig {
                enabled: false,
                current_version: APP_VERSION.to_string(),
                manifest_url: DEFAULT_UPDATE_MANIFEST_URL.to_string(),
                install_dir: runtime_dir.clone(),
                exe_path: runtime_dir.join("vietsage-station.exe"),
                runtime_dir: runtime_dir.clone(),
                listen_port,
                allow_http_loopback: true,
            }
        } else {
            UpdaterConfig::for_production(runtime_dir.clone(), listen_port).unwrap_or_else(|_| {
                UpdaterConfig {
                    enabled: false,
                    current_version: APP_VERSION.to_string(),
                    manifest_url: DEFAULT_UPDATE_MANIFEST_URL.to_string(),
                    install_dir: runtime_dir.clone(),
                    exe_path: runtime_dir.join("vietsage-station.exe"),
                    runtime_dir: runtime_dir.clone(),
                    listen_port,
                    allow_http_loopback: false,
                }
            })
        };
        let updater = UpdateManager::new(updater_cfg);
        let camera_inventory = Arc::new(CameraInventoryTracker::new());
        let live_session_manager = Arc::new(LiveSessionManager::new(Some(Arc::clone(&camera_inventory))));
        let default_photos_root = if test_origin.is_some() {
            runtime_dir.join("test-camera-images")
        } else {
            resolve_photos_root()
        };
        let legacy_roots = if test_origin.is_some() {
            Vec::new()
        } else {
            legacy_desktop_photos_root().into_iter().collect()
        };
        let photo_vault = Arc::new(PhotoVaultManager::new(
            runtime_dir.join("photo_vault.json"),
            default_photos_root,
            &legacy_roots,
            adapter.clone(),
        ));
        let photo_store = match PhotoStore::new_with_vault(
            Arc::clone(&photo_vault),
            runtime_dir.join("camera_photos.db"),
        ) {
            Ok(store) => Some(Arc::new(store)),
            Err(error) => {
                eprintln!("Không khởi tạo được kho ảnh camera: {error}");
                None
            }
        };
        let photo_context_store = Arc::new(PhotoContextStore::new());
        if let Some(ref store) = photo_store {
            let _ = store.cleanup_expired_photos(chrono::Utc::now());
        }
        let photo_writer = Some(Arc::new(PhotoWriter::new_with_outbox(
            photo_store.clone(),
            Some(Arc::clone(&camera_outbox)),
        )));

        Ok(Arc::new(Self {
            runtime_dir,
            listen_port,
            adapter,
            settings,
            face_settings,
            push_store,
            push_server,
            camera_outbox,
            camera_inventory,
            live_session_manager,
            photo_vault,
            photo_store,
            photo_context_store,
            photo_writer,
            base_url,
            workstation_suspended: AtomicBool::new(false),
            workstation_features: Mutex::new(None),
            workstation_transition: Mutex::new(()),
            headless_engine,
            updater,
            camera_enabled: Arc::new(AtomicBool::new(false)),
            camera_workstation_hotel: Mutex::new(None),
            camera_workstation_id: Mutex::new(None),
            pending_command,
            agent,
            plugin_process,
            workstation_flow: Arc::new(Mutex::new(None)),
            workstation_flow_error: Arc::new(Mutex::new(None)),
            show_window_cb,
            stop_flag: Arc::new(AtomicBool::new(false)),
        }))
    }

    pub fn ensure_hn212_plugin(&self) {
        ensure_hn212_plugin_locked(&self.plugin_process);
    }

    pub fn receive_command(&self, cmd: Option<ActiveCommand>) {
        *lock_unpoisoned(&self.pending_command) = cmd.filter(|c| c.expires_at_ms > now_ms());
    }

    #[must_use]
    pub fn workstation_store(&self) -> WorkstationCredentialStore {
        WorkstationCredentialStore::new(
            self.runtime_dir.join("workstation.dpapi"),
            self.adapter.clone(),
        )
    }

    #[must_use]
    pub fn camera_monitor_context(&self) -> (bool, Option<String>) {
        let hotel_id = lock_unpoisoned(&self.camera_workstation_hotel).clone();
        (self.camera_enabled.load(Ordering::Acquire), hotel_id)
    }

    #[must_use]
    pub fn camera_monitor_context_full(&self) -> (bool, Option<String>, Option<String>) {
        let hotel_id = lock_unpoisoned(&self.camera_workstation_hotel).clone();
        let workstation_id = lock_unpoisoned(&self.camera_workstation_id).clone();
        (
            self.camera_enabled.load(Ordering::Acquire),
            hotel_id,
            workstation_id,
        )
    }

    #[must_use]
    pub fn active_camera_enrollment(&self) -> Option<WorkstationEnrollment> {
        let enrollment = self.active_workstation_enrollment()?;
        self.features_for(&enrollment).1.then_some(enrollment)
    }

    fn active_workstation_enrollment(&self) -> Option<WorkstationEnrollment> {
        if self.workstation_suspended.load(Ordering::Acquire)
            || self.runtime_dir.join(DISCONNECT_MARKER).exists()
        {
            return None;
        }
        let enrollment = self.workstation_store().load_enrollment()?;
        if enrollment.disabled
            || enrollment.pending_revocation
            || enrollment.account_user_id.is_some()
            || enrollment.auth_session_id.is_some()
        {
            return None;
        }
        enrollment.token.as_deref().filter(|value| !value.is_empty())?;
        enrollment.hotel_id.as_deref().filter(|value| !value.is_empty())?;
        enrollment.workstation_id.as_deref().filter(|value| !value.is_empty())?;
        Some(enrollment)
    }

    fn features_for(&self, enrollment: &WorkstationEnrollment) -> (bool, bool) {
        lock_unpoisoned(&self.workstation_features)
            .as_ref()
            .filter(|features| Some(features.token.as_str()) == enrollment.token.as_deref())
            .map_or((false, false), |features| (features.scanner, features.camera))
    }

    pub fn redeem_photo_ticket(
        &self,
        ticket: &str,
    ) -> Result<(String, String), crate::scanner::workstation_client::ApiError> {
        if let Some(agent) = lock_unpoisoned(&self.agent).clone() {
            return agent.redeem_photo_ticket(ticket);
        }
        let base_url = self
            .settings
            .load_base_url()
            .unwrap_or_else(|| self.base_url.clone());
        let cred_store = Arc::new(self.workstation_store());
        let agent = WorkstationAgent::new(
            base_url.as_str(),
            cred_store,
            Arc::new(|_| {}),
            Duration::from_secs(1),
            None,
            None,
        );
        agent.redeem_photo_ticket(ticket)
    }

    #[must_use]
    pub fn effective_features(&self) -> (bool, bool) {
        self.active_workstation_enrollment()
            .as_ref()
            .map_or((false, false), |enrollment| self.features_for(enrollment))
    }

    pub fn sync_runtime_with_entitlements(self: &Arc<Self>) {
        let enrollment = self.active_workstation_enrollment();
        let (can_scanner, can_camera) = enrollment
            .as_ref()
            .map_or((false, false), |enrollment| self.features_for(enrollment));

        self.headless_engine.set_enabled(can_scanner);
        let was_camera_enabled = self.camera_enabled.swap(can_camera, Ordering::AcqRel);
        *lock_unpoisoned(&self.camera_workstation_hotel) =
            enrollment.as_ref().and_then(|enrollment| enrollment.hotel_id.clone());
        *lock_unpoisoned(&self.camera_workstation_id) =
            enrollment.as_ref().and_then(|enrollment| enrollment.workstation_id.clone());

        if !can_scanner {
            self.receive_command(None);
            self.headless_engine.reset();
        }
        if was_camera_enabled && !can_camera {
            let _ = self.camera_outbox.clear_all_pending();
            self.camera_inventory.reset();
            self.live_session_manager.close_all();
        }

        let store = self.workstation_store();
        if enrollment.is_some() || store.is_pending_revocation() {
            if lock_unpoisoned(&self.agent).is_none() {
                let base_url = store
                    .load_enrollment()
                    .and_then(|enrollment| enrollment.base_url)
                    .and_then(|url| self.settings.validate_stored_url(&url).ok())
                    .unwrap_or_else(|| self.base_url.clone());
                self.start_agent(&base_url, None);
            }
        } else if let Some(old) = lock_unpoisoned(&self.agent).take() {
            old.stop();
        }
    }

    fn clear_workstation_data(&self) {
        *lock_unpoisoned(&self.workstation_features) = None;
        let _ = fs::remove_file(self.runtime_dir.join(CURSOR_FILE));
        let _ = self.camera_outbox.clear_all_pending();
        self.camera_inventory.reset();
        self.photo_context_store.clear();
        self.live_session_manager.close_all();
        self.push_store.clear_pending_events();
    }

    fn handle_workstation_auth_rejected(self: &Arc<Self>, token: &str) {
        let _transition = lock_unpoisoned(&self.workstation_transition);
        if self.active_workstation_enrollment()
            .is_some_and(|enrollment| enrollment.token.as_deref() == Some(token))
        {
            self.workstation_store().clear();
            self.clear_workstation_data();
            *lock_unpoisoned(&self.workstation_flow_error) = Some(
                "Trạm không còn được VietSage xác thực. Vui lòng ghép lại tại khách sạn."
                    .to_string(),
            );
            self.sync_runtime_with_entitlements();
        }
    }

    pub fn make_agent(self: &Arc<Self>, base_url: &str) -> Arc<WorkstationAgent> {
        let cred_store = Arc::new(self.workstation_store());
        let cmd_slot = Arc::clone(&self.pending_command);
        let weak_feat = Arc::downgrade(self);
        let on_features: crate::scanner::workstation_client::OnFeaturesFn =
            Arc::new(move |token, features| {
                if let Some(rt) = weak_feat.upgrade() {
                    let _transition = lock_unpoisoned(&rt.workstation_transition);
                    if rt.active_workstation_enrollment()
                        .is_some_and(|enrollment| enrollment.token.as_deref() == Some(token))
                    {
                        *lock_unpoisoned(&rt.workstation_features) = Some(WorkstationFeatures {
                            token: token.to_owned(),
                            scanner: features.iter().any(|feature| feature == FEATURE_CCCD_SCANNER),
                            camera: features.iter().any(|feature| feature == FEATURE_CAMERA_INTEGRATION),
                        });
                        rt.sync_runtime_with_entitlements();
                    }
                }
            });
        let weak_auth = Arc::downgrade(self);
        let on_auth_rejected: crate::scanner::workstation_client::OnAuthRejectedFn =
            Arc::new(move |token| {
                if let Some(rt) = weak_auth.upgrade() {
                    rt.handle_workstation_auth_rejected(token);
                }
            });
        let live_mgr = Arc::clone(&self.live_session_manager);
        let agent = Arc::new(
            WorkstationAgent::new(
                base_url,
                cred_store,
                Arc::new(move |cmd| {
                    *lock_unpoisoned(&cmd_slot) = cmd.filter(|c| c.expires_at_ms > now_ms());
                }),
                Duration::from_secs(1),
                Some(Arc::clone(&self.push_store)),
                Some(Arc::clone(&self.camera_outbox)),
            )
            .with_entitlement_hooks(
                Arc::clone(&self.camera_enabled),
                on_features,
                on_auth_rejected,
            )
            .with_inventory_tracker(Some(Arc::clone(&self.camera_inventory)))
            .with_live_session_manager(Some(Arc::clone(&live_mgr)))
            .with_photo_context_store(Some(Arc::clone(&self.photo_context_store))),
        );
        live_mgr.set_submitter(Arc::clone(&agent) as Arc<dyn LiveAnswerSubmitter>);
        agent
    }

    pub fn start_agent(
        self: &Arc<Self>,
        base_url: &str,
        existing: Option<Arc<WorkstationAgent>>,
    ) -> Arc<WorkstationAgent> {
        let new_agent = existing.unwrap_or_else(|| self.make_agent(base_url));
        {
            let mut guard = lock_unpoisoned(&self.agent);
            if let Some(old) = guard.take() {
                old.stop();
            }
            *guard = Some(Arc::clone(&new_agent));
        }
        let run_agent = Arc::clone(&new_agent);
        thread::spawn(move || run_agent.run());
        new_agent
    }

    pub fn start_background_services(self: &Arc<Self>, rt_handle: &tokio::runtime::Handle) {
        self.push_server.start(rt_handle);
        self.sync_runtime_with_entitlements();
        self.headless_engine.start();

        if self.updater.config().enabled {
            let weak_upd = Arc::downgrade(self);
            let stop_upd = Arc::clone(&self.stop_flag);
            thread::spawn(move || {
                for _ in 0..40 {
                    if stop_upd.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                loop {
                    if let Some(rt) = weak_upd.upgrade() {
                        let _ = rt.updater.check_and_prepare(false);
                    } else {
                        return;
                    }
                    for _ in 0..216_000 {
                        if stop_upd.load(Ordering::Relaxed) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            });
        }
    }

    pub fn start_service_alerts(
        self: &Arc<Self>,
        notify: impl Fn(&str, &str, bool) -> bool + Send + 'static,
    ) {
        let runtime = Arc::clone(self);
        thread::spawn(move || {
            let mut feed = ServiceAlertFeed::new(&runtime.runtime_dir);
            while !runtime.stop_flag.load(Ordering::Acquire) {
                let delay = runtime.poll_service_alerts(&mut feed, &notify);
                thread::sleep(delay);
            }
        });
    }

    fn poll_service_alerts(
        &self,
        feed: &mut ServiceAlertFeed,
        notify: &impl Fn(&str, &str, bool) -> bool,
    ) -> Duration {
        let interval = Duration::from_secs(3);
        let Some((base_url, token)) = self.service_alert_connection() else {
            return interval;
        };
        let scope = ServiceAlertFeed::scope(&base_url, &token);
        let Ok(batch) = feed.poll(&base_url, &token, &scope) else {
            return Duration::from_secs(15);
        };

        // Disconnect and rebind use the same lock. Never dispatch the old hotel's
        // notification after an in-flight request completes across a transition.
        let _transition = lock_unpoisoned(&self.workstation_transition);
        if self.stop_flag.load(Ordering::Acquire)
            || self.service_alert_connection().as_ref() != Some(&(base_url, token))
        {
            return interval;
        }
        if let Some((title, message, urgent)) = batch.notice()
            && !notify(&title, &message, urgent)
        {
            return interval;
        }
        feed.accept(scope, batch);
        interval
    }

    fn service_alert_connection(&self) -> Option<(String, String)> {
        let enrollment = self.active_workstation_enrollment()?;
        let base_url = enrollment
            .base_url
            .and_then(|url| self.settings.validate_stored_url(&url).ok())
            .unwrap_or_else(|| self.base_url.clone());
        Some((base_url, enrollment.token?))
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.headless_engine.stop();
        self.push_server.stop();
        if let Some(a) = lock_unpoisoned(&self.agent).take() {
            a.stop();
        }
    }

    pub fn open_vietsage(&self) {
        let _ = open::that(format!("{}/dangnhap", self.base_url));
    }

    pub fn clear_ui_errors(&self) {
        *lock_unpoisoned(&self.workstation_flow_error) = None;
    }

    pub fn device_connect_flow(self: &Arc<Self>) -> Result<String, String> {
        let _transition = lock_unpoisoned(&self.workstation_transition);
        let store = self.workstation_store();
        if store.is_pending_revocation() {
            return Err("Đang chờ VietSage xác nhận ngắt kết nối trạm cũ.".to_string());
        }
        if store.load().is_some() {
            return Err("Hãy ngắt kết nối trạm hiện tại trước khi kết nối lại.".to_string());
        }
        let flow = {
            let mut guard = lock_unpoisoned(&self.workstation_flow);
            if let Some(ref existing) = *guard {
                return Ok(existing.connect_url.clone());
            }
            let f = Arc::new(build_device_connect_flow(&self.base_url)?);
            *guard = Some(Arc::clone(&f));
            *lock_unpoisoned(&self.workstation_flow_error) = None;
            f
        };

        let rt_self = Arc::clone(self);
        let flow_clone = Arc::clone(&flow);
        let url_out = flow.connect_url.clone();
        thread::spawn(move || {
            let result = flow_clone.server.wait_for_callback(Duration::from_secs(120));
            let _transition = lock_unpoisoned(&rt_self.workstation_transition);
            if !lock_unpoisoned(&rt_self.workstation_flow)
                .as_ref()
                .is_some_and(|pending| Arc::ptr_eq(pending, &flow_clone))
            {
                return;
            }
            let error = match result {
                Ok(cb) => {
                    let agent = rt_self.make_agent(&rt_self.base_url);
                    match agent.enroll(&cb.code, &flow_clone.verifier) {
                        Ok(hotel_id) => {
                            let _ = rt_self.camera_outbox.clear_other_hotels(&hotel_id);
                            rt_self.push_store.clear_pending_for_other_hotels(&hotel_id);
                            let _ = rt_self.settings.save_base_url(&rt_self.base_url);
                            clear_disconnect_marker(&rt_self.runtime_dir);
                            rt_self.workstation_suspended.store(false, Ordering::Release);
                            rt_self.start_agent(&rt_self.base_url, Some(agent));
                            rt_self.sync_runtime_with_entitlements();
                            None
                        }
                        Err(err) if err.status == Some(409) => Some(
                            "Khách sạn đã có trạm. Hãy ngắt kết nối trạm cũ trước khi ghép trạm mới."
                                .to_string(),
                        ),
                        Err(err) => Some(err.message),
                    }
                }
                Err(error) => Some(error),
            };
            *lock_unpoisoned(&rt_self.workstation_flow_error) = error;
            *lock_unpoisoned(&rt_self.workstation_flow) = None;
        });

        Ok(url_out)
    }

    #[must_use]
    pub fn test_workstation_connection(&self) -> Value {
        let enrollment = self.active_workstation_enrollment();
        let base_url = enrollment
            .as_ref()
            .and_then(|enrollment| enrollment.base_url.as_deref())
            .and_then(|url| self.settings.validate_stored_url(url).ok())
            .unwrap_or_else(|| self.base_url.clone());
        let token = enrollment.and_then(|enrollment| enrollment.token);
        let clean = base_url.trim_end_matches('/');
        let res = if let Some(ref tok) = token {
            request_json(
                &format!("{clean}/api/biometric-workstations/commands"),
                "GET",
                Some(tok),
                None,
                5.0,
            )
        } else {
            request_json(&format!("{clean}/api/health"), "GET", None, None, 5.0)
        };
        match res {
            Ok(_) => json!({
                "ok": true,
                "baseUrl": base_url,
                "paired": token.is_some(),
                "message": format!("Kết nối HTTPS thành công tới VietSage ({base_url})")
            }),
            Err(err) => json!({
                "ok": false,
                "baseUrl": base_url,
                "paired": token.is_some(),
                "error": err.message
            }),
        }
    }

    #[must_use]
    pub fn face_readiness(&self) -> Value {
        let serials = self.push_store.list_recent_push_serials(300.0);
        let serial = serials.first().cloned();
        let device = serial
            .as_deref()
            .and_then(|sn| self.face_settings.get_device(sn));
        let tcp_sdk = device
            .as_ref()
            .is_some_and(|d| probe_tcp(&d.ip, d.tcp_port, Duration::from_millis(500)));
        let push_active = serial
            .as_deref()
            .and_then(|sn| self.push_store.get_last_push_seen(sn))
            .is_some();
        let push_listener = self.push_server.get_status().running;
        json!({
            "ready": push_listener && push_active && tcp_sdk,
            "pushListener": push_listener,
            "pushActive": push_active,
            "tcpSdk": tcp_sdk,
            "deviceId": serial,
        })
    }

    #[must_use]
    pub fn workstation_settings_json(&self) -> Value {
        let store = self.workstation_store();
        let enrollment = self.active_workstation_enrollment();
        let pending_revocation = store.is_pending_revocation();
        let (can_use_scanner, can_use_camera) = enrollment
            .as_ref()
            .map_or((false, false), |enrollment| self.features_for(enrollment));
        let (status, auth_error) = lock_unpoisoned(&self.agent)
            .as_ref()
            .map_or_else(
                || {
                    let status = if enrollment.is_some() { "connecting" } else { "offline" };
                    (status.to_string(), None)
                },
                |agent| (agent.status(), agent.last_auth_error()),
            );
        json!({
            "baseUrl": self.settings.load_base_url().and_then(|url| self.settings.validate_stored_url(&url).ok()),
            "serverUrl": self.base_url,
            "localDev": is_local_dev_mode(),
            "paired": enrollment.is_some(),
            "pendingRevocation": pending_revocation,
            "needsDisconnect": enrollment.is_none() && !pending_revocation && store.load().is_some(),
            "canUseScanner": can_use_scanner,
            "canUseCamera": can_use_camera,
            "status": status,
            "authError": auth_error,
            "hotelId": enrollment.as_ref().and_then(|enrollment| enrollment.hotel_id.clone()),
            "hotelName": enrollment.as_ref().and_then(|enrollment| enrollment.hotel_name.clone()),
            "workstationId": enrollment.as_ref().and_then(|enrollment| enrollment.workstation_id.clone()),
            "headlessActive": can_use_scanner,
            "connectionPending": lock_unpoisoned(&self.workstation_flow).is_some(),
            "connectionError": lock_unpoisoned(&self.workstation_flow_error).clone(),
            "appVersion": APP_VERSION,
            "updaterEnabled": self.updater.config().enabled,
            "update": self.updater.snapshot(),
        })
    }

    pub fn reader_health_json(&self) -> Value {
        json!({
            "pluginConnected": self.headless_engine.state.get().online,
            "cardRead": self.headless_engine.state.has_valid_reader_state(READER_STATE_FRESHNESS_S),
        })
    }

    pub fn disconnect_workstation(self: &Arc<Self>) -> (Value, StatusCode) {
        let _transition = lock_unpoisoned(&self.workstation_transition);
        *lock_unpoisoned(&self.workstation_flow) = None;
        *lock_unpoisoned(&self.workstation_flow_error) = None;
        self.workstation_suspended.store(true, Ordering::Release);
        let _ = mark_explicit_disconnect(&self.runtime_dir);
        self.camera_enabled.store(false, Ordering::Release);
        self.headless_engine.set_enabled(false);
        self.receive_command(None);
        self.headless_engine.reset();
        self.clear_workstation_data();

        let base_url = self
            .workstation_store()
            .load_enrollment()
            .and_then(|enrollment| enrollment.base_url)
            .and_then(|url| self.settings.validate_stored_url(&url).ok())
            .unwrap_or_else(|| self.base_url.clone());
        let existing_agent = lock_unpoisoned(&self.agent).clone();
        let target_agent = existing_agent
            .clone()
            .unwrap_or_else(|| self.make_agent(&base_url));
        let result = target_agent.disconnect();
        if !result.acknowledged && !result.pending {
            target_agent.stop();
            *lock_unpoisoned(&self.agent) = None;
            return (
                json!({
                    "error": "Chưa lưu được trạng thái ngắt kết nối. Hãy thử lại.",
                }),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
        let disconnected = result.acknowledged;
        if disconnected {
            target_agent.stop();
            *lock_unpoisoned(&self.agent) = None;
            self.sync_runtime_with_entitlements();
        } else if existing_agent.is_none() {
            self.start_agent(&base_url, Some(target_agent));
        }
        (
            json!({
                "paired": false,
                "reset": disconnected,
                "pendingRevocation": !disconnected,
            }),
            if disconnected {
                StatusCode::OK
            } else {
                StatusCode::ACCEPTED
            },
        )
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/", get(get_index))
            .route("/index.html", get(get_index))
            .route("/app", get(get_index))
            .route("/app/index.html", get(get_index))
            .route("/api/health", get(get_health))
            .route(
                "/api/workstation/test-connection",
                get(get_test_connection).post(post_test_connection),
            )
            .route("/api/face-readiness", get(get_face_readiness))
            .route("/api/face-devices", get(get_face_devices))
            .route(
                "/api/face-devices/:id",
                get(get_face_device_by_id).put(put_face_device),
            )
            .route("/api/face-devices/:id/connect", post(post_face_device_connect))
            .route("/api/face-push-serials", get(get_face_push_serials))
            .route("/api/face-push-state/:serial", get(get_face_push_state))
            .route("/api/face-station/tests", post(post_face_station_tests))
            .route("/api/face-enrollments", post(post_face_enrollments))
            .route("/api/events", get(get_events).delete(delete_events))
            .route("/api/profiles", get(get_profiles).post(post_profiles))
            .route("/api/reader-health", get(get_reader_health))
            .route(
                "/api/workstation/settings",
                get(get_workstation_settings).delete(delete_workstation_settings),
            )
            .route("/api/workstation/foreground", post(post_foreground))
            .route(
                "/api/workstation/connect-flow",
                post(post_workstation_connect_flow),
            )
            .route("/api/app/update/status", get(get_app_update_status))
            .route("/api/app/update/check", post(post_app_update_check))
            .route(
                "/api/camera/event-photo",
                post(post_camera_event_photo).options(options_camera_event_photo),
            )
            .route("/api/device/enroll", post(post_removed_mock))
            .route("/api/mock-event", post(post_removed_mock))
            .fallback(any_not_found)
            .with_state(Arc::clone(self))
    }
}

fn ensure_hn212_plugin_locked(slot: &Arc<Mutex<Option<Child>>>) {
    let mut guard = lock_unpoisoned(slot);
    if is_port_in_use(8000) {
        return;
    }
    if let Some(ref mut child) = *guard
        && child.try_wait().ok().flatten().is_none()
    {
        return;
    }
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(folder) = env::var(var) {
            let exe = PathBuf::from(folder)
                .join("HN212 Plugin")
                .join("HN212Plugin.exe");
            if exe.is_file() {
                let mut cmd = Command::new(&exe);
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const DETACHED_PROCESS: u32 = 0x0000_0008;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
                }
                if let Ok(child) = cmd.spawn() {
                    *guard = Some(child);
                    return;
                }
            }
        }
    }
}

/// Compact HTTP rejection error to keep `Result<T, ApiReject>` small on the stack (`mem-box-large-variant`).
struct ApiReject {
    status: StatusCode,
    message: &'static str,
}

impl ApiReject {
    fn into_response(self) -> Response {
        json_response(&json!({ "error": self.message }), self.status)
    }
}

fn json_response(payload: &Value, status: StatusCode) -> Response {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = (status, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

fn validate_loopback(headers: &HeaderMap, port: u16) -> Result<(), ApiReject> {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let allowed_1 = format!("127.0.0.1:{port}");
    let allowed_2 = format!("localhost:{port}");
    let host_ok = host == allowed_1 || host == allowed_2;
    let origin_ok = origin.is_empty() || origin == format!("http://{host}");
    let sfs_ok = !matches!(sec_fetch_site.as_str(), "cross-site" | "same-site");

    if !host_ok || !origin_ok || !sfs_ok {
        return Err(ApiReject {
            status: StatusCode::FORBIDDEN,
            message: "Yêu cầu phải đến từ ứng dụng Scanner trên máy này.",
        });
    }
    Ok(())
}

fn parse_json_object(body: &Bytes) -> Result<Map<String, Value>, ApiReject> {
    if body.is_empty() || body.len() > MAX_JSON_BYTES {
        return Err(ApiReject {
            status: StatusCode::BAD_REQUEST,
            message: "Payload không hợp lệ",
        });
    }
    let val: Value = serde_json::from_slice(body).map_err(|_| ApiReject {
        status: StatusCode::BAD_REQUEST,
        message: "Payload không hợp lệ",
    })?;
    val.as_object().cloned().ok_or(ApiReject {
        status: StatusCode::BAD_REQUEST,
        message: "Payload phải là object",
    })
}

async fn get_index(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let mut resp = Html(INDEX_HTML).into_response();
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );
    resp
}

async fn get_health(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let mut obj = Map::new();
    obj.insert("status".to_string(), Value::String("online".to_string()));
    obj.insert("mode".to_string(), Value::String("cccd-only".to_string()));
    obj.insert("version".to_string(), Value::String(APP_VERSION.to_string()));
    if st.show_window_cb.is_some() {
        obj.insert("interface".to_string(), Value::String("windows".to_string()));
    }
    json_response(&Value::Object(obj), StatusCode::OK)
}

async fn get_test_connection(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let res = tokio::task::spawn_blocking(move || st.test_workstation_connection())
        .await
        .unwrap_or_else(|_| json!({ "ok": false, "error": "Internal error" }));
    let status = if res.get("ok") == Some(&Value::Bool(true)) {
        StatusCode::OK
    } else if res
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("Chưa cấu hình"))
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::BAD_GATEWAY
    };
    json_response(&res, status)
}

async fn post_test_connection(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    get_test_connection(State(st), headers).await
}

async fn get_face_readiness(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let val = tokio::task::spawn_blocking(move || st.face_readiness())
        .await
        .unwrap_or_else(|_| json!({ "ready": false }));
    json_response(&val, StatusCode::OK)
}

async fn get_face_devices(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let list = tokio::task::spawn_blocking(move || {
        let now = now_secs();
        let devices = st.face_settings.list_devices();
        devices
            .into_iter()
            .map(|dev| {
                let tcp = probe_tcp(&dev.ip, dev.tcp_port, Duration::from_millis(500));
                let push_active = st
                    .push_store
                    .get_last_push_seen(&dev.device_id)
                    .is_some_and(|t| now - t < 300.0);
                json!({
                    "deviceId": dev.device_id,
                    "name": dev.name,
                    "ip": dev.ip,
                    "tcpPort": dev.tcp_port,
                    "pushPort": dev.push_port,
                    "hasCommunicationKey": dev.has_communication_key.unwrap_or(false),
                    "tcpReachable": tcp,
                    "keyAuth": "unavailable",
                    "pushActive": push_active,
                    "connected": tcp && push_active,
                })
            })
            .collect::<Vec<_>>()
    })
    .await
    .unwrap_or_default();
    json_response(&Value::Array(list), StatusCode::OK)
}

async fn get_face_device_by_id(
    State(st): State<Arc<ScannerRuntime>>,
    AxumPath(dev_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let res = tokio::task::spawn_blocking(move || {
        let dev = st.face_settings.get_device(&dev_id)?;
        let tcp = probe_tcp(&dev.ip, dev.tcp_port, Duration::from_millis(500));
        let push_active = st
            .push_store
            .get_last_push_seen(&dev_id)
            .is_some_and(|t| now_secs() - t < 300.0);
        Some(json!({
            "deviceId": dev.device_id,
            "name": dev.name,
            "ip": dev.ip,
            "tcpPort": dev.tcp_port,
            "pushPort": dev.push_port,
            "hasCommunicationKey": dev.has_communication_key.unwrap_or(false),
            "tcpReachable": tcp,
            "keyAuth": "unavailable",
            "pushActive": push_active,
            "connected": tcp && push_active,
        }))
    })
    .await
    .ok()
    .flatten();

    match res {
        Some(v) => json_response(&v, StatusCode::OK),
        None => json_response(
            &json!({ "error": "Thiết bị không tồn tại" }),
            StatusCode::NOT_FOUND,
        ),
    }
}

async fn put_face_device(
    State(st): State<Arc<ScannerRuntime>>,
    AxumPath(dev_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let payload = match parse_json_object(&body) {
        Ok(p) => p,
        Err(r) => return r.into_response(),
    };
    let name = payload.get("name").and_then(Value::as_str);
    let ip = payload
        .get("ip")
        .and_then(Value::as_str)
        .unwrap_or("192.168.55.11");
    let tcp_port = payload.get("tcpPort").and_then(Value::as_i64).unwrap_or(4370);
    let push_port = payload
        .get("pushPort")
        .and_then(Value::as_i64)
        .unwrap_or(18081);
    let comm_key = payload.get("communicationKey").and_then(Value::as_str);

    match st
        .face_settings
        .save_device(&dev_id, name, ip, tcp_port, push_port, comm_key)
    {
        Ok(saved) => json_response(
            &serde_json::to_value(saved).unwrap_or(Value::Null),
            StatusCode::OK,
        ),
        Err(err) => json_response(&json!({ "error": err }), StatusCode::BAD_REQUEST),
    }
}

async fn post_face_device_connect(
    State(st): State<Arc<ScannerRuntime>>,
    AxumPath(dev_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let res = tokio::task::spawn_blocking(move || {
        let dev = match st.face_settings.get_device(&dev_id) {
            Some(d) => d,
            None => st.face_settings.save_device(
                &dev_id,
                Some(&format!("Thiết bị {dev_id}")),
                "192.168.55.11",
                4370,
                18081,
                None,
            )?,
        };
        let tcp = probe_tcp(&dev.ip, dev.tcp_port, Duration::from_millis(500));
        let push_active = st
            .push_store
            .get_last_push_seen(&dev_id)
            .is_some_and(|t| now_secs() - t < 300.0);
        Ok::<Value, String>(json!({
            "deviceId": dev_id,
            "ip": dev.ip,
            "tcpPort": dev.tcp_port,
            "tcpReachable": tcp,
            "keyAuth": "unavailable",
            "pushSn": dev_id,
            "pushActive": push_active,
            "connected": tcp && push_active,
        }))
    })
    .await
    .unwrap_or_else(|_| Err("Internal error".to_string()));

    match res {
        Ok(v) => json_response(&v, StatusCode::OK),
        Err(err) => json_response(&json!({ "error": err }), StatusCode::BAD_REQUEST),
    }
}

async fn get_face_push_serials(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(
        &json!({ "serials": st.push_store.list_recent_push_serials(300.0) }),
        StatusCode::OK,
    )
}

async fn get_face_push_state(
    State(st): State<Arc<ScannerRuntime>>,
    AxumPath(serial): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let state = st.push_store.get_device_state(&serial);
    let push_active = state
        .last_push_seen
        .is_some_and(|t| now_secs() - t < 300.0);
    json_response(
        &json!({
            "deviceId": serial,
            "stage": state.stage,
            "pending": st.push_store.get_outstanding(&serial),
            "completedCount": state.completed_count,
            "error": state.error,
            "pushActive": push_active,
        }),
        StatusCode::OK,
    )
}

async fn post_face_station_tests(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let payload = match parse_json_object(&body) {
        Ok(p) => p,
        Err(r) => return r.into_response(),
    };
    let serial = payload
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if serial.is_empty() {
        return json_response(
            &json!({ "error": "Thiếu serial thiết bị PUSH" }),
            StatusCode::BAD_REQUEST,
        );
    }
    let push_ok = st
        .push_store
        .get_last_push_seen(serial)
        .is_some_and(|t| now_secs() - t < 300.0);
    if !push_ok {
        return json_response(
            &json!({ "error": "Thiết bị chưa kết nối Security PUSH" }),
            StatusCode::BAD_REQUEST,
        );
    }
    let pin = payload.get("pin").and_then(Value::as_str).unwrap_or("");
    let valid_pin = match validate_pin(pin) {
        Ok(p) => p,
        Err(e) => return json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    };
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let photo_b64 = payload
        .get("photo")
        .and_then(Value::as_str)
        .unwrap_or("")
        .replace("data:image/jpeg;base64,", "");
    let photo = match STANDARD.decode(photo_b64) {
        Ok(bytes) if validate_jpeg(&bytes, DEFAULT_MAX_JPEG_BYTES).is_ok() => bytes,
        _ => {
            return json_response(
                &json!({ "error": "Ảnh JPEG kiểm thử không hợp lệ" }),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    match st.push_store.enqueue(&valid_pin, name, &photo) {
        Ok(queue_id) => json_response(
            &json!({
                "deviceId": serial,
                "status": "queued",
                "queueId": queue_id,
                "hardwareCommanded": true,
            }),
            StatusCode::ACCEPTED,
        ),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn post_face_enrollments(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let payload = match parse_json_object(&body) {
        Ok(p) => p,
        Err(r) => return r.into_response(),
    };
    let serial = payload
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let Some(_device) = st.face_settings.get_device(&serial) else {
        return json_response(
            &json!({ "error": "Chưa lưu cấu hình thiết bị SenseFace" }),
            StatusCode::BAD_REQUEST,
        );
    };
    let push_ok = st
        .push_store
        .get_last_push_seen(&serial)
        .is_some_and(|t| now_secs() - t < 300.0);
    if !push_ok {
        return json_response(
            &json!({ "error": "Thiết bị chưa kết nối Security PUSH" }),
            StatusCode::BAD_REQUEST,
        );
    }
    let name = payload.get("name").and_then(Value::as_str).unwrap_or("");
    let photo_b64 = payload
        .get("photo")
        .and_then(Value::as_str)
        .unwrap_or("")
        .replace("data:image/jpeg;base64,", "");
    let photo = match STANDARD.decode(photo_b64) {
        Ok(bytes) if validate_jpeg(&bytes, DEFAULT_MAX_JPEG_BYTES).is_ok() => bytes,
        _ => {
            return json_response(
                &json!({ "error": "Ảnh JPEG kiểm thử không hợp lệ" }),
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let baseline = st.push_store.get_device_state(&serial).completed_count;
    let pin = format!("9{:08}", rand::thread_rng().gen_range(0..100_000_000_u32));
    match st.push_store.enqueue_face_only(&serial, &pin, name, &photo) {
        Ok(queue_id) => json_response(
            &json!({
                "deviceId": serial,
                "status": "queued",
                "queueId": queue_id,
                "hardwareCommanded": true,
                "pin": pin,
                "baselineCompletedCount": baseline,
                "userProvisionedVia": "push",
            }),
            StatusCode::ACCEPTED,
        ),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn get_events(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let events = st.push_store.get_events();
    json_response(
        &serde_json::to_value(events).unwrap_or_else(|_| Value::Array(Vec::new())),
        StatusCode::OK,
    )
}

async fn delete_events(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(
        &json!({ "deleted": 0, "scope": "events-cleared" }),
        StatusCode::OK,
    )
}

async fn get_profiles(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(&json!([]), StatusCode::OK)
}

async fn post_profiles(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    if let Err(r) = parse_json_object(&body) {
        return r.into_response();
    }
    json_response(
        &json!({ "accepted": true, "storage": "memory-only" }),
        StatusCode::ACCEPTED,
    )
}

async fn get_reader_health(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(&st.reader_health_json(), StatusCode::OK)
}

async fn get_workstation_settings(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(&st.workstation_settings_json(), StatusCode::OK)
}

async fn delete_workstation_settings(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let (val, status) = tokio::task::spawn_blocking(move || st.disconnect_workstation())
        .await
        .unwrap_or_else(|_| (json!({ "paired": false }), StatusCode::INTERNAL_SERVER_ERROR));
    json_response(&val, status)
}

async fn post_foreground(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    if let Some(ref cb) = st.show_window_cb {
        cb();
    }
    json_response(&json!({ "ok": true }), StatusCode::ACCEPTED)
}

async fn post_workstation_connect_flow(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let cred_store = st.workstation_store();
    if cred_store.is_pending_revocation() {
        return json_response(
            &json!({ "error": "Đang chờ VietSage xác nhận ngắt kết nối trạm cũ." }),
            StatusCode::CONFLICT,
        );
    }
    let result = tokio::task::spawn_blocking(move || st.device_connect_flow())
        .await
        .unwrap_or_else(|_| Err("Chưa thể mở phiên ghép trạm.".to_string()));
    match result {
        Ok(url) => json_response(&json!({ "connectUrl": url }), StatusCode::OK),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn get_app_update_status(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let snap = st.updater.snapshot();
    json_response(
        &serde_json::to_value(snap).unwrap_or(Value::Null),
        StatusCode::OK,
    )
}

async fn post_app_update_check(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let res = tokio::task::spawn_blocking(move || st.updater.check_and_prepare(true))
        .await
        .unwrap_or_else(|_| Err("Lỗi kiểm tra cập nhật nội bộ.".to_string()));
    match res {
        Ok(snap) => json_response(
            &serde_json::to_value(snap).unwrap_or(Value::Null),
            StatusCode::OK,
        ),
        Err(err) => json_response(&json!({ "error": err }), StatusCode::BAD_REQUEST),
    }
}

async fn any_not_found(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(
        &json!({ "error": "Không tìm thấy chức năng này." }),
        StatusCode::NOT_FOUND,
    )
}

async fn post_removed_mock(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(
        &json!({ "error": "Mô phỏng/nạp giả lập đã bị xóa. Hãy kết nối thiết bị SenseFace thực." }),
        StatusCode::NOT_FOUND,
    )
}

fn is_allowed_origin(origin: &str, configured_base: &str) -> bool {
    let origin_clean = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    if origin_clean.is_empty() {
        return false;
    }
    let Ok(base_url) = Url::parse(configured_base) else {
        return false;
    };
    let configured_origin = base_url.origin().ascii_serialization().to_ascii_lowercase();
    if origin_clean == configured_origin {
        return true;
    }

    if (is_local_dev_mode() || is_local_dev_host(base_url.host_str().unwrap_or("")))
        && (origin_clean == "https://vietsage.localhost"
            || origin_clean == "http://localhost:3000"
            || origin_clean == "http://127.0.0.1:3000"
            || origin_clean.starts_with("https://vietsage.localhost:"))
    {
        return true;
    }
    false
}

fn attach_cors_origin(headers: &mut HeaderMap, origin: &str) {
    if let Ok(val) = HeaderValue::from_str(origin) {
        headers.insert("access-control-allow-origin", val);
    }
    headers.insert("vary", HeaderValue::from_static("Origin"));
}

async fn options_camera_event_photo(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    let configured_base = st
        .settings
        .load_base_url()
        .unwrap_or_else(|| st.base_url.clone());

    if !is_allowed_origin(origin, &configured_base) {
        return (StatusCode::FORBIDDEN, "Forbidden origin").into_response();
    }

    let mut resp = StatusCode::NO_CONTENT.into_response();
    let h = resp.headers_mut();
    attach_cors_origin(h, origin);
    h.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("POST, OPTIONS"),
    );
    h.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("content-type, authorization, accept"),
    );
    h.insert(
        "access-control-max-age",
        HeaderValue::from_static("86400"),
    );
    if headers
        .get("access-control-request-private-network")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        h.insert(
            "access-control-allow-private-network",
            HeaderValue::from_static("true"),
        );
    }
    resp
}

async fn post_camera_event_photo(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let origin = headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim();
    let configured_base = st
        .settings
        .load_base_url()
        .unwrap_or_else(|| st.base_url.clone());

    if !is_allowed_origin(origin, &configured_base) {
        return (StatusCode::FORBIDDEN, "Forbidden origin").into_response();
    }

    if body.is_empty() || body.len() > 65536 {
        let mut resp = (StatusCode::BAD_REQUEST, "Payload quá lớn hoặc rỗng").into_response();
        attach_cors_origin(resp.headers_mut(), origin);
        return resp;
    }

    let val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            let mut resp = (StatusCode::BAD_REQUEST, "JSON không hợp lệ").into_response();
            attach_cors_origin(resp.headers_mut(), origin);
            return resp;
        }
    };

    let Some(obj) = val.as_object() else {
        let mut resp = (StatusCode::BAD_REQUEST, "JSON phải là object").into_response();
        attach_cors_origin(resp.headers_mut(), origin);
        return resp;
    };

    if obj.contains_key("path")
        || obj.contains_key("filePath")
        || obj.contains_key("file_path")
        || obj.contains_key("filename")
    {
        let mut resp = (StatusCode::BAD_REQUEST, "Không chấp nhận đường dẫn tệp").into_response();
        attach_cors_origin(resp.headers_mut(), origin);
        return resp;
    }

    let ticket = match obj.get("ticket").and_then(Value::as_str) {
        Some(t) if !t.trim().is_empty() => t.trim(),
        _ => {
            let mut resp = (StatusCode::BAD_REQUEST, "Thiếu ticket").into_response();
            attach_cors_origin(resp.headers_mut(), origin);
            return resp;
        }
    };

    let ticket = ticket.to_owned();
    let photo = tokio::task::spawn_blocking(move || {
        let enrollment = st.active_camera_enrollment().ok_or(StatusCode::FORBIDDEN)?;
        let (hotel_id, event_id) = st
            .redeem_photo_ticket(&ticket)
            .map_err(|_| StatusCode::FORBIDDEN)?;
        let current = st.active_camera_enrollment().ok_or(StatusCode::FORBIDDEN)?;
        if current.token != enrollment.token || current.hotel_id.as_deref() != Some(hotel_id.as_str()) {
            return Err(StatusCode::FORBIDDEN);
        }
        st.photo_store.as_ref().ok_or(StatusCode::SERVICE_UNAVAILABLE)?
            .resolve_photo(&hotel_id, &event_id)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
    })
    .await;

    let mut response = match photo {
        Ok(Ok(Some(jpeg_bytes))) => {
            let mut resp = jpeg_bytes.into_response();
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("image/jpeg"));
            resp
        }
        Ok(Ok(None)) => json_response(
            &json!({ "error": "Ảnh không còn trên trạm" }),
            StatusCode::NOT_FOUND,
        ),
        Ok(Err(StatusCode::FORBIDDEN)) => json_response(
            &json!({ "error": "Vé xem ảnh không hợp lệ hoặc đã hết hạn" }),
            StatusCode::FORBIDDEN,
        ),
        _ => json_response(
            &json!({ "error": "Trạm tạm thời không đọc được ảnh" }),
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    };
    let h = response.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    attach_cors_origin(h, origin);
    response
}
