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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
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
use crate::scanner::account_client::{
    AccountClient, AccountCredentialStore, AccountInfo, AccountSettings, AccountSettingsStore,
};
use crate::scanner::face_device_settings::FaceDeviceSettingsStore;
use crate::scanner::headless_scanner::{ActiveCommand, HeadlessScannerEngine, ScanSubmitter};
use crate::scanner::hn212_client::READER_STATE_FRESHNESS_S;
use crate::scanner::local_secrets::DpapiAdapter;
use crate::scanner::local_storage::{
    atomic_write_text, clear_disconnect_marker, mark_explicit_disconnect, migrate_legacy_data,
    DISCONNECT_MARKER,
};
use crate::scanner::pkce_flow::{build_account_connect_flow, build_device_connect_flow, ConnectFlow};
use crate::scanner::security_push_protocol::{
    validate_jpeg, validate_pin, DEFAULT_MAX_JPEG_BYTES,
};
use crate::scanner::security_push_server::{
    SecurityPushServer, DEFAULT_PUSH_HOST, DEFAULT_PUSH_PORT,
};
use crate::scanner::security_push_store::SecurityPushStore;
use crate::scanner::workstation_client::{
    is_local_dev_host, is_local_dev_mode, request_json, WorkstationAgent,
    WorkstationCredentialStore, WorkstationEnrollment,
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

#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkstationBindConflict {
    pub hotel_id: String,
    pub message: String,
    pub bound_by_email: Option<String>,
    pub bound_by_role_name: Option<String>,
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
    pub account_store: Arc<AccountCredentialStore>,
    pub account_settings: Arc<AccountSettingsStore>,
    pub account_client: Arc<AccountClient>,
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
    workstation_bind_conflict: Arc<Mutex<Option<WorkstationBindConflict>>>,
    account_flow: Arc<Mutex<Option<Arc<ConnectFlow>>>>,
    account_flow_error: Arc<Mutex<Option<String>>>,
    last_context_sync: Arc<Mutex<Option<Instant>>>,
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
        let account_store = Arc::new(AccountCredentialStore::new(
            runtime_dir.join("account.dpapi"),
            adapter.clone(),
        ));
        let account_settings = Arc::new(AccountSettingsStore::new(runtime_dir.join("account.json")));

        let account_base = if let Some(origin) = test_origin {
            settings
                .validate_stored_url(origin)
                .unwrap_or_else(|_| DEFAULT_BASE_URL.to_string())
        } else if is_local_dev_mode() {
            settings
                .load_base_url()
                .or_else(|| account_store.load().and_then(|c| c.base_url))
                .and_then(|u| settings.validate_stored_url(&u).ok())
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
        } else {
            account_store
                .load()
                .and_then(|c| c.base_url)
                .or_else(|| settings.load_base_url())
                .and_then(|u| settings.validate_stored_url(&u).ok())
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
        };
        let account_client = Arc::new(if test_origin.is_some() {
            AccountClient::new_with_local_dev(
                &account_base,
                Arc::clone(&account_store),
                Some(Arc::clone(&account_settings)),
                true,
            )
        } else {
            AccountClient::new(
                &account_base,
                Arc::clone(&account_store),
                Some(Arc::clone(&account_settings)),
            )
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
            account_store,
            account_settings,
            account_client,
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
            workstation_bind_conflict: Arc::new(Mutex::new(None)),
            account_flow: Arc::new(Mutex::new(None)),
            account_flow_error: Arc::new(Mutex::new(None)),
            last_context_sync: Arc::new(Mutex::new(None)),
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
        let account = self.account_client.get_account_info()?;
        let store = self.workstation_store();
        self.load_valid_enrollment_for(&account, &store)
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
            .unwrap_or_else(|| self.account_client.base_url.clone());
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

    fn load_valid_enrollment_for(
        &self,
        account: &AccountInfo,
        cred_store: &WorkstationCredentialStore,
    ) -> Option<WorkstationEnrollment> {
        if !account.is_logged_in {
            return None;
        }
        let enrollment = cred_store.load_enrollment()?;
        if enrollment.disabled || enrollment.pending_revocation {
            return None;
        }
        let expected_user = enrollment.account_user_id.as_deref()?;
        if account.user_id.as_deref() != Some(expected_user) {
            return None;
        }
        if let Some(ws_sid) = enrollment.auth_session_id.as_deref()
            && account.session_id.as_deref() != Some(ws_sid)
        {
            return None;
        }
        let hotel_id = enrollment.hotel_id.as_deref()?;
        if !account.hotels.is_empty() && !account.hotels.iter().any(|h| h.id == hotel_id) {
            return None;
        }
        Some(enrollment)
    }

    fn reconcile_workstation_for_account(&self, account: &AccountInfo) {
        let cred_store = self.workstation_store();
        if cred_store.is_pending_revocation() {
            return;
        }
        if cred_store.load_enrollment().is_some()
            && self.load_valid_enrollment_for(account, &cred_store).is_none()
        {
            cred_store.clear();
            let _ = self.camera_outbox.clear_all_pending();
            self.push_store.clear_pending_events();
            self.receive_command(None);
            self.headless_engine.reset();
        }
    }

    /// Attempt automatic workstation binding after a fresh login.
    /// Silently skips if: already bound, explicit disconnect marker present,
    /// no eligible hotel, or hotel features disabled.
    /// On 409 conflict (another PC holds the station), stores the conflict
    /// for UI display but does NOT auto-replace.
    fn try_auto_bind_workstation(self: &Arc<Self>, info: &AccountInfo) {
        // Skip if explicit disconnect marker exists (user clicked "Ngắt kết nối trạm")
        if self.runtime_dir.join(DISCONNECT_MARKER).exists() {
            return;
        }
        // Skip if already bound
        let cred_store = self.workstation_store();
        if self.load_valid_enrollment_for(info, &cred_store).is_some() {
            return;
        }
        // Skip if pending revocation
        if cred_store.is_pending_revocation() {
            return;
        }
        // Find target hotel
        let target_hotel_id = info
            .selected_hotel_id
            .clone()
            .or_else(|| info.hotels.first().map(|h| h.id.clone()));
        let Some(target_hotel_id) = target_hotel_id else {
            return;
        };
        // Check hotel has scanner or camera features
        let has_features = info
            .hotels
            .iter()
            .find(|h| h.id == target_hotel_id)
            .is_some_and(|h| h.has_scanner() || h.has_camera());
        if !has_features {
            return;
        }
        // Attempt bind (replaceExisting = false → never auto-replace another PC)
        let _ = self.bind_workstation_with_account(Some(target_hotel_id.as_str()), false);
    }

    #[must_use]
    pub fn effective_features(&self) -> (bool, bool) {
        let Some(account) = self.account_client.get_account_info() else {
            return (false, false);
        };
        if !account.is_logged_in {
            return (false, false);
        }
        let cred_store = self.workstation_store();
        let enrollment = self.load_valid_enrollment_for(&account, &cred_store);
        let bound_hotel_id = enrollment.as_ref().and_then(|e| e.hotel_id.as_deref());
        let Some(hotel) = account.hotel_for(bound_hotel_id) else {
            return (false, false);
        };
        (hotel.has_scanner(), hotel.has_camera())
    }

    pub fn sync_runtime_with_entitlements(self: &Arc<Self>) {
        let cred_store = self.workstation_store();
        let account = self.account_client.get_account_info();
        let logged_in = account.as_ref().is_some_and(|a| a.is_logged_in);
        let enrollment = account
            .as_ref()
            .and_then(|acc| self.load_valid_enrollment_for(acc, &cred_store));
        let (can_scanner, can_camera) = self.effective_features();

        self.headless_engine.set_enabled(logged_in && can_scanner);
        *lock_unpoisoned(&self.camera_workstation_hotel) =
            enrollment.as_ref().and_then(|enrollment| enrollment.hotel_id.clone());
        *lock_unpoisoned(&self.camera_workstation_id) = enrollment
            .as_ref()
            .and_then(|enrollment| enrollment.workstation_id.clone());
        self.camera_enabled
            .store(logged_in && can_camera, Ordering::Release);

        if !logged_in || !can_scanner {
            self.receive_command(None);
            self.headless_engine.reset();
        }

        if let Some(ref acc) = account
            && acc.is_logged_in
        {
            let active_hotel_id = enrollment
                .as_ref()
                .and_then(|e| e.hotel_id.as_deref())
                .or_else(|| acc.hotel_for(None).map(|h| h.id.as_str()));
            if let Some(hid) = active_hotel_id {
                let _ = self.camera_outbox.clear_other_hotels(hid);
                self.push_store.clear_pending_for_other_hotels(hid);
            }
            if !can_camera {
                let _ = self.camera_outbox.clear_all_pending();
                self.camera_inventory.reset();
            }
        }

        let pending_revocation = cred_store.is_pending_revocation();
        let want_agent =
            pending_revocation || (logged_in && enrollment.is_some() && (can_scanner || can_camera));

        if want_agent {
            let already_running = lock_unpoisoned(&self.agent).is_some();
            if !already_running {
                let base_url = enrollment
                    .as_ref()
                    .and_then(|e| e.base_url.clone())
                    .or_else(|| self.settings.load_base_url())
                    .unwrap_or_else(|| self.account_client.base_url.clone());
                if let Ok(origin) = self.settings.save_base_url(&base_url) {
                    self.start_agent(&origin, None);
                }
            }
        } else if let Some(old) = lock_unpoisoned(&self.agent).take() {
            old.stop();
        }
    }

    fn clear_local_session_artifacts(&self) {
        if let Some(old) = lock_unpoisoned(&self.agent).take() {
            old.stop();
        }
        self.headless_engine.set_enabled(false);
        self.camera_enabled.store(false, Ordering::Release);
        *lock_unpoisoned(&self.camera_workstation_hotel) = None;
        *lock_unpoisoned(&self.camera_workstation_id) = None;
        self.receive_command(None);
        self.headless_engine.reset();
        self.workstation_store().clear();
        let _ = self.camera_outbox.clear_all_pending();
        self.camera_inventory.reset();
        self.photo_context_store.clear();
        self.live_session_manager.close_all();
        self.push_store.clear_pending_events();
        *lock_unpoisoned(&self.workstation_flow) = None;
        *lock_unpoisoned(&self.workstation_bind_conflict) = None;
    }

    fn handle_workstation_auth_rejected(self: &Arc<Self>) {
        match self.account_client.fetch_account_context() {
            Ok(_) => {
                let cred_store = self.workstation_store();
                if !cred_store.is_pending_revocation() {
                    cred_store.clear();
                }
                if let Some(old) = lock_unpoisoned(&self.agent).take() {
                    old.stop();
                }
                self.receive_command(None);
                self.headless_engine.reset();
                let _ = self.camera_outbox.clear_all_pending();
                *lock_unpoisoned(&self.camera_workstation_hotel) = None;
                *lock_unpoisoned(&self.camera_workstation_id) = None;
                self.camera_inventory.reset();
                *lock_unpoisoned(&self.workstation_flow_error) = Some(
                    "Trạm đã bị ngắt kết nối hoặc thay thế từ VietSage.".to_string(),
                );
                self.sync_runtime_with_entitlements();
            }
            Err(err)
                if matches!(err.status, Some(401 | 403)) || !self.account_client.is_logged_in() =>
            {
                self.account_store.clear();
                self.clear_local_session_artifacts();
                *lock_unpoisoned(&self.account_flow_error) = Some(
                    if err.message.trim().is_empty() {
                        "Phiên đăng nhập đã hết hạn hoặc bị thu hồi. Vui lòng đăng nhập lại."
                            .to_string()
                    } else {
                        err.message
                    },
                );
                self.sync_runtime_with_entitlements();
            }
            Err(_) => {
                self.sync_runtime_with_entitlements();
            }
        }
    }

    #[must_use]
    pub fn make_agent(self: &Arc<Self>, base_url: &str) -> Arc<WorkstationAgent> {
        let cred_store = Arc::new(self.workstation_store());
        let cmd_slot = Arc::clone(&self.pending_command);
        let weak_feat = Arc::downgrade(self);
        let on_features: Arc<dyn Fn(Option<String>, Vec<String>) + Send + Sync> =
            Arc::new(move |hotel_id, features| {
                if let Some(rt) = weak_feat.upgrade() {
                    if let Some(hid) = hotel_id {
                        rt.account_client.update_hotel_features(&hid, &features);
                    }
                    rt.sync_runtime_with_entitlements();
                }
            });
        let weak_auth = Arc::downgrade(self);
        let on_auth_rejected: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(rt) = weak_auth.upgrade() {
                thread::spawn(move || rt.handle_workstation_auth_rejected());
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

        let weak_rt = Arc::downgrade(self);
        let stop = Arc::clone(&self.stop_flag);
        thread::spawn(move || {
            let mut ticks_since_context: u32 = 300;
            while !stop.load(Ordering::Relaxed) {
                let Some(rt) = weak_rt.upgrade() else {
                    return;
                };
                rt.account_client.maintain_session();
                if rt.account_client.is_logged_in() && ticks_since_context >= 300 {
                    ticks_since_context = 0;
                    match rt.account_client.fetch_account_context() {
                        Ok(acc) => {
                            rt.reconcile_workstation_for_account(&acc);
                            *lock_unpoisoned(&rt.last_context_sync) = Some(Instant::now());
                            *lock_unpoisoned(&rt.account_flow_error) = None;
                        }
                        Err(err) if matches!(err.status, Some(401 | 403)) => {
                            if err.status == Some(403) {
                                rt.account_store.clear();
                            }
                            rt.clear_local_session_artifacts();
                            *lock_unpoisoned(&rt.account_flow_error) = Some(err.message);
                        }
                        Err(_) => {}
                    }
                    rt.sync_runtime_with_entitlements();
                } else if !rt.account_client.is_logged_in() {
                    rt.sync_runtime_with_entitlements();
                    ticks_since_context = 300;
                }
                drop(rt);
                for _ in 0..300 {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    ticks_since_context = ticks_since_context.saturating_add(1);
                    thread::sleep(Duration::from_millis(100));
                }
            }
        });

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

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        self.headless_engine.stop();
        self.push_server.stop();
        if let Some(a) = lock_unpoisoned(&self.agent).take() {
            a.stop();
        }
    }

    pub fn open_vietsage(&self) {
        let trusted_handoff = self
            .account_client
            .get_account_info()
            .is_some_and(|i| i.is_logged_in && i.trusted_web_handoff);
        let url = if trusted_handoff {
            match self.account_client.get_web_ticket() {
                Ok(u) => u,
                Err(_) => format!("{}/dangnhap", self.account_client.base_url),
            }
        } else {
            format!("{}/dangnhap", self.account_client.base_url)
        };
        let _ = open::that(url);
    }

    pub fn open_foreground(&self) {
        let Some(info) = self.account_client.get_account_info() else {
            return;
        };
        if !info.is_logged_in
            || info.pending_logout
            || !self.account_client.should_auto_open_on_foreground(false)
        {
            return;
        }
        self.open_vietsage();
    }

    pub fn clear_ui_errors(&self) {
        *lock_unpoisoned(&self.account_flow_error) = None;
        *lock_unpoisoned(&self.workstation_flow_error) = None;
    }

    pub fn login_with_password(
        self: &Arc<Self>,
        email: &str,
        password: &str,
    ) -> Result<AccountInfo, String> {
        self.login_with_password_with_consent(email, password, true)
    }

    pub fn login_with_password_with_consent(
        self: &Arc<Self>,
        email: &str,
        password: &str,
        trusted_consent: bool,
    ) -> Result<AccountInfo, String> {
        *lock_unpoisoned(&self.account_flow_error) = None;
        let info = self
            .account_client
            .login_with_password_with_consent(email, password, trusted_consent)
            .map_err(|e| e.message)?;
        let _ = self.settings.save_base_url(&self.account_client.base_url);
        *lock_unpoisoned(&self.workstation_flow_error) = None;
        *lock_unpoisoned(&self.workstation_bind_conflict) = None;
        *lock_unpoisoned(&self.last_context_sync) = Some(Instant::now());
        self.reconcile_workstation_for_account(&info);
        self.sync_runtime_with_entitlements();
        self.try_auto_bind_workstation(&info);
        Ok(info)
    }

    pub fn refresh_account_context(self: &Arc<Self>) -> Result<AccountInfo, String> {
        let res = self.account_client.fetch_account_context();
        match res {
            Ok(info) => {
                *lock_unpoisoned(&self.account_flow_error) = None;
                *lock_unpoisoned(&self.last_context_sync) = Some(Instant::now());
                self.reconcile_workstation_for_account(&info);
                self.sync_runtime_with_entitlements();
                Ok(info)
            }
            Err(err) => {
                if matches!(err.status, Some(401 | 403)) || !self.account_client.is_logged_in() {
                    if err.status == Some(403) {
                        self.account_store.clear();
                    }
                    self.clear_local_session_artifacts();
                    *lock_unpoisoned(&self.account_flow_error) = Some(err.message.clone());
                }
                self.sync_runtime_with_entitlements();
                Err(err.message)
            }
        }
    }

    pub fn select_hotel(self: &Arc<Self>, hotel_id: &str) -> Result<AccountInfo, String> {
        let cred_store = self.workstation_store();
        if let Some(account) = self.account_client.get_account_info()
            && self.load_valid_enrollment_for(&account, &cred_store).is_some()
        {
            return Err("Hãy ngắt kết nối trạm hiện tại trước khi chuyển khách sạn.".to_string());
        }
        let info = self
            .account_client
            .set_selected_hotel_id(hotel_id)
            .map_err(|e| e.message)?;
        *lock_unpoisoned(&self.workstation_bind_conflict) = None;
        *lock_unpoisoned(&self.workstation_flow_error) = None;
        self.sync_runtime_with_entitlements();
        Ok(info)
    }

    pub fn bind_workstation_with_account(
        self: &Arc<Self>,
        hotel_id: Option<&str>,
        replace_existing: bool,
    ) -> Result<Value, (StatusCode, Value)> {
        let Some(account) = self
            .account_client
            .get_account_info()
            .filter(|a| a.is_logged_in)
        else {
            return Err((
                StatusCode::UNAUTHORIZED,
                json!({ "error": "Cần đăng nhập tài khoản VietSage trước khi kết nối trạm." }),
            ));
        };
        let cred_store = self.workstation_store();
        if cred_store.is_pending_revocation() {
            return Err((
                StatusCode::CONFLICT,
                json!({ "error": "Đang chờ VietSage xác nhận ngắt kết nối trạm cũ." }),
            ));
        }
        if self.load_valid_enrollment_for(&account, &cred_store).is_some() {
            return Err((
                StatusCode::CONFLICT,
                json!({ "error": "Trạm này đã kết nối. Hãy ngắt kết nối trước nếu muốn đổi." }),
            ));
        }
        let target_hotel_id = hotel_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| account.selected_hotel_id.clone())
            .or_else(|| account.hotels.first().map(|h| h.id.clone()));
        let Some(target_hotel_id) = target_hotel_id else {
            return Err((
                StatusCode::BAD_REQUEST,
                json!({ "error": "Tài khoản chưa được phân quyền khách sạn nào." }),
            ));
        };

        *lock_unpoisoned(&self.workstation_flow_error) = None;
        *lock_unpoisoned(&self.workstation_bind_conflict) = None;

        match self
            .account_client
            .bind_workstation(&target_hotel_id, replace_existing)
        {
            Ok(bound) => {
                let origin = self
                    .settings
                    .save_base_url(&self.account_client.base_url)
                    .unwrap_or_else(|_| self.account_client.base_url.clone());
                if let Err(err) = cred_store.save_enrollment(&WorkstationEnrollment {
                    token: Some(bound.token),
                    hotel_id: Some(bound.hotel_id.clone()),
                    hotel_name: bound.hotel_name.clone(),
                    workstation_id: Some(bound.workstation_id.clone()),
                    base_url: Some(origin),
                    account_user_id: account.user_id,
                    auth_session_id: account.session_id,
                    disabled: false,
                    pending_revocation: false,
                }) {
                    let msg = err.message;
                    *lock_unpoisoned(&self.workstation_flow_error) = Some(msg.clone());
                    return Err((StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg })));
                }
                clear_disconnect_marker(&self.runtime_dir);
                let _ = self.camera_outbox.clear_other_hotels(&bound.hotel_id);
                self.push_store.clear_pending_for_other_hotels(&bound.hotel_id);
                self.camera_inventory.mark_dirty();
                self.sync_runtime_with_entitlements();
                Ok(json!({
                    "paired": true,
                    "hotelId": bound.hotel_id,
                    "hotelName": bound.hotel_name,
                    "workstationId": bound.workstation_id,
                    "enabledFeatures": bound.enabled_features,
                }))
            }
            Err(err) => {
                if err.status == Some(409) {
                    let bound_by_email = err
                        .body
                        .as_ref()
                        .and_then(|v| v.get("boundByEmail"))
                        .and_then(Value::as_str)
                        .map(String::from);
                    let bound_by_role_name = err
                        .body
                        .as_ref()
                        .and_then(|v| v.get("boundByRoleName"))
                        .and_then(Value::as_str)
                        .map(String::from);
                    let conflict = WorkstationBindConflict {
                        hotel_id: target_hotel_id,
                        message: err.message.clone(),
                        bound_by_email: bound_by_email.clone(),
                        bound_by_role_name: bound_by_role_name.clone(),
                    };
                    *lock_unpoisoned(&self.workstation_bind_conflict) = Some(conflict);
                    *lock_unpoisoned(&self.workstation_flow_error) = Some(err.message.clone());
                    return Err((
                        StatusCode::CONFLICT,
                        json!({
                            "error": "WORKSTATION_ALREADY_CONNECTED",
                            "message": err.message,
                            "boundByEmail": bound_by_email,
                            "boundByRoleName": bound_by_role_name,
                        }),
                    ));
                }
                if err.status == Some(403) {
                    let _ = self.account_client.fetch_account_context();
                    self.sync_runtime_with_entitlements();
                    *lock_unpoisoned(&self.workstation_flow_error) = Some(err.message.clone());
                    return Err((StatusCode::FORBIDDEN, json!({ "error": err.message })));
                }
                if err.status == Some(401) {
                    self.account_store.clear();
                    self.clear_local_session_artifacts();
                    *lock_unpoisoned(&self.account_flow_error) = Some(err.message.clone());
                    self.sync_runtime_with_entitlements();
                    return Err((StatusCode::UNAUTHORIZED, json!({ "error": err.message })));
                }
                *lock_unpoisoned(&self.workstation_flow_error) = Some(err.message.clone());
                Err((StatusCode::BAD_REQUEST, json!({ "error": err.message })))
            }
        }
    }

    pub fn logout_account_and_disconnect(self: &Arc<Self>) -> bool {
        *lock_unpoisoned(&self.account_flow) = None;
        *lock_unpoisoned(&self.account_flow_error) = None;
        self.clear_local_session_artifacts();
        let success = self.account_client.logout();
        // Clear disconnect marker so next login can auto-bind workstation.
        // Logout itself implies disconnect; only explicit "Ngắt kết nối trạm"
        // should prevent auto-bind.
        clear_disconnect_marker(&self.runtime_dir);
        self.sync_runtime_with_entitlements();
        success
    }

    pub fn device_connect_flow(self: &Arc<Self>) -> Result<String, String> {
        if !self.account_client.is_logged_in() {
            return Err("Cần đăng nhập tài khoản VietSage trước khi kết nối trạm.".to_string());
        }
        let base_url = self
            .settings
            .load_base_url()
            .unwrap_or_else(|| self.account_client.base_url.clone());
        let agent = self.make_agent(&base_url);
        if agent.credential_store.load().is_some() {
            return Err("Hãy ngắt kết nối trạm hiện tại trước khi kết nối lại.".to_string());
        }
        let flow = {
            let mut guard = lock_unpoisoned(&self.workstation_flow);
            if let Some(ref existing) = *guard {
                return Ok(existing.connect_url.clone());
            }
            let f = Arc::new(build_device_connect_flow(&base_url)?);
            *guard = Some(Arc::clone(&f));
            *lock_unpoisoned(&self.workstation_flow_error) = None;
            f
        };

        let rt_self = Arc::clone(self);
        let flow_clone = Arc::clone(&flow);
        let url_out = flow.connect_url.clone();
        thread::spawn(move || {
            let res = flow_clone.server.wait_for_callback(Duration::from_secs(120));
            match res {
                Ok(cb) => {
                    let still_current = lock_unpoisoned(&rt_self.workstation_flow)
                        .as_ref()
                        .is_some_and(|f| Arc::ptr_eq(f, &flow_clone));
                    if still_current && agent.credential_store.load().is_none() {
                        match agent.enroll(&cb.code, &flow_clone.verifier) {
                            Ok(_) => {
                                let _ = rt_self.settings.save_base_url(&base_url);
                                clear_disconnect_marker(&rt_self.runtime_dir);
                                rt_self.sync_runtime_with_entitlements();
                            }
                            Err(err) => {
                                let msg = if err.status == Some(409) {
                                    "Hãy ngắt kết nối trạm hiện tại của khách sạn trước khi kết nối lại."
                                        .to_string()
                                } else if is_local_dev_mode() {
                                    format!("Chưa thể kết nối trạm: {}", err.message)
                                } else {
                                    "Chưa thể kết nối trạm. Vui lòng mở lại liên kết từ Scanner."
                                        .to_string()
                                };
                                *lock_unpoisoned(&rt_self.workstation_flow_error) = Some(msg);
                            }
                        }
                    }
                }
                Err(_) => {
                    let still_current = lock_unpoisoned(&rt_self.workstation_flow)
                        .as_ref()
                        .is_some_and(|f| Arc::ptr_eq(f, &flow_clone));
                    if still_current {
                        *lock_unpoisoned(&rt_self.workstation_flow_error) = Some(
                            "Chưa thể kết nối trạm. Vui lòng mở lại liên kết từ Scanner."
                                .to_string(),
                        );
                    }
                }
            }
            let mut guard = lock_unpoisoned(&rt_self.workstation_flow);
            if guard.as_ref().is_some_and(|f| Arc::ptr_eq(f, &flow_clone)) {
                *guard = None;
            }
        });

        Ok(url_out)
    }

    pub fn account_connect_flow(self: &Arc<Self>) -> Result<String, String> {
        if self.account_client.is_logged_in() {
            return Err(
                "Vui lòng đăng xuất tài khoản hiện tại trước khi đăng nhập tài khoản khác."
                    .to_string(),
            );
        }
        let flow = {
            let mut guard = lock_unpoisoned(&self.account_flow);
            if let Some(ref existing) = *guard {
                return Ok(existing.connect_url.clone());
            }
            let f = Arc::new(build_account_connect_flow(&self.account_client.base_url)?);
            *guard = Some(Arc::clone(&f));
            *lock_unpoisoned(&self.account_flow_error) = None;
            f
        };

        let rt_self = Arc::clone(self);
        let flow_clone = Arc::clone(&flow);
        let url_out = flow.connect_url.clone();
        thread::spawn(move || {
            let res = flow_clone.server.wait_for_callback(Duration::from_secs(120));
            let err_msg: Option<String> = match res {
                Ok(cb) => {
                    let still_current = lock_unpoisoned(&rt_self.account_flow)
                        .as_ref()
                        .is_some_and(|f| Arc::ptr_eq(f, &flow_clone));
                    if still_current {
                        match rt_self
                            .account_client
                            .exchange(&cb.code, &flow_clone.verifier)
                        {
                            Ok(_) => match rt_self.account_client.fetch_account_context() {
                                Ok(info) => {
                                    let _ = rt_self
                                        .settings
                                        .save_base_url(&rt_self.account_client.base_url);
                                    *lock_unpoisoned(&rt_self.last_context_sync) =
                                        Some(Instant::now());
                                    rt_self.reconcile_workstation_for_account(&info);
                                    rt_self.sync_runtime_with_entitlements();
                                    rt_self.try_auto_bind_workstation(&info);
                                    None
                                }
                                Err(err) => {
                                    if matches!(err.status, Some(401 | 403)) {
                                        let _ = rt_self.account_client.logout();
                                        rt_self.clear_local_session_artifacts();
                                    }
                                    Some(err.message)
                                }
                            },
                            Err(err) => Some(if !err.message.trim().is_empty() {
                                err.message
                            } else {
                                "Chưa thể hoàn tất đăng nhập qua trình duyệt. Vui lòng thử lại."
                                    .to_string()
                            }),
                        }
                    } else {
                        None
                    }
                }
                Err(err) => Some(if !err.trim().is_empty() {
                    err
                } else {
                    "Chưa thể đăng nhập qua trình duyệt. Vui lòng thử lại.".to_string()
                }),
            };
            if let Some(msg) = err_msg {
                let still_current = lock_unpoisoned(&rt_self.account_flow)
                    .as_ref()
                    .is_some_and(|f| Arc::ptr_eq(f, &flow_clone));
                if still_current {
                    *lock_unpoisoned(&rt_self.account_flow_error) = Some(msg);
                }
            }
            let mut guard = lock_unpoisoned(&rt_self.account_flow);
            if guard.as_ref().is_some_and(|f| Arc::ptr_eq(f, &flow_clone)) {
                *guard = None;
            }
        });
        Ok(url_out)
    }

    #[must_use]
    pub fn test_workstation_connection(&self) -> Value {
        let Some(base_url) = self.settings.load_base_url() else {
            return json!({
                "ok": false,
                "error": "Chưa cấu hình địa chỉ VietSage. Hãy nhập URL và mã ghép nối."
            });
        };
        let store = WorkstationCredentialStore::new(
            self.runtime_dir.join("workstation.dpapi"),
            self.adapter.clone(),
        );
        let token = store.load();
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
        let base_url = self.settings.load_base_url();
        let secure_origin = base_url
            .as_deref()
            .and_then(|u| self.settings.validate_stored_url(u).ok())
            .is_some();
        let cred_path = self.runtime_dir.join("workstation.dpapi");
        let cred_store = self.workstation_store();
        let account_info = self.account_client.get_account_info();
        let account_logged_in = account_info.as_ref().is_some_and(|a| a.is_logged_in);
        let enrollment = if account_logged_in && cred_path.exists() {
            account_info
                .as_ref()
                .and_then(|acc| self.load_valid_enrollment_for(acc, &cred_store))
        } else {
            None
        };
        let pending_revocation = cred_store.is_pending_revocation();
        let paired = secure_origin && enrollment.is_some() && !pending_revocation;
        let (status, auth_error) = if account_logged_in {
            lock_unpoisoned(&self.agent)
                .as_ref()
                .map_or_else(|| ("offline".to_string(), None), |a| (a.status(), a.last_auth_error()))
        } else {
            ("offline".to_string(), None)
        };
        let (can_use_scanner, can_use_camera) = self.effective_features();
        let selected_hotel = account_info
            .as_ref()
            .and_then(|acc| acc.hotel_for(enrollment.as_ref().and_then(|e| e.hotel_id.as_deref())));
        json!({
            "baseUrl": if secure_origin { base_url } else { None },
            "serverUrl": self.account_client.base_url,
            "localDev": is_local_dev_mode(),
            "paired": paired,
            "pendingRevocation": pending_revocation,
            "accountLoggedIn": account_logged_in,
            "canUseScanner": can_use_scanner,
            "canUseCamera": can_use_camera,
            "status": status,
            "authError": auth_error,
            "hotelId": enrollment.as_ref().and_then(|e| e.hotel_id.clone()),
            "hotelName": enrollment
                .as_ref()
                .and_then(|e| e.hotel_name.clone())
                .or_else(|| selected_hotel.map(|h| h.name.clone())),
            "workstationId": enrollment.as_ref().and_then(|e| e.workstation_id.clone()),
            "headlessActive": account_logged_in && can_use_scanner,
            "connectionPending": lock_unpoisoned(&self.workstation_flow).is_some(),
            "connectionError": lock_unpoisoned(&self.workstation_flow_error).clone(),
            "workstationConflict": lock_unpoisoned(&self.workstation_bind_conflict).clone(),
            "accountConnectionError": lock_unpoisoned(&self.account_flow_error).clone(),
            "account": account_info,
            "appVersion": APP_VERSION,
            "updaterEnabled": self.updater.config().enabled,
            "update": self.updater.snapshot(),
        })
    }

    #[must_use]
    pub fn reader_health_json(&self) -> Value {
        json!({
            "pluginConnected": self.headless_engine.state.get().online,
            "cardRead": self.headless_engine.state.has_valid_reader_state(READER_STATE_FRESHNESS_S),
        })
    }

    pub fn disconnect_workstation(self: &Arc<Self>) -> (Value, StatusCode) {
        *lock_unpoisoned(&self.workstation_flow) = None;
        *lock_unpoisoned(&self.workstation_flow_error) = None;
        *lock_unpoisoned(&self.workstation_bind_conflict) = None;
        let _ = mark_explicit_disconnect(&self.runtime_dir);
        self.receive_command(None);
        self.headless_engine.reset();

        let base_url = self
            .settings
            .load_base_url()
            .unwrap_or_else(|| self.account_client.base_url.clone());
        let existing_agent = lock_unpoisoned(&self.agent).clone();
        let target_agent = existing_agent
            .clone()
            .unwrap_or_else(|| self.make_agent(&base_url));
        let disconnected = target_agent.disconnect().acknowledged;
        if disconnected {
            target_agent.stop();
            *lock_unpoisoned(&self.agent) = None;
            let _ = self.camera_outbox.clear_all_pending();
            self.live_session_manager.close_all();
            self.push_store.clear_pending_events();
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
            .route("/api/workstation/bind", post(post_workstation_bind))
            .route("/api/workstation/pair", post(post_workstation_pair))
            .route("/api/account/login", post(post_account_login))
            .route("/api/account/context", get(get_account_context))
            .route("/api/account/selected-hotel", put(put_account_selected_hotel))
            .route("/api/account/status", get(get_account_status))
            .route(
                "/api/account/settings",
                get(get_account_settings).put(put_account_settings),
            )
            .route("/api/account/connect-flow", post(post_account_connect_flow))
            .route("/api/account/logout", post(post_account_logout))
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
    let st_bg = Arc::clone(&st);
    thread::spawn(move || st_bg.open_foreground());
    json_response(&json!({ "ok": true }), StatusCode::ACCEPTED)
}

async fn post_workstation_connect_flow(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    if !st.account_client.is_logged_in() {
        return json_response(
            &json!({ "error": "Cần đăng nhập tài khoản VietSage trước khi kết nối trạm." }),
            StatusCode::UNAUTHORIZED,
        );
    }
    let cred_store = st.workstation_store();
    if cred_store.is_pending_revocation() {
        return json_response(
            &json!({ "error": "Đang chờ VietSage xác nhận ngắt kết nối trạm cũ." }),
            StatusCode::CONFLICT,
        );
    }
    match st.device_connect_flow() {
        Ok(url) => json_response(&json!({ "connectUrl": url }), StatusCode::OK),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn post_workstation_bind(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let payload = if body.is_empty() {
        Map::new()
    } else {
        match parse_json_object(&body) {
            Ok(p) => p,
            Err(r) => return r.into_response(),
        }
    };
    let hotel_id = payload
        .get("hotelId")
        .and_then(Value::as_str)
        .map(String::from);
    let replace_existing = payload.get("replaceExisting") == Some(&Value::Bool(true));
    let res = tokio::task::spawn_blocking(move || {
        st.bind_workstation_with_account(hotel_id.as_deref(), replace_existing)
    })
    .await
    .unwrap_or_else(|_| {
        Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "Lỗi xử lý nội bộ" }),
        ))
    });
    match res {
        Ok(val) => json_response(&val, StatusCode::CREATED),
        Err((status, val)) => json_response(&val, status),
    }
}

async fn post_workstation_pair(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
    _body: Bytes,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    if !st.account_client.is_logged_in() {
        return json_response(
            &json!({ "error": "Cần đăng nhập tài khoản VietSage trước khi kết nối trạm." }),
            StatusCode::UNAUTHORIZED,
        );
    }
    json_response(
        &json!({ "error": "Ghép nối mã thủ công đã được thay thế bằng kết nối trực tiếp từ tài khoản VietSage." }),
        StatusCode::FORBIDDEN,
    )
}

async fn post_account_login(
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
    let email = payload
        .get("email")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let password = payload
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let trusted_consent = payload
        .get("trustedConsent")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let res = tokio::task::spawn_blocking(move || {
        st.login_with_password_with_consent(&email, &password, trusted_consent)
    })
    .await
    .unwrap_or_else(|_| Err("Lỗi xử lý đăng nhập nội bộ".to_string()));
    match res {
        Ok(info) => json_response(
            &serde_json::to_value(info).unwrap_or(Value::Null),
            StatusCode::OK,
        ),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::UNAUTHORIZED),
    }
}

async fn get_account_context(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    if !st.account_client.is_logged_in() {
        return json_response(
            &json!({ "error": "Chưa đăng nhập tài khoản VietSage." }),
            StatusCode::UNAUTHORIZED,
        );
    }
    let res = tokio::task::spawn_blocking(move || st.refresh_account_context())
        .await
        .unwrap_or_else(|_| Err("Không tải được ngữ cảnh tài khoản".to_string()));
    match res {
        Ok(info) => json_response(
            &serde_json::to_value(info).unwrap_or(Value::Null),
            StatusCode::OK,
        ),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_GATEWAY),
    }
}

async fn put_account_selected_hotel(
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
    let hotel_id = payload
        .get("hotelId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    match st.select_hotel(&hotel_id) {
        Ok(info) => json_response(
            &serde_json::to_value(info).unwrap_or(Value::Null),
            StatusCode::OK,
        ),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn get_account_status(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let mut map = match st.account_client.get_account_info() {
        Some(info) => serde_json::to_value(info)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default(),
        None => {
            let mut m = Map::new();
            m.insert("isLoggedIn".to_string(), Value::Bool(false));
            m
        }
    };
    map.insert(
        "connectionPending".to_string(),
        Value::Bool(lock_unpoisoned(&st.account_flow).is_some()),
    );
    map.insert(
        "connectionError".to_string(),
        lock_unpoisoned(&st.account_flow_error)
            .clone()
            .map_or(Value::Null, Value::String),
    );
    json_response(&Value::Object(map), StatusCode::OK)
}

async fn get_account_settings(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    json_response(
        &serde_json::to_value(st.account_settings.load()).unwrap_or(Value::Null),
        StatusCode::OK,
    )
}

async fn put_account_settings(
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
    let settings = AccountSettings {
        auto_open_on_foreground: payload.get("autoOpenOnForeground") == Some(&Value::Bool(true)),
    };
    match st.account_settings.save(&settings) {
        Ok(()) => json_response(
            &serde_json::to_value(st.account_settings.load()).unwrap_or(Value::Null),
            StatusCode::OK,
        ),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn post_account_connect_flow(
    State(st): State<Arc<ScannerRuntime>>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    match st.account_connect_flow() {
        Ok(url) => json_response(&json!({ "connectUrl": url }), StatusCode::OK),
        Err(e) => json_response(&json!({ "error": e }), StatusCode::BAD_REQUEST),
    }
}

async fn post_account_logout(State(st): State<Arc<ScannerRuntime>>, headers: HeaderMap) -> Response {
    if let Err(r) = validate_loopback(&headers, st.listen_port) {
        return r.into_response();
    }
    let success = tokio::task::spawn_blocking(move || st.logout_account_and_disconnect())
        .await
        .unwrap_or(false);
    json_response(
        &json!({ "success": success, "pendingLogout": !success }),
        if success {
            StatusCode::OK
        } else {
            StatusCode::ACCEPTED
        },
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
        .unwrap_or_else(|| st.account_client.base_url.clone());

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
        .unwrap_or_else(|| st.account_client.base_url.clone());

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
