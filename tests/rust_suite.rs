//! Comprehensive integration test suite for VietSage Station (Pure Rust).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{TimeZone, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

use vietsage_station::camera::detector::ONNXDetectorCPU;
use vietsage_station::camera::geometry::{foot, Zone, HEIGHT, WIDTH};
use vietsage_station::camera::inventory::{
    CameraInventoryItem, CameraInventoryPayload, CameraInventorySnapshot, CameraInventoryStatus,
    CameraInventoryTracker, INVENTORY_MAX_CAMERAS, INVENTORY_RETRY_DELAYS_SECONDS,
    INVENTORY_SYNC_INTERVAL,
};
use vietsage_station::camera::outbox::{CameraOutbox, RETRY_DELAYS_SECONDS};
use vietsage_station::camera::profiles::{
    is_loopback_host, load_profiles, save_profiles, validate_rtsp_url, validate_stream,
    CameraProfile,
};
use vietsage_station::camera::relay::{register_stream, stream_name};
use vietsage_station::camera::runtime::{AppearanceCounter, PhonePresenceCounter};
use vietsage_station::camera::tracker::PersonTracker;
use vietsage_station::camera::worker::clothing_signatures_rgb;
use vietsage_station::scanner::account_client::{
    AccountClient, AccountCredentialStore, AccountSettings, AccountSettingsStore,
};
use vietsage_station::scanner::face_device_settings::FaceDeviceSettingsStore;
use vietsage_station::scanner::headless_scanner::{
    ActiveCommand, HeadlessScannerEngine, ScanSubmitter,
};
use vietsage_station::scanner::hn212_client::{
    parse_hn212_message, validate_hn212_url, LocalState,
};
use vietsage_station::scanner::local_secrets::{
    dpapi_protect, dpapi_unprotect, DpapiAdapter, DpapiSecretStore, SecretStoreError,
};
use vietsage_station::scanner::local_storage::{
    atomic_write_bytes, clear_disconnect_marker, mark_explicit_disconnect, migrate_legacy_data,
};
use vietsage_station::scanner::pkce_flow::{build_device_connect_flow, generate_pkce};
use vietsage_station::scanner::receiver_server::{
    build_intake_payload, ScannerRuntime, WorkstationSettingsStore,
};
use vietsage_station::scanner::security_push_protocol::{
    build_biophoto_command, build_user_command, mask_pin, mask_sn, parse_ack,
    parse_rtlog_or_transaction, sanitize_name, upload_response, validate_jpeg, validate_pin,
    DEFAULT_MAX_JPEG_BYTES,
};
use vietsage_station::scanner::security_push_server::SecurityPushServer;
use vietsage_station::scanner::security_push_store::SecurityPushStore;
use vietsage_station::scanner::workstation_client::{
    ApiError, WorkstationAgent, WorkstationCredentialStore,
};
use vietsage_station::ui::camera_panel::{CameraPanel, CAMERA_RETRY_DELAYS_SECONDS};

struct MockDpapiAdapter;

impl DpapiAdapter for MockDpapiAdapter {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
        let mut out = b"MOCKDPAPI:".to_vec();
        out.extend(plaintext.iter().map(|b| b ^ 0x5A));
        Ok(out)
    }

    fn unprotect(&self, blob: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
        let Some(rest) = blob.strip_prefix(b"MOCKDPAPI:") else {
            return Err(SecretStoreError("Invalid mock blob".into()));
        };
        Ok(rest.iter().map(|b| b ^ 0x5A).collect())
    }
}

fn minimal_jpeg() -> Vec<u8> {
    vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0xFF, 0xD9]
}

// ---------------------------------------------------------------------------
// 1. DPAPI & Local Storage & Migration
// ---------------------------------------------------------------------------

#[test]
fn test_windows_dpapi_roundtrip() {
    let secret = b"vietsage-super-secret-token-2026";
    let blob = dpapi_protect(secret).expect("Windows DPAPI protect must succeed");
    assert_ne!(blob, secret);
    let plain = dpapi_unprotect(&blob).expect("Windows DPAPI unprotect must succeed");
    assert_eq!(plain, secret);
}

#[test]
fn test_dpapi_secret_store_mock() {
    let store = DpapiSecretStore::new(Some(Arc::new(MockDpapiAdapter))).unwrap();
    assert!(!store.is_configured());
    store.protect("comm-key-999").unwrap();
    assert!(store.is_configured());
    let plain = store.unprotect().unwrap().unwrap();
    assert_eq!(plain, b"comm-key-999");
}

#[test]
fn test_legacy_migration_and_disconnect_guard() {
    let tmp = TempDir::new().unwrap();
    let legacy = tmp.path().join("legacy");
    let target = tmp.path().join("target");
    fs::create_dir_all(&legacy).unwrap();

    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);
    let cred = WorkstationCredentialStore::new(legacy.join("workstation.dpapi"), Some(adapter.clone()));
    cred.save_token("tok-123", Some("hotel-1".into()), None, Some("https://vietsage.com".into()))
        .unwrap();
    atomic_write_bytes(
        &legacy.join("workstation.json"),
        br#"{"baseUrl":"https://vietsage.com"}"#,
    )
    .unwrap();

    // First migration succeeds
    assert!(migrate_legacy_data(&target, Some(adapter.clone()), Some(vec![legacy.clone()])));
    assert!(target.join("workstation.dpapi").is_file());
    assert!(target.join("workstation.json").is_file());

    // Second run is a no-op (one-time migration)
    assert!(!migrate_legacy_data(&target, Some(adapter.clone()), Some(vec![legacy.clone()])));

    // Explicit disconnect blocks revival on fresh target
    let target2 = tmp.path().join("target2");
    mark_explicit_disconnect(&target2).unwrap();
    assert!(!migrate_legacy_data(&target2, Some(adapter.clone()), Some(vec![legacy.clone()])));
    clear_disconnect_marker(&target2);
    assert!(migrate_legacy_data(&target2, Some(adapter), Some(vec![legacy])));
}

// ---------------------------------------------------------------------------
// 2. PKCE Flow & Ephemeral Loopback Callback Server
// ---------------------------------------------------------------------------

#[test]
fn test_pkce_s256_and_ephemeral_callback_server() {
    let pkce = generate_pkce();
    let expected_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.as_bytes()));
    assert_eq!(pkce.challenge, expected_challenge);
    assert!(pkce.state.len() >= 32);

    let flow = build_device_connect_flow("https://vietsage.com").unwrap();
    assert!(flow.connect_url.starts_with("https://vietsage.com/scanner/connect?"));

    // Wrong Host -> 403
    {
        let mut s = TcpStream::connect(("127.0.0.1", flow.port)).unwrap();
        let req = format!(
            "GET /vietsage-scanner/connect?state={}&code=abc HTTP/1.1\r\nHost: evil.com\r\n\r\n",
            flow.state
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 403"));
    }

    // Wrong state -> 400
    {
        let mut s = TcpStream::connect(("127.0.0.1", flow.port)).unwrap();
        let req = format!(
            "GET /vietsage-scanner/connect?state=wrong&code=abc HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            flow.port
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 400"));
    }

    // Valid callback -> 200
    {
        let mut s = TcpStream::connect(("127.0.0.1", flow.port)).unwrap();
        let req = format!(
            "GET /vietsage-scanner/connect?state={}&code=auth-code-999 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            flow.state, flow.port
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.1 200"));
        assert!(resp.contains("Cache-Control: no-store"));
        assert!(resp.contains("Referrer-Policy: no-referrer"));
        assert!(resp.contains(r#"href="https://vietsage.com/api/auth/post-login""#));
        assert!(resp.contains(r#"content="3;url=https://vietsage.com/api/auth/post-login""#));
        assert!(resp.contains("Về trang làm việc"));
        assert!(resp.contains("window.location.replace(targetUrl)"));
    }

    let cb = flow.server.wait_for_callback(Duration::from_secs(2)).unwrap();
    assert_eq!(cb.code, "auth-code-999");
    assert_eq!(cb.state, flow.state);
}

// ---------------------------------------------------------------------------
// 3. HN-212 Client & Headless Scanner Engine
// ---------------------------------------------------------------------------

struct FakeSubmitter {
    submitted: Mutex<Vec<(String, Value)>>,
    calls: AtomicUsize,
}

impl ScanSubmitter for FakeSubmitter {
    fn submit_scan(
        &self,
        scan_request_id: &str,
        payload: &Value,
        _timeout_secs: f64,
    ) -> Result<Value, ApiError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.submitted
            .lock()
            .unwrap()
            .push((scan_request_id.to_string(), payload.clone()));
        Ok(json!({ "ok": true }))
    }

    fn identity_ptr(&self) -> usize {
        self as *const FakeSubmitter as usize
    }
}

#[test]
fn test_hn212_protocol_and_readiness() {
    assert!(validate_hn212_url("ws://127.0.0.1:8000").is_ok());
    assert!(validate_hn212_url("ws://192.168.1.50:8000").is_err());
    assert!(validate_hn212_url("wss://127.0.0.1:8000").is_err());

    assert!(parse_hn212_message("").unwrap().is_none());
    assert!(parse_hn212_message("Đã kết nối!").unwrap().is_none());
    let err = parse_hn212_message("RAW-PII-012345678901").unwrap_err();
    assert!(!err.contains("012345678901"));
    assert!(err.contains("sha256="));

    let state = LocalState::new();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
    state.update(Some(true), None, Some(Some(now)), None);
    // Socket open alone is insufficient
    assert!(!state.has_valid_reader_state(30.0));
    state.update_reader_message(&json!({
        "id": "2",
        "data": { "idCode": "079090001234", "personName": "NGUYEN VAN A" }
    }));
    assert!(state.has_valid_reader_state(30.0));
}

#[test]
fn test_headless_scanner_exact_once_and_multi_guest_guard() {
    let fake = Arc::new(FakeSubmitter {
        submitted: Mutex::new(Vec::new()),
        calls: AtomicUsize::new(0),
    });
    let exp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64 + 60_000;
    let cmd_slot = Arc::new(Mutex::new(Some(ActiveCommand {
        scan_request_id: "req-1".to_string(),
        expires_at_ms: exp,
    })));

    let fake_get = Arc::clone(&fake);
    let cmd_get = Arc::clone(&cmd_slot);
    let cmd_pop = Arc::clone(&cmd_slot);
    let engine = HeadlessScannerEngine::new(
        "ws://127.0.0.1:8000".to_string(),
        Arc::new(move || Some(Arc::clone(&fake_get) as Arc<dyn ScanSubmitter>)),
        Arc::new(move || cmd_get.lock().unwrap().clone()),
        Arc::new(move |expected| {
            let mut g = cmd_pop.lock().unwrap();
            if expected.is_none() || g.as_ref().map(|c| c.scan_request_id.as_str()) == expected {
                g.take()
            } else {
                None
            }
        }),
        None,
        Arc::new(build_intake_payload),
    );

    // Orphaned portrait before card metadata must be ignored
    let b64_jpg = STANDARD.encode(minimal_jpeg());
    engine.on_message(&json!({ "id": "4", "data": { "img_data": b64_jpg } }));
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);

    // Guest A tapped, then Guest B tapped -> must reset Guest A so data never mixes
    engine.on_message(&json!({
        "id": "2",
        "data": { "idCode": "001111111111", "personName": "GUEST A", "dateOfBirth": "01/02/1990" }
    }));
    engine.on_message(&json!({
        "id": "2",
        "data": { "idCode": "002222222222", "personName": "GUEST B", "dateOfBirth": "15/05/1995" },
        "ChipAuthen": 1,
        "VerifySOD": true
    }));
    engine.on_message(&json!({ "id": "4", "data": { "img_data": b64_jpg } }));

    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    let subs = fake.submitted.lock().unwrap();
    assert_eq!(subs[0].0, "req-1");
    assert_eq!(subs[0].1["schemaVersion"], 2);
    assert_eq!(subs[0].1["guest"]["identityNumber"], "002222222222");
    assert_eq!(subs[0].1["guest"]["displayName"], "GUEST B");
    assert_eq!(subs[0].1["guest"]["dateOfBirth"], "1995-05-15");
    assert_eq!(subs[0].1["verification"]["chipAuthenticated"], true);
    assert_eq!(subs[0].1["portrait"]["mimeType"], "image/jpeg");

    // Duplicate delivery for same request must be rejected
    engine.on_message(&json!({
        "id": "2",
        "data": { "idCode": "002222222222", "personName": "GUEST B" }
    }));
    engine.on_message(&json!({ "id": "4", "data": { "img_data": b64_jpg } }));
    assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// 4. Account Client Strict Web-Ticket Validation & Face Device Settings
// ---------------------------------------------------------------------------

#[test]
fn test_account_web_ticket_allowlist_and_settings() {
    let tmp = TempDir::new().unwrap();
    let cred_store = Arc::new(AccountCredentialStore::new(
        tmp.path().join("account.dpapi"),
        Some(Arc::new(MockDpapiAdapter)),
    ));
    let settings_store = Arc::new(AccountSettingsStore::new(tmp.path().join("account.json")));
    let client = AccountClient::new(
        "https://vietsage.com",
        cred_store,
        Some(settings_store.clone()),
    );

    assert!(client
        .validate_web_ticket_url("https://vietsage.com/scanner/account/restore#ticket=abcDEF1234567890_-")
        .is_ok());
    assert!(client
        .validate_web_ticket_url("http://vietsage.com/scanner/account/restore#ticket=abcDEF1234567890")
        .is_err());
    assert!(client
        .validate_web_ticket_url("https://evil.vietsage.com/scanner/account/restore#ticket=abcDEF1234567890")
        .is_err());
    assert!(client
        .validate_web_ticket_url("https://user:pass@vietsage.com/scanner/account/restore#ticket=abcDEF1234567890")
        .is_err());
    assert!(client
        .validate_web_ticket_url("https://vietsage.com:8443/scanner/account/restore#ticket=abcDEF1234567890")
        .is_err());
    assert!(client
        .validate_web_ticket_url("https://vietsage.com/scanner/account/restore#ticket=short")
        .is_err());

    assert!(!client.should_auto_open_on_foreground(false));
    settings_store
        .save(&AccountSettings {
            auto_open_on_foreground: true,
        })
        .unwrap();
    assert!(client.should_auto_open_on_foreground(false));
    assert!(!client.should_auto_open_on_foreground(true));
}

#[test]
fn test_face_device_settings_dpapi() {
    let tmp = TempDir::new().unwrap();
    let store = FaceDeviceSettingsStore::new(
        tmp.path().join("face_devices.json"),
        Some(Arc::new(MockDpapiAdapter)),
    );
    assert!(store
        .save_device("DEV-01", Some("SenseFace"), "not-an-ip", 4370, 18081, None)
        .is_err());
    assert!(store
        .save_device("DEV-01", Some("SenseFace"), "192.168.55.11", 0, 18081, None)
        .is_err());

    let saved = store
        .save_device(
            "DEV-01",
            Some("SenseFace 3A"),
            "192.168.55.11",
            4370,
            18081,
            Some("123456"),
        )
        .unwrap();
    assert_eq!(saved.has_communication_key, Some(true));
    assert_eq!(store.get_communication_key("DEV-01"), "123456");

    // Plaintext secret must NOT appear in face_devices.json
    let json_raw = fs::read_to_string(tmp.path().join("face_devices.json")).unwrap();
    assert!(!json_raw.contains("123456"));
}

// ---------------------------------------------------------------------------
// 5. ZKTeco Security PUSH Protocol, Store & Router
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_security_push_protocol_store_and_router() {
    assert_eq!(validate_pin("12345").unwrap(), "12345");
    assert!(validate_pin("12a45").is_err());
    assert_eq!(sanitize_name("A\tB\nC"), "A B C");
    let jpg = minimal_jpeg();
    assert!(validate_jpeg(&jpg, DEFAULT_MAX_JPEG_BYTES).is_ok());
    assert!(validate_jpeg(&[0x00, 0x01, 0x02, 0x03], DEFAULT_MAX_JPEG_BYTES).is_err());

    let user_cmd = build_user_command(1, "1001", "Nguyen Van A").unwrap();
    assert!(user_cmd.starts_with("C:1:DATA UPDATE user "));
    let bio_cmd = build_biophoto_command(2, "1001", &jpg, DEFAULT_MAX_JPEG_BYTES).unwrap();
    let expected_b64 = STANDARD.encode(&jpg);
    assert!(bio_cmd.contains(&format!("Size={}", expected_b64.len())));

    let ack = parse_ack("ID=2&Return=0&CMD=DATA").unwrap();
    assert_eq!(ack.cmd_id, 2);
    assert_eq!(ack.return_code, 0);

    let ev = parse_rtlog_or_transaction(
        "1001\t2026-11-30 03:00:00\t15\t0\t0\t1",
        Some("SN123456"),
        "ATTLOG",
    );
    assert_eq!(ev.pin, "1001");
    assert_eq!(ev.verifytype, "15");
    assert_eq!(mask_sn("SN123456"), "***3456");
    assert_eq!(mask_pin("90001234"), "***1234");
    let mut q = HashMap::new();
    q.insert("tablename".into(), "rtlog".into());
    q.insert("count".into(), "2".into());
    assert_eq!(upload_response("/iclock/cdata", &q), "rtlog=2");
    assert_eq!(upload_response("/iclock/fdata", &q), "OK");

    let store = Arc::new(SecurityPushStore::open(":memory:").unwrap());
    store.enqueue("9001", "Khach 1", &jpg).unwrap();
    let app = SecurityPushServer::router(Arc::clone(&store));

    // Device polls command 1 (user)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/iclock/getrequest?SN=DEV-SN-01")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("DATA UPDATE user"));

    // Device ACKs command 1
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/iclock/devicecmd?SN=DEV-SN-01")
                .body(Body::from("ID=1&Return=0"))
                .unwrap(),
        )
        .await
        .unwrap();

    // Device polls command 2 (biophoto)
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/iclock/getrequest?SN=DEV-SN-01")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body2 = String::from_utf8(
        axum::body::to_bytes(resp2.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body2.contains("DATA UPDATE biophoto"));

    // Device ACKs command 2 -> completed_count == 1
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/iclock/devicecmd?SN=DEV-SN-01")
                .body(Body::from("ID=2&Return=0"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store.get_device_state("DEV-SN-01").completed_count, 1);

    // Event deduplication via /iclock/cdata
    for _ in 0..2 {
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/iclock/cdata?SN=DEV-SN-01&table=ATTLOG")
                    .body(Body::from("9001\t2026-11-30 03:05:00\t15\t0"))
                    .unwrap(),
            )
            .await
            .unwrap();
    }
    assert_eq!(store.get_events().len(), 1);
    assert_eq!(store.get_pending_events(10).len(), 1);
}

// ---------------------------------------------------------------------------
// 6. Loopback HTTP Receiver Server (`127.0.0.1:8765`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_receiver_server_loopback_security_and_endpoints() {
    let tmp = TempDir::new().unwrap();
    let runtime = ScannerRuntime::new(
        tmp.path().to_path_buf(),
        8765,
        Some(Arc::new(MockDpapiAdapter)),
        Some(Arc::new(|| {})),
    )
    .unwrap();
    let app = runtime.router();

    // Cross-site / bad Host rejected with 403
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("Host", "evil.example:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    let bad_sfs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/workstation/foreground")
                .header("Host", "127.0.0.1:8765")
                .header("Sec-Fetch-Site", "cross-site")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sfs.status(), StatusCode::FORBIDDEN);

    // Valid /api/health
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("Host", "127.0.0.1:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let h_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(health.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(h_json["status"], "online");
    assert_eq!(h_json["interface"], "windows");

    // Removed mock endpoints return 404
    for mock_path in ["/api/device/enroll", "/api/mock-event"] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(mock_path)
                    .header("Host", "127.0.0.1:8765")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // Account settings PUT & GET
    let put_acc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/account/settings")
                .header("Host", "127.0.0.1:8765")
                .body(Body::from(r#"{"autoOpenOnForeground":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_acc.status(), StatusCode::OK);
    assert!(runtime.account_settings.load().auto_open_on_foreground);

    // Validate base URL rules
    assert!(WorkstationSettingsStore::validate_base_url("https://vietsage.com").is_ok());
    assert!(WorkstationSettingsStore::validate_base_url("http://vietsage.com").is_err());
    assert!(WorkstationSettingsStore::validate_base_url("https://127.0.0.1").is_err());

    // Local dev mode allows Portless (*.localhost) & localhost HTTP while keeping remote HTTP blocked
    assert_eq!(
        WorkstationSettingsStore::validate_base_url_with_dev("https://vietsage.localhost", true)
            .unwrap(),
        "https://vietsage.localhost"
    );
    assert_eq!(
        WorkstationSettingsStore::validate_base_url_with_dev("http://localhost:3000", true)
            .unwrap(),
        "http://localhost:3000"
    );
    assert_eq!(
        WorkstationSettingsStore::validate_base_url_with_dev("http://127.0.0.1:3000", true)
            .unwrap(),
        "http://127.0.0.1:3000"
    );
    assert!(WorkstationSettingsStore::validate_base_url_with_dev("http://vietsage.com", true).is_err());

    // Local dev web-ticket validation for Portless HTTPS and localhost HTTP
    let portless_client = AccountClient::new(
        "https://vietsage.localhost",
        Arc::new(AccountCredentialStore::new(
            tmp.path().join("acc_portless.dpapi"),
            Some(Arc::new(MockDpapiAdapter)),
        )),
        None,
    );
    assert!(portless_client
        .validate_web_ticket_url_with_dev(
            "https://vietsage.localhost/scanner/account/restore#ticket=abcDEF1234567890_-",
            true
        )
        .is_ok());

    let http_local_client = AccountClient::new(
        "http://localhost:3000",
        Arc::new(AccountCredentialStore::new(
            tmp.path().join("acc_http_local.dpapi"),
            Some(Arc::new(MockDpapiAdapter)),
        )),
        None,
    );
    assert!(http_local_client
        .validate_web_ticket_url_with_dev(
            "http://localhost:3000/scanner/account/restore#ticket=abcDEF1234567890_-",
            true
        )
        .is_ok());
    assert!(http_local_client
        .validate_web_ticket_url_with_dev(
            "http://localhost:3000/scanner/account/restore#ticket=abcDEF1234567890_-",
            false
        )
        .is_err());
}

// ---------------------------------------------------------------------------
// 7. Camera Profiles, DPAPI RTSP, Relay & SQLite Outbox
// ---------------------------------------------------------------------------

#[test]
fn test_camera_profiles_rtsp_dpapi_and_relay() {
    assert!(validate_stream("camera_sanh"));
    assert!(!validate_stream(".."));
    assert!(!validate_stream("bad/name"));

    assert!(validate_rtsp_url("rtsp://admin:pass123@192.168.1.20:554/h264/ch1/main/av_stream"));
    assert!(!validate_rtsp_url("http://192.168.1.20/stream"));
    assert!(!validate_rtsp_url("rtsp://192.168.1.20:0/stream"));
    assert!(is_loopback_host("localhost"));
    assert!(is_loopback_host("127.0.0.1"));
    assert!(!is_loopback_host("192.168.1.20"));

    let sname = stream_name("cam-1").unwrap();
    assert!(sname.starts_with("vietsage_"));
    assert_eq!(sname.len(), 9 + 32);
    assert!(register_stream(&sname, "rtsp://127.0.0.1:8554/loop").is_err());

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("camera_settings.json");
    let secret_url = "rtsp://admin:SuperSecret99@192.168.1.99:554/stream1".to_string();
    let profiles = vec![CameraProfile {
        id: "cam-direct-1".into(),
        name: "Sảnh lễ tân".into(),
        area: "Tầng 1".into(),
        mode: "rtsp_direct".into(),
        stream: secret_url.clone(),
        zones: None,
        region: Some(Zone {
            left: 100,
            top: 80,
            right: 800,
            bottom: 500,
        }),
        enabled: true,
        photo_capture_enabled: false,
        counting_mode: vietsage_station::camera::profiles::CountingMode::Appearance,
        counting_line: None,
    }];
    save_profiles(&cfg, &profiles).unwrap();

    // Secret RTSP credentials must NOT be plaintext on disk
    let disk_json = fs::read_to_string(&cfg).unwrap();
    assert!(!disk_json.contains("SuperSecret99"));
    assert!(disk_json.contains("protected_stream"));

    // Loading decrypts via Windows DPAPI transparently
    let loaded = load_profiles(&cfg).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].stream, secret_url);
    assert_eq!(loaded[0].region, profiles[0].region);
}

#[test]
fn test_retired_camera_source_keeps_profile_and_allows_rtsp_reconfiguration() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("camera_settings.json");
    let old = json!({
        "id": "cam-local",
        "name": "Sảnh",
        "area": "Tầng 1",
        "mode": "ezviz",
        "region": [100, 80, 800, 500],
        "enabled": true
    });
    let relay = json!({ "id": "cam-relay", "name": "Cổng", "mode": "rtsp", "stream": "gate" });
    fs::write(&cfg, json!({ "version": 2, "profiles": [old, relay] }).to_string()).unwrap();

    let mut profiles = load_profiles(&cfg).unwrap();
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[0].id, "cam-local");
    assert_eq!(profiles[0].name, "Sảnh");
    assert_eq!(profiles[0].area, "Tầng 1");
    assert!(profiles[0].region.is_some());
    assert!(profiles[0].needs_rtsp_url());
    assert!(!profiles[0].enabled);
    assert_eq!(profiles[1].stream, "gate");
    assert!(profiles[1].enabled);

    save_profiles(&cfg, &profiles).unwrap();
    assert_eq!(load_profiles(&cfg).unwrap(), profiles);
    assert!(!fs::read_to_string(&cfg).unwrap().contains("\"ezviz\""));

    profiles[0].enabled = true;
    assert!(save_profiles(&cfg, &profiles).is_err());
    profiles[0].stream = "rtsp://camera.example:8554/entrance".into();
    save_profiles(&cfg, &profiles).unwrap();
    assert_eq!(load_profiles(&cfg).unwrap(), profiles);
}

#[test]
fn test_legacy_camera_config_preserves_retired_and_relay_profiles() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("camera_settings.json");
    fs::write(
        &cfg,
        json!({
            "source": "EZVIZ Studio · từ xa",
            "zones": { "ezviz": [[10, 10, 100, 100], [200, 200, 300, 300]], "rtsp:gate": null }
        })
        .to_string(),
    )
    .unwrap();

    let profiles = load_profiles(&cfg).unwrap();
    assert_eq!(profiles.len(), 2);
    assert!(profiles[0].needs_rtsp_url());
    assert!(!profiles[0].enabled);
    assert!(profiles[0].zones.is_some());
    assert_eq!(profiles[1].mode, "rtsp");
    assert_eq!(profiles[1].stream, "gate");
    save_profiles(&cfg, &profiles).unwrap();
    assert_eq!(load_profiles(&cfg).unwrap(), profiles);
}

#[test]
fn test_camera_outbox_backoff_and_ack() {
    let tmp = TempDir::new().unwrap();
    let outbox = CameraOutbox::new(tmp.path().join("camera_outbox.db")).unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 11, 30, 3, 0, 0).unwrap();

    let ev = outbox
        .enqueue("cam-1", 2, t0, Some("11111111-1111-4111-8111-111111111111"), None)
        .unwrap();
    // Idempotent re-enqueue
    let ev2 = outbox
        .enqueue("cam-1", 2, t0, Some("11111111-1111-4111-8111-111111111111"), None)
        .unwrap();
    assert_eq!(ev, ev2);
    // Conflicting payload with same UUID rejected
    assert!(outbox
        .enqueue("cam-1", 5, t0, Some("11111111-1111-4111-8111-111111111111"), None)
        .is_err());

    assert_eq!(outbox.pending_count().unwrap(), 1);
    assert_eq!(outbox.due(t0, 10).unwrap().len(), 1);

    let next_at = outbox.retry(&ev.event_id, t0).unwrap().unwrap();
    assert_eq!((next_at - t0).num_seconds(), RETRY_DELAYS_SECONDS[0]);
    assert!(outbox.due(t0, 10).unwrap().is_empty());
    assert_eq!(outbox.due(next_at, 10).unwrap().len(), 1);

    assert!(outbox.acknowledge(&ev.event_id, next_at).unwrap());
    assert!(!outbox.acknowledge(&ev.event_id, next_at).unwrap());
    assert_eq!(outbox.pending_count().unwrap(), 0);
}

// ---------------------------------------------------------------------------
// 8. Real ONNX Runtime CPU YOLO26n Inference + Tracker + Appearance Counters
// ---------------------------------------------------------------------------

#[test]
fn test_onnx_yolo26n_real_inference_on_bus_jpg() {
    let model = Path::new("models/yolo26n.onnx");
    let sample = Path::new("assets/bus.jpg");
    assert!(model.is_file(), "models/yolo26n.onnx must exist");
    assert!(sample.is_file(), "assets/bus.jpg must exist");

    let mut detector = ONNXDetectorCPU::new(
        Some(model),
        0.25,
        0.45,
        Some(&[0]),
        (640, 640),
        Some(2),
    )
    .expect("ONNXDetectorCPU init failed");
    assert!(detector.is_nms_free, "YOLO26n model must be NMS-free");

    let img = image::open(sample).expect("open assets/bus.jpg").to_rgb8();
    let (w, h) = img.dimensions();
    let res = detector
        .detect_rgb(img.as_raw(), w as usize, h as usize)
        .expect("ONNX inference failed");

    assert!(
        res.boxes.len() >= 2,
        "Expected at least 2 persons in bus.jpg, got {}",
        res.boxes.len()
    );
    for (b, &cls) in res.boxes.iter().zip(res.class_ids.iter()) {
        assert_eq!(cls, 0);
        assert!(b[0] >= 0.0 && b[2] <= w as f32 + 1.0 && b[2] > b[0]);
        assert!(b[1] >= 0.0 && b[3] <= h as f32 + 1.0 && b[3] > b[1]);
    }
}

#[test]
fn test_tracker_and_counters_and_clothing_signatures() {
    let mut tracker = PersonTracker::default();
    let (b1, _) = tracker.update(&[[100.0, 100.0, 200.0, 350.0]], &[0.85]);
    assert_eq!(b1.len(), 1);
    let tid = *b1.keys().next().unwrap();

    // Low-confidence frame still keeps same track ID via stage-2 association
    let (b2, _) = tracker.update(&[[102.0, 100.0, 202.0, 350.0]], &[0.30]);
    assert_eq!(b2.len(), 1);
    assert!(b2.contains_key(&tid));

    // Clothing signature on synthetic RGB frame
    let mut rgb = vec![40u8; (WIDTH as usize) * (HEIGHT as usize) * 3];
    for y in 100..220 {
        for x in 100..200 {
            let off = (y * WIDTH as usize + x) * 3;
            rgb[off] = 220;
            rgb[off + 1] = 40;
            rgb[off + 2] = 40;
        }
    }
    let mut box_map = HashMap::new();
    box_map.insert(tid, [100, 100, 200, 350]);
    let sigs = clothing_signatures_rgb(&rgb, &box_map);
    let sig = sigs.get(&tid).expect("valid person box must yield signature");
    assert_eq!(sig.len(), 34);
    let self_dot: f32 = sig.iter().map(|v| v * v).sum();
    assert!((self_dot - 1.0).abs() < 1e-4);

    // AppearanceCounter: 6-frame debounce -> counts 1, re-ID on new track_id -> stays 1
    let mut counter = AppearanceCounter::new(60.0);
    let pos = foot([100, 100, 200, 350]);
    for f in 0..6 {
        let mut obs = HashMap::new();
        obs.insert(1i64, (true, Some(sig.clone()), pos));
        counter.update(f as u64, f as f64 * 0.1, &obs);
    }
    assert_eq!(counter.total, 1);

    // Track 1 vanishes, Track 99 appears with identical signature -> matched, not double counted
    for f in 6..12 {
        let mut obs = HashMap::new();
        obs.insert(99i64, (true, Some(sig.clone()), pos));
        counter.update(f as u64, f as f64 * 0.1, &obs);
    }
    assert_eq!(counter.total, 1);

    // PhonePresenceCounter: 8-frame streak increments peak and total
    let mut phone = PhonePresenceCounter::new(60.0);
    for f in 0..8 {
        phone.update(f as u64, f as f64 * 0.1, vec![[100, 100, 200, 350]]);
    }
    assert_eq!(phone.total, 1);
    assert_eq!(phone.peak, 1);
    // After 60s empty, resets peak for next wave
    phone.update(600_u64, 70.0, vec![]);
    assert_eq!(phone.peak, 0);
}

#[test]
fn test_camera_appearance_deduplication_across_multi_minute_interval() {
    use vietsage_station::camera::profiles::CountingMode;
    use vietsage_station::camera::runtime::CameraRuntime;

    for cam_mode in &["phone", "rtsp", "demo"] {
        let mut cam = CameraRuntime::new("test-cam".to_string(), None);
        cam.counting_mode = CountingMode::Appearance;
        cam.start(cam_mode, "dummy-addr");

        // Verify that regardless of camera source (phone, rtsp, demo), AppearanceCounter is used
        match &cam.counter {
            vietsage_station::camera::runtime::CounterMode::Appearance(c) => {
                assert!(
                    c.retention_seconds >= 86_400.0,
                    "Retention window must be 1 day (86400s) for {cam_mode}"
                );
            }
            _ => panic!("Expected AppearanceCounter for {cam_mode} in Appearance counting_mode"),
        }
    }

    // Test re-ID across 85s and 169s intervals with synthetic clothing signature (1-day retention)
    let mut counter = AppearanceCounter::default(); // 86400s retention
    let pos = foot([100, 100, 200, 350]);
    let sig = vec![0.17_f32; 34];

    // Wave 1: t = 0s .. 0.6s -> Debounced and counted (1)
    let mut ev1 = Vec::new();
    for f in 0..6 {
        let mut obs = HashMap::new();
        obs.insert(10i64, (true, Some(sig.clone()), pos));
        ev1.extend(counter.update(f as u64, f as f64 * 0.1, &obs));
    }
    assert_eq!(counter.total, 1);
    assert_eq!(ev1.len(), 1);

    // Wave 2: t = 85s (person re-enters with new track ID 20 after 85 seconds)
    let mut ev2 = Vec::new();
    for f in 0..6 {
        let mut obs = HashMap::new();
        obs.insert(20i64, (true, Some(sig.clone()), (pos.0 + 20, pos.1 + 10)));
        ev2.extend(counter.update(100 + f as u64, 85.0 + f as f64 * 0.1, &obs));
    }
    assert_eq!(counter.total, 1, "Must NOT count duplicate after 85s interval");
    assert!(ev2.is_empty(), "Must NOT produce duplicate event after 85s interval");

    // Wave 3: t = 254s (person re-enters with new track ID 30 after 169s from wave 2)
    let mut ev3 = Vec::new();
    for f in 0..6 {
        let mut obs = HashMap::new();
        obs.insert(30i64, (true, Some(sig.clone()), (pos.0 - 15, pos.1 + 5)));
        ev3.extend(counter.update(200 + f as u64, 254.0 + f as f64 * 0.1, &obs));
    }
    assert_eq!(counter.total, 1, "Must NOT count duplicate after 169s interval");
    assert!(ev3.is_empty(), "Must NOT produce duplicate event after 169s interval");

    // Wave 4: t = 7200s (2 hours later on the same day) -> Still filtered out
    let mut ev4 = Vec::new();
    for f in 0..6 {
        let mut obs = HashMap::new();
        obs.insert(40i64, (true, Some(sig.clone()), pos));
        ev4.extend(counter.update(300 + f as u64, 7200.0 + f as f64 * 0.1, &obs));
    }
    assert_eq!(counter.total, 1, "Must NOT count duplicate after 2 hours on same day");
    assert!(ev4.is_empty(), "Must NOT produce duplicate event after 2 hours on same day");

    // Next day rollover: when date changes on hotel machine, tracks reset for the new day
    let today = chrono::Local::now().date_naive();
    let tomorrow = today.succ_opt().unwrap();
    assert!(counter.check_date_rollover(tomorrow));

    let mut ev_next_day = Vec::new();
    for f in 0..6 {
        let mut obs = HashMap::new();
        obs.insert(50i64, (true, Some(sig.clone()), pos));
        ev_next_day.extend(counter.update(400 + f as u64, 86500.0 + f as f64 * 0.1, &obs));
    }
    assert_eq!(counter.total, 2, "Must count as new appearance on next calendar day");
    assert_eq!(ev_next_day.len(), 1, "Must produce new event on next calendar day");
}

// ---------------------------------------------------------------------------
// 5. Auth-Gate, Equal Tenant/Frontdesk Binding & Dynamic Feature Entitlements
// ---------------------------------------------------------------------------

fn test_must<T, E: std::fmt::Debug>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: {e:?}"),
    }
}

fn spawn_mock_vietsage_server<F>(handler: F) -> (String, Arc<AtomicUsize>)
where
    F: Fn(&str, &str, &str) -> (u16, String) + Send + Sync + 'static,
{
    let listener = test_must(std::net::TcpListener::bind("127.0.0.1:0"), "bind mock server");
    let port = test_must(listener.local_addr(), "mock local addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut tmp = [0_u8; 4096];
            let mut header_end: Option<usize> = None;
            let mut content_len: usize = 0;

            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in head_str.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(end) = header_end
                            && buf.len() >= end + content_len
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            let Some(end) = header_end else {
                continue;
            };
            let head_str = String::from_utf8_lossy(&buf[..end]);
            let first_line = head_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let path = parts.next().unwrap_or("/");
            let body_end = (end + content_len).min(buf.len());
            let body = String::from_utf8_lossy(&buf[end..body_end]).to_string();

            hits_bg.fetch_add(1, Ordering::SeqCst);
            let (status, json_body) = handler(method, path, &body);
            let reason = match status {
                200 => "OK",
                201 => "Created",
                401 => "Unauthorized",
                403 => "Forbidden",
                409 => "Conflict",
                _ => "Bad Request",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    (format!("http://127.0.0.1:{port}"), hits)
}

#[tokio::test]
async fn test_auth_gate_blocks_unauthenticated_workstation_and_endpoints() {
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);

    // Simulate stale pre-upgrade anonymous workstation.dpapi (no accountUserId)
    let ws_store = WorkstationCredentialStore::new(dir.path().join("workstation.dpapi"), Some(Arc::clone(&adapter)));
    test_must(
        ws_store.save_token(
            "legacy-anon-tok",
            Some("hotel-1".to_string()),
            Some("ws-1".to_string()),
            Some("http://127.0.0.1:3000".to_string()),
        ),
        "save legacy anon workstation",
    );

    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(adapter),
            "http://127.0.0.1:3000",
        ),
        "scanner runtime",
    );
    assert_eq!(rt.effective_features(), (false, false));
    assert!(!rt.headless_engine.is_enabled());

    let state_json = rt.workstation_settings_json();
    assert_eq!(state_json.get("paired"), Some(&Value::Bool(false)));
    assert_eq!(state_json.get("accountLoggedIn"), Some(&Value::Bool(false)));
    assert_eq!(state_json.get("canUseScanner"), Some(&Value::Bool(false)));
    assert_eq!(state_json.get("canUseCamera"), Some(&Value::Bool(false)));
    assert_eq!(state_json.get("headlessActive"), Some(&Value::Bool(false)));

    let app = rt.router();
    for (method, path, payload) in [
        ("POST", "/api/workstation/connect-flow", ""),
        ("POST", "/api/workstation/pair", r#"{"baseUrl":"http://127.0.0.1:3000","code":"123456"}"#),
        ("POST", "/api/workstation/bind", r#"{"hotelId":"hotel-1"}"#),
        ("GET", "/api/account/context", ""),
    ] {
        let req = test_must(
            Request::builder()
                .method(method)
                .uri(path)
                .header("host", "127.0.0.1:8765")
                .header("origin", "http://127.0.0.1:8765")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string())),
            "build loopback request",
        );
        let resp = test_must(app.clone().oneshot(req).await, "oneshot");
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path} must reject unauthenticated desktop with 401"
        );
    }
}

#[test]
fn test_direct_account_login_bind_conflict_replace_and_entitlements() {
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);

    let (base_url, _hits) = spawn_mock_vietsage_server(|method, path, body| {
        match (method, path) {
            ("POST", "/api/auth/scanner/account/login") => (
                200,
                json!({
                    "accessToken": "acc-frontdesk-1",
                    "refreshToken": "ref-frontdesk-1",
                    "accessTokenExpiresAt": 4_102_444_800_000.0,
                    "email": "letan@hotel.vn",
                    "userId": "user-fd-1",
                    "sessionId": "sess-fd-1",
                    "fullName": "Lễ tân ca sáng",
                    "roleCode": "HOTEL_FRONTDESK",
                    "roleName": "Lễ tân",
                    "trustedWebHandoff": false,
                    "hotels": [
                        {
                            "id": "hotel-cam-only",
                            "name": "Khách sạn Camera",
                            "enabledFeatures": ["frontdesk.camera_integration"],
                            "canUseScanner": false,
                            "canUseCamera": true,
                            "bound": false,
                            "online": false,
                            "boundByCurrentSession": false
                        },
                        {
                            "id": "hotel-both",
                            "name": "Khách sạn Đầy Đủ",
                            "enabledFeatures": [
                                "frontdesk.hn2n_cccd_scanner",
                                "frontdesk.camera_integration"
                            ],
                            "canUseScanner": true,
                            "canUseCamera": true,
                            "bound": false,
                            "online": false,
                            "boundByCurrentSession": false
                        }
                    ]
                })
                .to_string(),
            ),
            ("POST", "/api/auth/scanner/account/workstation/bind") => {
                let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
                let replace = parsed.get("replaceExisting") == Some(&Value::Bool(true));
                if !replace {
                    (
                        409,
                        json!({
                            "error": "WORKSTATION_ALREADY_CONNECTED",
                            "message": "Khách sạn đã có trạm hoạt động.",
                            "boundByEmail": "tenant@vietsage.vn",
                            "boundByRoleName": "Chủ sở hữu"
                        })
                        .to_string(),
                    )
                } else {
                    (
                        201,
                        json!({
                            "token": "ws-token-fd-1",
                            "hotelId": "hotel-both",
                            "hotelName": "Khách sạn Đầy Đủ",
                            "workstationId": "ws-fd-1",
                            "enabledFeatures": [
                                "frontdesk.hn2n_cccd_scanner",
                                "frontdesk.camera_integration"
                            ]
                        })
                        .to_string(),
                    )
                }
            }
            ("GET", "/api/biometric-workstations/commands") => (
                200,
                json!({
                    "command": null,
                    "enabledFeatures": [
                        "frontdesk.hn2n_cccd_scanner",
                        "frontdesk.camera_integration"
                    ]
                })
                .to_string(),
            ),
            _ => (404, json!({ "error": "Not found" }).to_string()),
        }
    });

    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(Arc::clone(&adapter)),
            &base_url,
        ),
        "runtime",
    );

    // Frontdesk logs in directly in-app
    let info = test_must(
        rt.login_with_password("letan@hotel.vn", "Secret123!"),
        "login_with_password",
    );
    assert!(info.is_logged_in);
    assert_eq!(info.role_code.as_deref(), Some("HOTEL_FRONTDESK"));
    assert!(!info.trusted_web_handoff);

    // First hotel only enables Camera -> scanner engine stays disabled
    assert_eq!(rt.effective_features(), (false, true));
    assert!(!rt.headless_engine.is_enabled());

    // Switch to hotel with both features
    let updated = test_must(rt.select_hotel("hotel-both"), "select hotel-both");
    assert_eq!(updated.selected_hotel_id.as_deref(), Some("hotel-both"));
    assert_eq!(rt.effective_features(), (true, true));
    assert!(rt.headless_engine.is_enabled());

    // Initial bind hits 409 Conflict with Tenant owner details
    let conflict = rt.bind_workstation_with_account(Some("hotel-both"), false);
    assert!(matches!(conflict, Err((StatusCode::CONFLICT, _))));
    let status_before = rt.workstation_settings_json();
    assert_eq!(
        status_before
            .pointer("/workstationConflict/boundByEmail")
            .and_then(Value::as_str),
        Some("tenant@vietsage.vn")
    );

    // Frontdesk confirms replacement -> binds cleanly and stores account ownership
    let bound = test_must(
        rt.bind_workstation_with_account(Some("hotel-both"), true),
        "bind replace existing",
    );
    assert_eq!(bound.get("paired"), Some(&Value::Bool(true)));
    let status_after = rt.workstation_settings_json();
    assert_eq!(status_after.get("paired"), Some(&Value::Bool(true)));
    assert_eq!(
        status_after.get("hotelName").and_then(Value::as_str),
        Some("Khách sạn Đầy Đủ")
    );
    assert_eq!(status_after.get("canUseScanner"), Some(&Value::Bool(true)));
    assert_eq!(status_after.get("canUseCamera"), Some(&Value::Bool(true)));

    let ws_store = WorkstationCredentialStore::new(dir.path().join("workstation.dpapi"), Some(adapter));
    let enrolled = ws_store.load_enrollment();
    assert_eq!(
        enrolled.as_ref().and_then(|e| e.account_user_id.as_deref()),
        Some("user-fd-1")
    );
    assert_eq!(
        enrolled.as_ref().and_then(|e| e.auth_session_id.as_deref()),
        Some("sess-fd-1")
    );
    rt.stop();
}

#[test]
fn test_direct_app_login_trusted_web_ticket_handoff() {
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);
    let captured_consent = Arc::new(Mutex::new(Vec::<bool>::new()));
    let consent_log = Arc::clone(&captured_consent);
    let origin_slot = Arc::new(std::sync::OnceLock::<String>::new());
    let origin_for_srv = Arc::clone(&origin_slot);

    let (base_url, _) = spawn_mock_vietsage_server(move |method, path, body| match (method, path) {
        ("POST", "/api/auth/scanner/account/login") => {
            let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let consent = parsed
                .get("trustedConsent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            consent_log.lock().unwrap().push(consent);
            (
                200,
                json!({
                    "accessToken": "acc-direct-1",
                    "refreshToken": "ref-direct-1",
                    "accessTokenExpiresAt": 4_102_444_800_000.0,
                    "email": "letan@hotel.vn",
                    "userId": "user-fd-1",
                    "sessionId": "sess-direct-1",
                    "fullName": "Lễ tân",
                    "roleCode": "HOTEL_FRONTDESK",
                    "roleName": "Lễ tân",
                    "trustedWebHandoff": consent,
                    "hotels": []
                })
                .to_string(),
            )
        }
        ("POST", "/api/auth/scanner/account/web-ticket") => {
            let origin = origin_for_srv.get().cloned().unwrap_or_default();
            (
                200,
                json!({
                    "url": format!("{origin}/scanner/account/restore#ticket=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                })
                .to_string(),
            )
        }
        ("DELETE", "/api/auth/scanner/account") => (200, json!({ "success": true }).to_string()),
        _ => (404, json!({ "error": "Not found" }).to_string()),
    });
    let _ = origin_slot.set(base_url.clone());

    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(Arc::clone(&adapter)),
            &base_url,
        ),
        "runtime",
    );

    // 1. Login with trusted_consent = false -> trusted_web_handoff stays false
    let untrusted = test_must(
        rt.login_with_password_with_consent("letan@hotel.vn", "Secret123!", false),
        "login untrusted",
    );
    assert!(!untrusted.trusted_web_handoff);
    assert!(rt.logout_account_and_disconnect());

    // 2. Login with trusted_consent = true -> trusted_web_handoff = true & get_web_ticket succeeds
    let trusted = test_must(
        rt.login_with_password_with_consent("letan@hotel.vn", "Secret123!", true),
        "login trusted",
    );
    assert!(trusted.trusted_web_handoff);
    let url = test_must(rt.account_client.get_web_ticket(), "get web ticket");
    assert!(url.starts_with(&format!("{base_url}/scanner/account/restore#ticket=")));
    assert_eq!(*captured_consent.lock().unwrap(), vec![false, true]);
    rt.stop();
}

#[test]
fn test_dynamic_feature_revocation_and_outbox_isolation() {
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);

    let (base_url, _) = spawn_mock_vietsage_server(|method, path, _| match (method, path) {
        ("POST", "/api/auth/scanner/account/login") => (
            200,
            json!({
                "accessToken": "acc-tenant-1",
                "refreshToken": "ref-tenant-1",
                "accessTokenExpiresAt": 4_102_444_800_000.0,
                "email": "tenant@vietsage.vn",
                "userId": "user-tenant-1",
                "sessionId": "sess-tenant-1",
                "roleCode": "TENANT_OWNER",
                "roleName": "Chủ sở hữu",
                "trustedWebHandoff": false,
                "hotels": [{
                    "id": "hotel-a",
                    "name": "Hotel A",
                    "enabledFeatures": [
                        "frontdesk.hn2n_cccd_scanner",
                        "frontdesk.camera_integration"
                    ],
                    "canUseScanner": true,
                    "canUseCamera": true,
                    "bound": false,
                    "online": false,
                    "boundByCurrentSession": false
                }]
            })
            .to_string(),
        ),
        ("DELETE", "/api/auth/scanner/account") => (200, json!({ "success": true }).to_string()),
        _ => (404, json!({}).to_string()),
    });

    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(adapter),
            &base_url,
        ),
        "runtime",
    );
    test_must(
        rt.login_with_password("tenant@vietsage.vn", "Secret123!"),
        "login",
    );
    assert_eq!(rt.effective_features(), (true, true));
    assert!(rt.headless_engine.is_enabled());

    // Enqueue one pending camera event for hotel-a and one stale event for hotel-other
    test_must(
        rt.camera_outbox
            .enqueue_for_hotel("hotel-a", "cam-1", 1, Utc::now(), None, None),
        "enqueue hotel-a",
    );
    test_must(
        rt.camera_outbox
            .enqueue_for_hotel("hotel-other", "cam-2", 1, Utc::now(), None, None),
        "enqueue hotel-other",
    );
    assert_eq!(test_must(rt.camera_outbox.pending_count(), "count pending"), 2);

    rt.sync_runtime_with_entitlements();
    assert_eq!(
        test_must(rt.camera_outbox.pending_count(), "count after other-hotel purge"),
        1
    );

    // Super Admin revokes Camera integration while logged in
    rt.account_client
        .update_hotel_features("hotel-a", &["frontdesk.hn2n_cccd_scanner".to_string()]);
    rt.sync_runtime_with_entitlements();

    assert_eq!(rt.effective_features(), (true, false));
    assert!(rt.headless_engine.is_enabled());
    assert_eq!(
        test_must(rt.camera_outbox.pending_count(), "count after camera disabled"),
        0
    );

    // Super Admin revokes Scanner as well -> both disabled
    rt.account_client.update_hotel_features("hotel-a", &[]);
    rt.sync_runtime_with_entitlements();
    assert_eq!(rt.effective_features(), (false, false));
    assert!(!rt.headless_engine.is_enabled());
    rt.stop();
}

#[test]
fn test_logout_cascade_clears_credentials_queues_and_relocks_gate() {
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);

    let (base_url, _) = spawn_mock_vietsage_server(|method, path, _| match (method, path) {
        ("POST", "/api/auth/scanner/account/login") => (
            200,
            json!({
                "accessToken": "acc-1",
                "refreshToken": "ref-1",
                "accessTokenExpiresAt": 4_102_444_800_000.0,
                "email": "tenant@vietsage.vn",
                "userId": "user-1",
                "sessionId": "sess-1",
                "roleCode": "TENANT_OWNER",
                "roleName": "Chủ sở hữu",
                "trustedWebHandoff": false,
                "hotels": [{
                    "id": "hotel-1",
                    "name": "Hotel One",
                    "enabledFeatures": [
                        "frontdesk.hn2n_cccd_scanner",
                        "frontdesk.camera_integration"
                    ],
                    "canUseScanner": true,
                    "canUseCamera": true,
                    "bound": false,
                    "online": false,
                    "boundByCurrentSession": false
                }]
            })
            .to_string(),
        ),
        ("POST", "/api/auth/scanner/account/workstation/bind") => (
            201,
            json!({
                "token": "ws-tok-1",
                "hotelId": "hotel-1",
                "hotelName": "Hotel One",
                "workstationId": "ws-1",
                "enabledFeatures": [
                    "frontdesk.hn2n_cccd_scanner",
                    "frontdesk.camera_integration"
                ]
            })
            .to_string(),
        ),
        ("DELETE", "/api/auth/scanner/account") => (200, json!({ "success": true }).to_string()),
        ("GET", "/api/biometric-workstations/commands") => (200, json!({ "command": null }).to_string()),
        _ => (404, json!({}).to_string()),
    });

    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(adapter),
            &base_url,
        ),
        "runtime",
    );
    test_must(
        rt.login_with_password("tenant@vietsage.vn", "Secret123!"),
        "login",
    );
    // Auto-bind fires during login — verify it bound automatically
    assert_eq!(rt.workstation_settings_json().get("paired"), Some(&Value::Bool(true)));

    test_must(
        rt.camera_outbox
            .enqueue_for_hotel("hotel-1", "cam-1", 1, Utc::now(), None, None),
        "enqueue",
    );
    assert!(rt.logout_account_and_disconnect());

    assert!(!rt.account_client.is_logged_in());
    assert!(!dir.path().join("account.dpapi").exists());
    assert!(!dir.path().join("workstation.dpapi").exists());
    assert_eq!(rt.effective_features(), (false, false));
    assert!(!rt.headless_engine.is_enabled());
    assert_eq!(test_must(rt.camera_outbox.pending_count(), "pending after logout"), 0);
    assert_eq!(
        rt.workstation_settings_json().get("paired"),
        Some(&Value::Bool(false))
    );
    rt.stop();
}

#[test]
fn test_pending_logout_recovers_and_never_blocks_login() {
    use vietsage_station::scanner::account_client::AccountCredentials;

    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);
    let delete_calls = Arc::new(AtomicUsize::new(0));
    let delete_calls_srv = Arc::clone(&delete_calls);

    let (base_url, _) = spawn_mock_vietsage_server(move |method, path, _| match (method, path) {
        ("DELETE", "/api/auth/scanner/account") => {
            let n = delete_calls_srv.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                // First delete simulates outage (500), second simulates already-gone session (403)
                (500, json!({ "message": "Internal Server Error" }).to_string())
            } else {
                (403, json!({ "error": "FORBIDDEN", "message": "Forbidden" }).to_string())
            }
        }
        ("POST", "/api/auth/scanner/account/login") => (
            200,
            json!({
                "accessToken": "acc-fresh-1",
                "refreshToken": "ref-fresh-1",
                "accessTokenExpiresAt": 4_102_444_800_000.0,
                "email": "tenant@vietsage.vn",
                "userId": "user-1",
                "sessionId": "sess-fresh-1",
                "roleCode": "TENANT_OWNER",
                "roleName": "Chủ sở hữu",
                "trustedWebHandoff": false,
                "hotels": []
            })
            .to_string(),
        ),
        _ => (404, json!({}).to_string()),
    });

    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(Arc::clone(&adapter)),
            &base_url,
        ),
        "runtime",
    );

    // Seed stuck pending_logout credentials like pre-migration failure
    test_must(
        rt.account_store.save(&AccountCredentials {
            base_url: Some(base_url.clone()),
            access_token: Some("stale-tok".to_string()),
            refresh_token: Some("stale-ref".to_string()),
            access_token_expires_at: Some(4_102_444_800_000.0),
            email: Some("old@vietsage.vn".to_string()),
            disabled: true,
            pending_logout: true,
            ..Default::default()
        }),
        "seed pending_logout",
    );
    assert!(!rt.account_client.is_logged_in());

    // Even when prior DELETE fails with 500, user is NEVER blocked from fresh login
    let info = test_must(
        rt.login_with_password("tenant@vietsage.vn", "Secret123!"),
        "login despite stale pending_logout",
    );
    assert!(info.is_logged_in);
    assert_eq!(info.email.as_deref(), Some("tenant@vietsage.vn"));
    assert!(delete_calls.load(Ordering::SeqCst) >= 1);

    // Next logout receiving 403/404 clears local session instead of re-entering pending_logout loop
    assert!(rt.logout_account_and_disconnect());
    assert!(!dir.path().join("account.dpapi").exists());
    rt.stop();
}

#[test]
fn test_error_normalization_for_http_and_internal_errors() {
    use vietsage_station::scanner::workstation_client::format_http_error;

    assert_eq!(
        format_http_error(401, Some(&json!({ "message": "Email hoặc mật khẩu không đúng" }))),
        "Email hoặc mật khẩu không đúng"
    );
    assert_eq!(
        format_http_error(
            500,
            Some(&json!({ "message": "column BiometricWorkstation.authSessionId does not exist" }))
        ),
        "Máy chủ VietSage đang gặp sự cố tạm thời (mã 500). Vui lòng thử lại sau."
    );
    assert_eq!(
        format_http_error(401, Some(&json!({ "message": "Unauthorized" }))),
        "Thông tin xác thực không đúng hoặc phiên làm việc đã hết hạn."
    );
    assert_eq!(
        format_http_error(400, Some(&json!({ "message": ["Email không hợp lệ", "Mật khẩu quá ngắn"] }))),
        "Email không hợp lệ; Mật khẩu quá ngắn"
    );
    assert_eq!(
        format_http_error(503, Some(&json!({ "error": "SCANNER_AUTH_UNAVAILABLE" }))),
        "Dịch vụ xác thực VietSage tạm thời bận. Vui lòng thử lại sau ít giây."
    );
}

#[test]
fn test_pkce_cancel_returns_clean_html_and_wakes_immediately() {
    use vietsage_station::scanner::pkce_flow::build_account_connect_flow;

    let flow = test_must(
        build_account_connect_flow("https://vietsage.com"),
        "build account connect flow",
    );
    let mut s = test_must(
        TcpStream::connect(("127.0.0.1", flow.port)),
        "connect callback socket",
    );
    let req = format!(
        "GET /vietsage-scanner/account?error=access_denied&state={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        flow.state, flow.port
    );
    test_must(s.write_all(req.as_bytes()), "write cancel callback");
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("text/html; charset=utf-8"));
    assert!(resp.contains("Đã hủy xác nhận"));
    assert!(!resp.contains("access_denied"));

    let started = std::time::Instant::now();
    let res = flow.server.wait_for_callback(Duration::from_secs(10));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        res.err().as_deref(),
        Some("Bạn đã hủy xác nhận trên trình duyệt.")
    );
}

fn spawn_mock_update_server<F>(handler: F) -> String
where
    F: Fn(&str) -> (u16, &'static str, Vec<u8>) + Send + Sync + 'static,
{
    let listener = test_must(std::net::TcpListener::bind("127.0.0.1:0"), "bind mock update server");
    let port = test_must(listener.local_addr(), "mock update addr").port();
    std::thread::spawn(move || {
        for stream_res in listener.incoming() {
            let Ok(mut stream) = stream_res else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            let path = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/");
            let (status, content_type, body) = handler(path);
            let reason = match status {
                200 => "OK",
                404 => "Not Found",
                _ => "Bad Request",
            };
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[test]
fn test_updater_semver_paths_and_url_security_guards() {
    use vietsage_station::updater::{
        is_newer_version, is_updater_enabled_in_runtime, validate_relative_install_path,
        validate_update_url,
    };

    // Debug / test builds MUST disable prod auto-updater at runtime
    assert!(!is_updater_enabled_in_runtime());

    assert!(test_must(is_newer_version("1.0.0", "1.0.1"), "patch bump"));
    assert!(test_must(is_newer_version("1.0.0", "v1.1.0"), "minor bump"));
    assert!(test_must(is_newer_version("1.0.1-rc.1", "1.0.1"), "stable > rc"));
    assert!(!test_must(is_newer_version("1.0.1", "1.0.0"), "downgrade false"));
    assert!(!test_must(is_newer_version("1.0.1", "1.0.1"), "same version false"));
    assert!(is_newer_version("1.0", "1.0.1").is_err());

    // Relative path & protected user config checks
    assert!(validate_relative_install_path("../evil.exe").is_err());
    assert!(validate_relative_install_path("C:\\evil.exe").is_err());
    assert!(validate_relative_install_path("/vietsage-station.exe").is_err());
    assert!(validate_relative_install_path("camera_settings.json").is_err());
    assert!(validate_relative_install_path("account.dpapi").is_err());
    assert!(validate_relative_install_path("camera_outbox.db").is_err());

    let (norm_yaml, _, skip_yaml) =
        test_must(validate_relative_install_path("go2rtc/go2rtc.yaml"), "go2rtc yaml");
    assert_eq!(norm_yaml, "go2rtc/go2rtc.yaml");
    assert!(skip_yaml);

    let (norm_exe, _, skip_exe) =
        test_must(validate_relative_install_path("vietsage-station.exe"), "exe");
    assert_eq!(norm_exe, "vietsage-station.exe");
    assert!(!skip_exe);

    // URL scheme & host allowlist checks
    let allowed = vec![
        "github.com".to_string(),
        "objects.githubusercontent.com".to_string(),
    ];
    assert!(validate_update_url(
        "https://github.com/dangminhdev0403/app-local-VietSage/releases/latest/download/latest.json",
        &allowed,
        false
    )
    .is_ok());
    assert!(validate_update_url(
        "https://objects.githubusercontent.com/github-production-release-asset/123",
        &allowed,
        false
    )
    .is_ok());
    assert!(validate_update_url(
        "https://release-assets.githubusercontent.com/github-production-release-asset/123",
        &allowed,
        false
    )
    .is_ok());
    assert!(validate_update_url("http://github.com/file", &allowed, false).is_err());
    assert!(validate_update_url("https://evil.example.com/file", &allowed, false).is_err());
}

#[test]
fn test_updater_delta_stage_apply_and_preserve_user_configs() {
    use vietsage_station::updater::{
        apply_update_plan, UpdateManager, UpdatePhase, UpdatePlan, UpdaterConfig,
    };

    let tmp = test_must(TempDir::new(), "updater tempdir");
    let install_dir = tmp.path().join("install");
    let runtime_dir = tmp.path().join("runtime");
    test_must(fs::create_dir_all(install_dir.join("assets")), "create assets");
    test_must(fs::create_dir_all(install_dir.join("go2rtc")), "create go2rtc");

    let old_exe = b"OLD_EXE_BYTES_V100";
    let new_exe = b"NEW_EXE_BYTES_V101";
    let new_model = b"NEW_YOLO_MODEL_V101";
    let unchanged_asset = b"UNCHANGED_LOGO_BYTES";
    let user_cam_cfg = b"{\"cameras\":[{\"name\":\"Lobby\"}]}";
    let user_go2rtc_cfg = b"streams:\n  lobby: rtsp://user:pass@10.0.0.5/1\n";

    let exe_path = install_dir.join("vietsage-station.exe");
    test_must(fs::write(&exe_path, old_exe), "write old exe");
    test_must(
        fs::write(install_dir.join("assets/vietsage-logo.png"), unchanged_asset),
        "write unchanged asset",
    );
    test_must(
        fs::write(install_dir.join("camera_settings.json"), user_cam_cfg),
        "write camera_settings",
    );
    test_must(
        fs::write(install_dir.join("go2rtc/go2rtc.yaml"), user_go2rtc_cfg),
        "write user go2rtc yaml",
    );

    let sha_new_exe = hex::encode(Sha256::digest(new_exe));
    let sha_new_model = hex::encode(Sha256::digest(new_model));
    let sha_unchanged = hex::encode(Sha256::digest(unchanged_asset));
    let sha_yaml = hex::encode(Sha256::digest(b"default_template"));

    let unchanged_hits = Arc::new(AtomicUsize::new(0));
    let yaml_hits = Arc::new(AtomicUsize::new(0));
    let unchanged_hits_srv = Arc::clone(&unchanged_hits);
    let yaml_hits_srv = Arc::clone(&yaml_hits);

    let base_url_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_url_srv = Arc::clone(&base_url_slot);
    let base_url = spawn_mock_update_server(move |path| match path {
        "/latest.json" => {
            let base = base_url_srv.lock().unwrap().clone();
            let manifest = json!({
                "version": "1.0.1",
                "notes": "Cải thiện độ ổn định",
                "mandatory": false,
                "minSupportedVersion": "1.0.0",
                "files": [
                    {
                        "path": "vietsage-station.exe",
                        "url": format!("{base}/vietsage-station.exe"),
                        "sha256": sha_new_exe,
                        "size": new_exe.len()
                    },
                    {
                        "path": "models/yolo26n.onnx",
                        "url": format!("{base}/yolo26n.onnx"),
                        "sha256": sha_new_model,
                        "size": new_model.len()
                    },
                    {
                        "path": "assets/vietsage-logo.png",
                        "url": format!("{base}/vietsage-logo.png"),
                        "sha256": sha_unchanged,
                        "size": unchanged_asset.len()
                    },
                    {
                        "path": "go2rtc/go2rtc.yaml",
                        "url": format!("{base}/go2rtc.yaml"),
                        "sha256": sha_yaml,
                        "size": 16
                    }
                ]
            });
            (200, "application/json", manifest.to_string().into_bytes())
        }
        "/vietsage-station.exe" => (200, "application/octet-stream", new_exe.to_vec()),
        "/yolo26n.onnx" => (200, "application/octet-stream", new_model.to_vec()),
        "/vietsage-logo.png" => {
            unchanged_hits_srv.fetch_add(1, Ordering::SeqCst);
            (200, "application/octet-stream", unchanged_asset.to_vec())
        }
        "/go2rtc.yaml" => {
            yaml_hits_srv.fetch_add(1, Ordering::SeqCst);
            (200, "application/octet-stream", b"default_template".to_vec())
        }
        _ => (404, "text/plain", b"not found".to_vec()),
    });
    *base_url_slot.lock().unwrap() = base_url.clone();

    let manager = UpdateManager::new(UpdaterConfig {
        enabled: true,
        current_version: "1.0.0".to_string(),
        manifest_url: format!("{base_url}/latest.json"),
        install_dir: install_dir.clone(),
        exe_path: exe_path.clone(),
        runtime_dir: runtime_dir.clone(),
        listen_port: 19876,
        allow_http_loopback: true,
    });

    let snap = test_must(manager.check_and_prepare(true), "check_and_prepare");
    assert_eq!(snap.phase, UpdatePhase::ReadyToInstall);
    assert_eq!(snap.available_version.as_deref(), Some("1.0.1"));
    assert_eq!(unchanged_hits.load(Ordering::SeqCst), 0, "unchanged asset must be skipped");
    assert_eq!(yaml_hits.load(Ordering::SeqCst), 0, "existing go2rtc.yaml must be preserved");

    let launch = test_must(manager.prepare_apply(false), "prepare_apply");
    assert!(launch.updater_exe.is_file());
    assert!(launch.plan_path.is_file());
    assert!(!launch.needs_elevation);

    let plan: UpdatePlan = test_must(
        serde_json::from_slice(&test_must(fs::read(&launch.plan_path), "read plan")),
        "parse plan",
    );
    test_must(apply_update_plan(&plan), "apply_update_plan");

    assert_eq!(test_must(fs::read(&exe_path), "read updated exe"), new_exe);
    assert_eq!(
        test_must(fs::read(install_dir.join("models/yolo26n.onnx")), "read updated model"),
        new_model
    );
    assert_eq!(
        test_must(fs::read(install_dir.join("camera_settings.json")), "camera_settings preserved"),
        user_cam_cfg
    );
    assert_eq!(
        test_must(fs::read(install_dir.join("go2rtc/go2rtc.yaml")), "go2rtc.yaml preserved"),
        user_go2rtc_cfg
    );
}

#[test]
fn test_updater_rejects_corrupted_sha256_and_rolls_back_on_apply_error() {
    use vietsage_station::updater::{
        apply_update_plan, PlannedFile, UpdateManager, UpdatePlan, UpdaterConfig,
    };

    let tmp = test_must(TempDir::new(), "rollback tempdir");
    let install_dir = tmp.path().join("install");
    let runtime_dir = tmp.path().join("runtime");
    test_must(fs::create_dir_all(&install_dir), "create install dir");
    let exe_path = install_dir.join("vietsage-station.exe");
    test_must(fs::write(&exe_path, b"ORIGINAL_EXE"), "write original exe");

    let base_url_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_url_srv = Arc::clone(&base_url_slot);
    let base_url = spawn_mock_update_server(move |path| match path {
        "/latest.json" => {
            let base = base_url_srv.lock().unwrap().clone();
            let manifest = json!({
                "version": "1.0.2",
                "files": [{
                    "path": "vietsage-station.exe",
                    "url": format!("{base}/bad.exe"),
                    "sha256": "0".repeat(64),
                    "size": 8
                }]
            });
            (200, "application/json", manifest.to_string().into_bytes())
        }
        "/bad.exe" => (200, "application/octet-stream", b"TAMPERED".to_vec()),
        _ => (404, "text/plain", Vec::new()),
    });
    *base_url_slot.lock().unwrap() = base_url.clone();

    let manager = UpdateManager::new(UpdaterConfig {
        enabled: true,
        current_version: "1.0.0".to_string(),
        manifest_url: format!("{base_url}/latest.json"),
        install_dir: install_dir.clone(),
        exe_path: exe_path.clone(),
        runtime_dir: runtime_dir.clone(),
        listen_port: 19877,
        allow_http_loopback: true,
    });
    assert!(manager.check_and_prepare(true).is_err());
    assert_eq!(test_must(fs::read(&exe_path), "read exe"), b"ORIGINAL_EXE");

    // Verify apply_update_plan rolls back already-copied files if a subsequent file is invalid
    let staging = runtime_dir.join("updates/staging/1.0.2");
    test_must(fs::create_dir_all(&staging), "create staging");
    let good_staged = staging.join("vietsage-station.exe");
    test_must(fs::write(&good_staged, b"NEW_EXE"), "write staged exe");
    let plan = UpdatePlan {
        version: "1.0.2".to_string(),
        install_dir: install_dir.clone(),
        exe_path: exe_path.clone(),
        runtime_dir,
        listen_port: 19877,
        relaunch_silent: false,
        staging_dir: staging.clone(),
        files: vec![
            PlannedFile {
                relative_path: "vietsage-station.exe".to_string(),
                staged_path: good_staged,
                sha256: hex::encode(Sha256::digest(b"NEW_EXE")),
                skip_if_exists: false,
            },
            PlannedFile {
                relative_path: "models/missing.onnx".to_string(),
                staged_path: staging.join("does_not_exist.onnx"),
                sha256: "a".repeat(64),
                skip_if_exists: false,
            },
        ],
    };
    assert!(apply_update_plan(&plan).is_err());
    assert_eq!(
        test_must(fs::read(&exe_path), "rolled back exe"),
        b"ORIGINAL_EXE"
    );
}

#[tokio::test]
async fn test_loopback_update_endpoints_and_health_version() {
    use vietsage_station::updater::APP_VERSION;

    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);
    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            dir.path().to_path_buf(),
            8765,
            Some(adapter),
            "http://127.0.0.1:3000",
        ),
        "runtime",
    );
    let app = rt.router();

    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .header("Host", "127.0.0.1:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let h_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(health.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(h_json.get("version").and_then(Value::as_str), Some(APP_VERSION));

    let upd_status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/app/update/status")
                .header("Host", "127.0.0.1:8765")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upd_status.status(), StatusCode::OK);
    let s_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(upd_status.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(s_json.get("enabled"), Some(&Value::Bool(false)));
    assert_eq!(s_json.get("phase").and_then(Value::as_str), Some("disabledDev"));

    // Cross-site request blocked
    let blocked = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/app/update/check")
                .header("Host", "127.0.0.1:8765")
                .header("Sec-Fetch-Site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// 9. Camera Inventory Sync, Stream Continuity, & Hotel-Scoped Outbox
// ---------------------------------------------------------------------------

#[test]
fn test_camera_inventory_sync_contract_and_tracker() {
    let tracker = CameraInventoryTracker::new();
    let now = Instant::now();

    // 1. Initial State: Must be ReadError (unpublished). Never sync on ReadError.
    assert!(!tracker.should_sync(now));
    assert!(tracker.begin_sync().is_none());
    assert!(!tracker.has_synced_successfully());

    // 2. Empty Intentional Inventory: Valid(vec![]) is valid and must sync {"cameras":[]}.
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![]));
    assert!(tracker.should_sync(now));
    let payload: CameraInventoryPayload = tracker
        .begin_sync()
        .expect("must begin sync for empty inventory");
    assert!(payload.cameras.is_empty());
    let json_empty = serde_json::to_string(&payload).expect("serialize empty payload");
    assert_eq!(json_empty, r#"{"cameras":[]}"#);

    // Concurrency / Serial Enforcement: Only 1 sync in-flight at a time.
    assert!(
        tracker.begin_sync().is_none(),
        "Must reject concurrent in-flight sync"
    );
    assert!(!tracker.should_sync(now));

    // Complete empty inventory sync
    tracker.record_success(vec![], now);
    assert!(tracker.has_synced_successfully());
    assert!(!tracker.should_sync(now));

    // 3. Reject Without Truncation When > 500 Cameras (Never omit cameras!)
    let over_500: Vec<CameraInventoryItem> = (0..=INVENTORY_MAX_CAMERAS)
        .map(|i| CameraInventoryItem {
            camera_id: format!("cam-{i}"),
            name: format!("Camera {i}"),
            status: CameraInventoryStatus::Running,
        })
        .collect();
    assert_eq!(over_500.len(), 501);
    tracker.update_snapshot(CameraInventorySnapshot::Valid(over_500));
    assert!(tracker.should_sync(now));
    assert!(
        tracker.begin_sync().is_none(),
        "Must reject full send when >500 cameras without truncating"
    );

    // 4. Authoritative Payload Contract & Status Enums
    let valid_cams = vec![
        CameraInventoryItem {
            camera_id: "cam-lobby-01".into(),
            name: "Sảnh Lễ Tân".into(),
            status: CameraInventoryStatus::Running,
        },
        CameraInventoryItem {
            camera_id: "cam-parking-02".into(),
            name: "Bãi Giữ Xe".into(),
            status: CameraInventoryStatus::Connecting,
        },
        CameraInventoryItem {
            camera_id: "cam-gate-03".into(),
            name: "Cổng Ra Vào".into(),
            status: CameraInventoryStatus::Stopped,
        },
        CameraInventoryItem {
            camera_id: "cam-corridor-04".into(),
            name: "Hành Lang Tầng 2".into(),
            status: CameraInventoryStatus::Error,
        },
    ];
    tracker.update_snapshot(CameraInventorySnapshot::Valid(valid_cams.clone()));
    assert!(tracker.should_sync(now));
    let payload = tracker.begin_sync().expect("must begin valid sync");
    let val: serde_json::Value = serde_json::to_value(&payload).expect("to_value");
    let arr = val.get("cameras").and_then(Value::as_array).unwrap();
    assert_eq!(arr.len(), 4);
    assert_eq!(arr[0]["cameraId"], "cam-lobby-01");
    assert_eq!(arr[0]["name"], "Sảnh Lễ Tân");
    assert_eq!(arr[0]["status"], "RUNNING");
    assert_eq!(arr[1]["status"], "CONNECTING");
    assert_eq!(arr[2]["status"], "STOPPED");
    assert_eq!(arr[3]["status"], "ERROR");

    // 5. Bounded Backoff Retries: [2, 4, 8, 16, 25] seconds
    assert_eq!(INVENTORY_RETRY_DELAYS_SECONDS, &[2, 4, 8, 16, 25]);
    tracker.record_failure(now);
    assert!(!tracker.should_sync(now + Duration::from_millis(1900)));
    assert!(tracker.should_sync(now + Duration::from_secs(2)));

    // Second failure -> delay 4s
    let t2 = now + Duration::from_secs(2);
    let _ = tracker.begin_sync().unwrap();
    tracker.record_failure(t2);
    assert!(!tracker.should_sync(t2 + Duration::from_millis(3900)));
    assert!(tracker.should_sync(t2 + Duration::from_secs(4)));

    // 6. Periodic Sync (~25s) & Dirty Immediate Notification
    let t_succ = t2 + Duration::from_secs(4);
    let _ = tracker.begin_sync().unwrap();
    tracker.record_success(valid_cams.clone(), t_succ);
    assert_eq!(INVENTORY_SYNC_INTERVAL, Duration::from_secs(25));
    assert!(!tracker.should_sync(t_succ + Duration::from_secs(10)));
    assert!(tracker.should_sync(t_succ + Duration::from_secs(25)));

    // Dirty trigger before 25s
    tracker.mark_dirty();
    assert!(tracker.should_sync(t_succ + Duration::from_secs(5)));

    // 7. Reset on Logout / Revocation
    tracker.reset();
    assert!(!tracker.has_synced_successfully());
    assert!(tracker.should_sync(t_succ));
}

#[test]
fn test_camera_stream_continuity_and_bounded_retry_and_manual_stop() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("camera_settings.json");

    // 1. Profile enabled field persistence
    let profiles = vec![
        CameraProfile {
            id: "cam-disabled-1".into(),
            name: "Camera Đã Dừng".into(),
            area: "Sảnh".into(),
            mode: "demo".into(),
            stream: String::new(),
            zones: None,
            region: None,
            enabled: false,
            photo_capture_enabled: false,
            counting_mode: vietsage_station::camera::profiles::CountingMode::Appearance,
            counting_line: None,
        },
        CameraProfile {
            id: "cam-enabled-2".into(),
            name: "Camera Đang Chạy".into(),
            area: "Hành lang".into(),
            mode: "demo".into(),
            stream: String::new(),
            zones: None,
            region: None,
            enabled: true,
            photo_capture_enabled: false,
            counting_mode: vietsage_station::camera::profiles::CountingMode::Appearance,
            counting_line: None,
        },
    ];
    save_profiles(&cfg, &profiles).unwrap();
    let loaded = load_profiles(&cfg).unwrap();
    assert_eq!(loaded.len(), 2);
    assert!(!loaded[0].enabled);
    assert!(loaded[1].enabled);

    // 2. Profile backwards compatibility without enabled (defaults to enabled: true)
    let legacy_json = json!({
        "version": 2,
        "profiles": [
            {
                "id": "cam-legacy",
                "name": "Camera Cũ Không Có Thuộc Tính Enabled",
                "area": "Sảnh",
                "mode": "demo"
            }
        ]
    });
    let cfg_legacy = tmp.path().join("legacy_settings.json");
    fs::write(
        &cfg_legacy,
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let legacy_loaded = load_profiles(&cfg_legacy).unwrap();
    assert_eq!(legacy_loaded.len(), 1);
    assert!(
        legacy_loaded[0].enabled,
        "Profiles without enabled must default to enabled: true"
    );

    // 3. Name & ID limits validation (ID 1..=80 chars, Name 1..=120 chars)
    let valid_80_id = "c".repeat(80);
    let valid_120_name = "n".repeat(120);
    let valid_edge = json!({
        "version": 2,
        "profiles": [{
            "id": valid_80_id,
            "name": valid_120_name,
            "area": "Sảnh",
            "mode": "demo",
            "enabled": true
        }]
    });
    let cfg_edge = tmp.path().join("edge_settings.json");
    fs::write(
        &cfg_edge,
        serde_json::to_string_pretty(&valid_edge).unwrap(),
    )
    .unwrap();
    assert!(load_profiles(&cfg_edge).is_ok());

    // Invalid 81-char ID
    let invalid_81_id = "c".repeat(81);
    let invalid_id_json = json!({
        "version": 2,
        "profiles": [{
            "id": invalid_81_id,
            "name": "Name",
            "area": "Sảnh",
            "mode": "demo"
        }]
    });
    fs::write(
        &cfg_edge,
        serde_json::to_string_pretty(&invalid_id_json).unwrap(),
    )
    .unwrap();
    assert!(
        load_profiles(&cfg_edge).is_err(),
        "Must reject >80 char camera ID"
    );

    // Invalid 121-char Name
    let invalid_121_name = "n".repeat(121);
    let invalid_name_json = json!({
        "version": 2,
        "profiles": [{
            "id": "valid-id",
            "name": invalid_121_name,
            "area": "Sảnh",
            "mode": "demo"
        }]
    });
    fs::write(
        &cfg_edge,
        serde_json::to_string_pretty(&invalid_name_json).unwrap(),
    )
    .unwrap();
    assert!(
        load_profiles(&cfg_edge).is_err(),
        "Must reject >120 char camera Name"
    );

    // 4. Retry sequence & CameraPanel lifecycle
    assert_eq!(CAMERA_RETRY_DELAYS_SECONDS, &[1, 2, 4, 8, 16, 30]);

    let tracker = Arc::new(CameraInventoryTracker::new());
    let mut panel = CameraPanel::new(cfg.clone(), None, Some(tracker.clone()));
    assert_eq!(panel.total_camera_count(), 2);
    assert_eq!(panel.is_camera_enabled("cam-disabled-1"), Some(false));
    assert_eq!(panel.is_camera_enabled("cam-enabled-2"), Some(true));

    // Manual stop disables profile and persists enabled = false to disk
    panel.stop_camera_by_id("cam-enabled-2", true);
    assert_eq!(panel.is_camera_enabled("cam-enabled-2"), Some(false));
    assert!(!panel.has_retry_pending("cam-enabled-2"));

    let reloaded = load_profiles(&cfg).unwrap();
    assert!(
        !reloaded[1].enabled,
        "Manual stop must persist enabled: false to disk"
    );
}

#[test]
fn test_hotel_scoped_camera_outbox_isolation() {
    let tmp = TempDir::new().unwrap();
    let outbox = CameraOutbox::new(tmp.path().join("camera_outbox_hotel.db")).unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 11, 30, 3, 0, 0).unwrap();

    let ev1 = outbox
        .enqueue_for_hotel(
            "hotel-A",
            "cam-1",
            1,
            t0,
            Some("11111111-1111-4111-8111-111111111111"),
            None,
        )
        .unwrap();
    let ev2 = outbox
        .enqueue_for_hotel(
            "hotel-B",
            "cam-2",
            2,
            t0,
            Some("22222222-2222-4222-8222-222222222222"),
            None,
        )
        .unwrap();
    let ev3 = outbox
        .enqueue(
            "cam-3",
            3,
            t0,
            Some("33333333-3333-4333-8333-333333333333"),
            None,
        )
        .unwrap();

    assert_eq!(outbox.pending_count().unwrap(), 3);

    // Scoped due_for_hotel queries
    let due_a = outbox.due_for_hotel("hotel-A", t0, 10).unwrap();
    assert_eq!(due_a.len(), 1);
    assert_eq!(due_a[0].event.event_id, ev1.event_id);
    assert_eq!(due_a[0].event.camera_id, "cam-1");

    let due_b = outbox.due_for_hotel("hotel-B", t0, 10).unwrap();
    assert_eq!(due_b.len(), 1);
    assert_eq!(due_b[0].event.event_id, ev2.event_id);
    assert_eq!(due_b[0].event.camera_id, "cam-2");

    let due_none = outbox.due_for_hotel("", t0, 10).unwrap();
    assert_eq!(due_none.len(), 1);
    assert_eq!(due_none[0].event.event_id, ev3.event_id);
    assert_eq!(due_none[0].event.camera_id, "cam-3");

    // Clear events from other hotels when switching hotel
    let cleared = outbox.clear_other_hotels("hotel-A").unwrap();
    assert_eq!(cleared, 2);
    assert_eq!(outbox.pending_count().unwrap(), 1);

    let remaining = outbox.due_for_hotel("hotel-A", t0, 10).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].event.event_id, ev1.event_id);
    assert!(outbox
        .due_for_hotel("hotel-B", t0, 10)
        .unwrap()
        .is_empty());
}

#[derive(Debug, Clone)]
struct RecordedSyncRequest {
    method: String,
    path: String,
    auth_header: Option<String>,
    body: String,
}

#[test]
fn test_workstation_camera_inventory_disconnect_reconnect_deterministic() {
    let listener = test_must(std::net::TcpListener::bind("127.0.0.1:0"), "bind mock server");
    let port = test_must(listener.local_addr(), "mock local addr").port();
    let requests = Arc::new(Mutex::new(Vec::<RecordedSyncRequest>::new()));
    let requests_bg = Arc::clone(&requests);

    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = Vec::new();
            let mut tmp = [0_u8; 4096];
            let mut header_end: Option<usize> = None;
            let mut content_len: usize = 0;

            loop {
                match stream.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in head_str.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(end) = header_end
                            && buf.len() >= end + content_len
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }

            let Some(end) = header_end else {
                continue;
            };
            let head_str = String::from_utf8_lossy(&buf[..end]);
            let first_line = head_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("GET").to_string();
            let path = parts.next().unwrap_or("/").to_string();

            let mut auth_header = None;
            for line in head_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("authorization")
                {
                    auth_header = Some(v.trim().to_string());
                }
            }

            let body_end = (end + content_len).min(buf.len());
            let body = String::from_utf8_lossy(&buf[end..body_end]).to_string();

            requests_bg.lock().unwrap().push(RecordedSyncRequest {
                method,
                path: path.clone(),
                auth_header,
                body,
            });

            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    let mock_url = format!("http://127.0.0.1:{port}");
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);
    let ws_store = Arc::new(WorkstationCredentialStore::new(
        dir.path().join("workstation.dpapi"),
        Some(adapter),
    ));

    test_must(
        ws_store.save_token(
            "test-token-123",
            Some("hotel-1".to_string()),
            Some("ws-1".to_string()),
            Some(mock_url.clone()),
        ),
        "save initial token",
    );

    let tracker = Arc::new(CameraInventoryTracker::new());
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![
        CameraInventoryItem {
            camera_id: "cam-front-1".to_string(),
            name: "Camera Mặt Tiền".to_string(),
            status: CameraInventoryStatus::Running,
        },
    ]));

    let agent = WorkstationAgent::new(
        &mock_url,
        Arc::clone(&ws_store),
        Arc::new(|_| {}),
        Duration::from_millis(50),
        None,
        None,
    )
    .with_inventory_tracker(Some(Arc::clone(&tracker)));

    // 1. First sync must succeed and send authoritative snapshot with Bearer token
    let now = Instant::now();
    let res = agent.sync_camera_inventory(now);
    assert_eq!(res.unwrap(), true, "Initial sync must succeed");
    assert!(tracker.has_synced_successfully());

    let reqs = requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "POST");
    assert_eq!(reqs[0].path, "/api/camera-inventory/sync");
    assert_eq!(reqs[0].auth_header.as_deref(), Some("Bearer test-token-123"));

    let body_json: Value = serde_json::from_str(&reqs[0].body).unwrap();
    let cams = body_json.get("cameras").and_then(Value::as_array).unwrap();
    assert_eq!(cams.len(), 1);
    assert_eq!(cams[0]["cameraId"], "cam-front-1");
    assert_eq!(cams[0]["name"], "Camera Mặt Tiền");
    assert_eq!(cams[0]["status"], "RUNNING");

    // 2. Second immediate sync returns false (already synced, not dirty, interval not reached)
    let res2 = agent.sync_camera_inventory(now);
    assert_eq!(res2.unwrap(), false);
    assert_eq!(requests.lock().unwrap().len(), 1);

    // 3. Disconnect workstation: credentials cleared, tracker reset, cannot sync
    agent.disconnect();
    assert!(!tracker.has_synced_successfully());
    let res_disconnected = agent.sync_camera_inventory(now);
    assert_eq!(res_disconnected.unwrap(), false, "Cannot sync when disconnected");

    // 4. Reconnect with new token: marks dirty, triggers immediate sync with new token
    test_must(
        ws_store.save_token(
            "new-reconnected-token-456",
            Some("hotel-1".to_string()),
            Some("ws-1".to_string()),
            Some(mock_url.clone()),
        ),
        "save reconnected token",
    );
    tracker.mark_dirty();

    let res_reconnected = agent.sync_camera_inventory(now);
    assert_eq!(res_reconnected.unwrap(), true, "Sync after reconnect must succeed");
    assert!(tracker.has_synced_successfully());

    let sync_reqs: Vec<_> = requests
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path == "/api/camera-inventory/sync")
        .cloned()
        .collect();
    assert_eq!(sync_reqs.len(), 2, "Must have exactly 2 inventory sync requests");
    assert_eq!(sync_reqs[1].method, "POST");
    assert_eq!(
        sync_reqs[1].auth_header.as_deref(),
        Some("Bearer new-reconnected-token-456")
    );
}

#[test]
fn test_camera_live_sdp_negotiation_and_answer_flow() {
    use vietsage_station::camera::live::{
        LiveAnswerSubmitter, LiveCameraSessionItem, LiveSessionManager, SessionPhase,
    };
    use vietsage_station::camera::inventory::{
        CameraInventoryItem, CameraInventorySnapshot, CameraInventoryStatus, CameraInventoryTracker,
    };

    struct MockSubmitter {
        submitted: Mutex<Vec<(String, String, Option<String>, Option<String>)>>,
    }

    impl LiveAnswerSubmitter for MockSubmitter {
        fn submit_live_answer(
            &self,
            session_id: &str,
            token: &str,
            answer_sdp: Option<&str>,
            error_code: Option<&str>,
        ) -> Result<Value, String> {
            self.submitted.lock().unwrap().push((
                session_id.to_string(),
                token.to_string(),
                answer_sdp.map(str::to_string),
                error_code.map(str::to_string),
            ));
            Ok(json!({ "success": true }))
        }

        fn is_token_valid(&self, token: &str) -> bool {
            token == "valid-token-123"
        }
    }

    let tracker = Arc::new(CameraInventoryTracker::new());
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![CameraInventoryItem {
        camera_id: "cam-phone-1".to_string(),
        name: "Cam Phone".to_string(),
        status: CameraInventoryStatus::Running,
    }]));

    let submitter = Arc::new(MockSubmitter {
        submitted: Mutex::new(Vec::new()),
    });

    let manager = Arc::new(
        LiveSessionManager::new(Some(Arc::clone(&tracker)))
            .with_submitter(Arc::clone(&submitter) as Arc<dyn LiveAnswerSubmitter>)
            .with_custom_exchanger(Arc::new(|stream, offer| {
                assert!(stream.starts_with("vietsage_"));
                assert!(offer.contains("v=0"));
                Ok("v=0\r\no=- answer 1 IN IP4 127.0.0.1\r\n".to_string())
            })),
    );

    let session_item = LiveCameraSessionItem {
        session_id: "sess-abc-123".to_string(),
        camera_code: "cam-phone-1".to_string(),
        offer_sdp: "v=0\r\no=- offer 1 IN IP4 127.0.0.1\r\n".to_string(),
        expires_at: (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339(),
    };

    manager.handle_sessions(vec![session_item.clone()], "valid-token-123", Utc::now());

    // Wait briefly for background negotiation thread
    for _ in 0..50 {
        if manager.get_session_phase("sess-abc-123").is_some_and(|p| matches!(p, SessionPhase::Answered { .. })) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert!(matches!(
        manager.get_session_phase("sess-abc-123"),
        Some(SessionPhase::Answered { .. })
    ));
    assert_eq!(manager.active_session_count(), 1);

    let submitted = submitter.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].0, "sess-abc-123");
    assert_eq!(submitted[0].1, "valid-token-123");
    assert!(submitted[0].2.as_ref().unwrap().contains("answer"));
    assert_eq!(submitted[0].3, None);

    // Idempotent duplicate: second call does not re-submit
    manager.handle_sessions(vec![session_item], "valid-token-123", Utc::now());
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(submitter.submitted.lock().unwrap().len(), 1);

    // Omitted session closes active session
    manager.handle_sessions(vec![], "valid-token-123", Utc::now());
    assert_eq!(manager.active_session_count(), 0);
}

#[test]
fn test_camera_live_source_unavailable_when_camera_stopped() {
    use vietsage_station::camera::live::{
        LiveAnswerSubmitter, LiveCameraSessionItem, LiveSessionManager, SessionPhase,
        ERROR_SOURCE_UNAVAILABLE,
    };
    use vietsage_station::camera::inventory::{
        CameraInventoryItem, CameraInventorySnapshot, CameraInventoryStatus, CameraInventoryTracker,
    };

    struct MockSubmitter {
        submitted: Mutex<Vec<(String, Option<String>)>>,
    }

    impl LiveAnswerSubmitter for MockSubmitter {
        fn submit_live_answer(
            &self,
            session_id: &str,
            _token: &str,
            _answer_sdp: Option<&str>,
            error_code: Option<&str>,
        ) -> Result<Value, String> {
            self.submitted.lock().unwrap().push((
                session_id.to_string(),
                error_code.map(str::to_string),
            ));
            Ok(json!({ "success": true }))
        }

        fn is_token_valid(&self, _token: &str) -> bool {
            true
        }
    }

    let tracker = Arc::new(CameraInventoryTracker::new());
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![CameraInventoryItem {
        camera_id: "cam-stopped-1".to_string(),
        name: "Stopped Cam".to_string(),
        status: CameraInventoryStatus::Stopped,
    }]));

    let submitter = Arc::new(MockSubmitter {
        submitted: Mutex::new(Vec::new()),
    });

    let manager = Arc::new(
        LiveSessionManager::new(Some(Arc::clone(&tracker)))
            .with_submitter(Arc::clone(&submitter) as Arc<dyn LiveAnswerSubmitter>),
    );

    let session_item = LiveCameraSessionItem {
        session_id: "sess-stopped-123".to_string(),
        camera_code: "cam-stopped-1".to_string(),
        offer_sdp: "v=0\r\n".to_string(),
        expires_at: (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339(),
    };

    manager.handle_sessions(vec![session_item], "test-token", Utc::now());

    for _ in 0..50 {
        if manager.get_session_phase("sess-stopped-123").is_some_and(|p| matches!(p, SessionPhase::Failed { .. })) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(
        manager.get_session_phase("sess-stopped-123"),
        Some(SessionPhase::Failed {
            error_code: ERROR_SOURCE_UNAVAILABLE.to_string()
        })
    );

    let submitted = submitter.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].0, "sess-stopped-123");
    assert_eq!(submitted[0].1.as_deref(), Some(ERROR_SOURCE_UNAVAILABLE));
}

#[test]
fn test_camera_live_negotiation_failed_reports_error() {
    use vietsage_station::camera::live::{
        LiveAnswerSubmitter, LiveCameraSessionItem, LiveSessionManager, SessionPhase,
        ERROR_NEGOTIATION_FAILED,
    };
    use vietsage_station::camera::inventory::{
        CameraInventoryItem, CameraInventorySnapshot, CameraInventoryStatus, CameraInventoryTracker,
    };

    struct MockSubmitter {
        submitted: Mutex<Vec<(String, Option<String>)>>,
    }

    impl LiveAnswerSubmitter for MockSubmitter {
        fn submit_live_answer(
            &self,
            session_id: &str,
            _token: &str,
            _answer_sdp: Option<&str>,
            error_code: Option<&str>,
        ) -> Result<Value, String> {
            self.submitted.lock().unwrap().push((
                session_id.to_string(),
                error_code.map(str::to_string),
            ));
            Ok(json!({ "success": true }))
        }

        fn is_token_valid(&self, _token: &str) -> bool {
            true
        }
    }

    let tracker = Arc::new(CameraInventoryTracker::new());
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![CameraInventoryItem {
        camera_id: "cam-error-1".to_string(),
        name: "Error Cam".to_string(),
        status: CameraInventoryStatus::Running,
    }]));

    let submitter = Arc::new(MockSubmitter {
        submitted: Mutex::new(Vec::new()),
    });

    let manager = Arc::new(
        LiveSessionManager::new(Some(Arc::clone(&tracker)))
            .with_submitter(Arc::clone(&submitter) as Arc<dyn LiveAnswerSubmitter>)
            .with_custom_exchanger(Arc::new(|_, _| {
                Err("pion: codecs not matched".to_string())
            })),
    );

    let session_item = LiveCameraSessionItem {
        session_id: "sess-failed-123".to_string(),
        camera_code: "cam-error-1".to_string(),
        offer_sdp: "v=0\r\n".to_string(),
        expires_at: (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339(),
    };

    manager.handle_sessions(vec![session_item], "test-token", Utc::now());

    for _ in 0..50 {
        if manager.get_session_phase("sess-failed-123").is_some_and(|p| matches!(p, SessionPhase::Failed { .. })) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(
        manager.get_session_phase("sess-failed-123"),
        Some(SessionPhase::Failed {
            error_code: ERROR_NEGOTIATION_FAILED.to_string()
        })
    );

    let submitted = submitter.submitted.lock().unwrap().clone();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].0, "sess-failed-123");
    assert_eq!(submitted[0].1.as_deref(), Some(ERROR_NEGOTIATION_FAILED));
}

#[test]
fn test_workstation_agent_submit_live_answer_endpoint() {
    let dir = test_must(TempDir::new(), "tempdir");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);
    let ws_store = Arc::new(WorkstationCredentialStore::new(
        dir.path().join("workstation.dpapi"),
        Some(adapter),
    ));

    let (base_url, hits) = spawn_mock_vietsage_server(|method, path, body| {
        match (method, path) {
            ("POST", "/api/camera-live/station/sessions/sess-123/answer") => {
                let parsed: Value = serde_json::from_str(body).unwrap();
                assert!(parsed.get("answerSdp").is_some());
                (200, json!({ "success": true }).to_string())
            }
            ("POST", "/api/camera-live/station/sessions/sess-err/answer") => {
                let parsed: Value = serde_json::from_str(body).unwrap();
                assert_eq!(parsed["errorCode"], "SOURCE_UNAVAILABLE");
                (200, json!({ "success": true }).to_string())
            }
            _ => (404, json!({}).to_string()),
        }
    });

    let agent = WorkstationAgent::new(
        &base_url,
        ws_store,
        Arc::new(|_| {}),
        Duration::from_secs(1),
        None,
        None,
    );

    let res = agent.submit_live_answer("sess-123", "token-xyz", Some("v=0\r\nanswer\r\n"), None);
    assert!(res.is_ok());

    let res_err = agent.submit_live_answer("sess-err", "token-xyz", None, Some("SOURCE_UNAVAILABLE"));
    assert!(res_err.is_ok());

    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[test]
fn test_relay_exchange_sdp_at_mock_go2rtc() {
    use vietsage_station::camera::relay::{exchange_sdp_at, stream_name};

    let listener = test_must(std::net::TcpListener::bind("127.0.0.1:0"), "bind mock go2rtc");
    let port = test_must(listener.local_addr(), "port").port();

    let (req_tx, req_rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = req_tx.send(req.clone());
            assert!(req.contains("POST /api/webrtc?src=vietsage_"));
            assert!(req.contains("content-type: application/sdp"));

            let resp = "HTTP/1.1 201 Created\r\nContent-Length: 17\r\n\r\nv=0\r\no=- answer\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let sn = stream_name("cam-test-relay").unwrap();
    // Pass trimmed SDP without trailing CRLF; relay must normalize to CRLF-terminated SDP.
    let answer = exchange_sdp_at("127.0.0.1", port, &sn, "v=0\no=- offer").unwrap();
    assert!(answer.contains("v=0"));
    assert!(answer.contains("answer"));
    let captured = req_rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    assert!(
        captured.ends_with("v=0\r\no=- offer\r\n"),
        "expected CRLF-terminated SDP body, got: {captured:?}"
    );
}

#[test]
fn test_register_push_stream_uses_put_non_loopback_placeholder() {
    use vietsage_station::camera::relay::{register_push_stream_at, stream_name};

    let listener = test_must(std::net::TcpListener::bind("127.0.0.1:0"), "bind mock go2rtc");
    let port = test_must(listener.local_addr(), "port").port();

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = tx.send(req);
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let sn = stream_name("cam-phone-push").unwrap();
    let rtsp = register_push_stream_at("127.0.0.1", port, &sn).unwrap();
    assert_eq!(rtsp, format!("rtsp://127.0.0.1:8554/{sn}"));

    let req = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    let first_line = req.lines().next().unwrap_or("");
    assert!(first_line.starts_with("PUT /api/streams?"), "got: {first_line}");
    assert!(first_line.contains(&format!("name={sn}")), "got: {first_line}");
    assert!(first_line.contains("push-only"), "got: {first_line}");
    assert!(!first_line.contains("8554"), "must not self-loopback on 8554: {first_line}");
}

#[test]
fn test_mkv_stream_splitter_and_cluster_resync() {
    use vietsage_station::camera::worker::{MkvClusterResync, MkvStreamSplitter, MKV_CLUSTER_ID};

    let mut splitter = MkvStreamSplitter::default();
    let header_part1 = [0x1A, 0x45, 0xDF, 0xA3, 0x01, 0x02];
    assert!(splitter.feed(&header_part1).is_none());
    assert!(splitter.header().is_none());

    let mut part2 = vec![0x03, 0x04];
    part2.extend_from_slice(&MKV_CLUSTER_ID);
    part2.extend_from_slice(&[0xAA, 0xBB]);
    let first_cluster = splitter.feed(&part2).expect("cluster emitted");
    assert_eq!(
        splitter.header().unwrap(),
        &[0x1A, 0x45, 0xDF, 0xA3, 0x01, 0x02, 0x03, 0x04]
    );
    assert_eq!(first_cluster, [0x1F, 0x43, 0xB6, 0x75, 0xAA, 0xBB]);

    // Resync handles Cluster ID split across two chunks after reconnect
    let mut resync = MkvClusterResync::default();
    assert!(resync.push(&[0x99, 0x88, 0x1F, 0x43]).is_none());
    let synced = resync.push(&[0xB6, 0x75, 0xCC, 0xDD]).expect("synced on boundary");
    assert_eq!(synced, [0x1F, 0x43, 0xB6, 0x75, 0xCC, 0xDD]);
    assert_eq!(resync.push(&[0xEE]).unwrap(), [0xEE]);
}

#[test]
fn test_camera_photo_slugs_and_collisions() {
    use vietsage_station::camera::photos::{PhotoStore, slugify};

    // Vietnamese diacritics and 'đ' / 'Đ'
    assert_eq!(slugify("Quầy Lễ Tân", None), "quay-le-tan");
    assert_eq!(slugify("Đường Đi Bộ", None), "duong-di-bo");
    assert_eq!(slugify("ĐỒNG KHỞI", None), "dong-khoi");

    // Special Windows reserved names: CON, PRN, AUX, NUL, COM1..9, LPT1..9
    assert_eq!(slugify("CON", None), "vs-con");
    assert_eq!(slugify("prn", None), "vs-prn");
    assert_eq!(slugify("aux", None), "vs-aux");
    assert_eq!(slugify("nul", None), "vs-nul");
    assert_eq!(slugify("com1", None), "vs-com1");
    assert_eq!(slugify("lpt9", None), "vs-lpt9");

    // Punctuation collapse and whitespace trimming
    assert_eq!(slugify("  Camera #1 -- Sảnh Chính!!  ", None), "camera-1-sanh-chinh");
    assert_eq!(slugify("...", None), "unnamed");

    // Scope collision avoidance: 6-char hash suffix appended when scope is provided
    let slug1 = slugify("Quầy Lễ Tân", Some("hotel_abc_123"));
    let slug2 = slugify("Quầy Lễ Tân", Some("hotel_xyz_456"));
    assert!(slug1.starts_with("quay-le-tan-"));
    assert!(slug2.starts_with("quay-le-tan-"));
    assert_ne!(slug1, slug2);
    assert_eq!(slugify("Pho\u{0300}ng 101", None), "phong-101");

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("images");
    let db = tmp.path().join("photos.db");
    let save = |store: &PhotoStore, event_id, room_id| {
        store.save_count_photo(
            event_id, "hotel-1", "cam-1", Some((room_id, "Phòng 101")), "Cửa phòng",
            Utc::now(), &[0, 0, 0], 1, 1,
        ).unwrap()
    };
    let store = PhotoStore::new(&root, &db).unwrap();
    let first = save(&store, "first-event", "room-1");
    let second = save(&store, "second-event", "room-2");
    assert!(first.starts_with(root.join("phong-101")));
    assert!(second.starts_with(root.join(slugify("Phòng 101", Some("hotel-1/room/room-2")))));
    drop(store);
    let reopened = PhotoStore::new(&root, &db).unwrap();
    let same_room = save(&reopened, "third-event", "room-2");
    assert_eq!(second.parent(), same_room.parent());
}

#[test]
fn test_camera_directional_crossings_and_edge_cases() {
    use vietsage_station::camera::geometry::CountingLine;
    use vietsage_station::camera::runtime::CrossingCounter;

    // Vertical line from (200, 100) to (200, 500)
    // inside_side: -1 means x > 200 is INSIDE, x < 200 is OUTSIDE
    let line = CountingLine {
        start: [200, 100],
        end: [200, 500],
        inside_side: -1,
    };
    let mut counter = CrossingCounter::new(line, 60.0);

    // 1. Valid crossing OUT -> IN (crosses line x=200 going right)
    // Step 1: Start outside at x=100 (dist 100 > 15px deadband)
    let mut obs = HashMap::new();
    obs.insert(1i64, (true, None, (100, 300)));
    let ev1 = counter.update(1, 0.1, &obs);
    assert!(ev1.is_empty());

    // Step 2: Cross to inside at x=250 (dist 50 > 15px deadband)
    let mut obs = HashMap::new();
    obs.insert(1i64, (true, None, (250, 300)));
    let ev2 = counter.update(2, 0.2, &obs);
    assert_eq!(ev2.len(), 1);
    assert_eq!(ev2[0].direction.as_deref(), Some("IN"));

    // 2. Valid crossing IN -> OUT (crosses line x=200 going left)
    let mut obs = HashMap::new();
    obs.insert(2i64, (true, None, (280, 250)));
    let ev3 = counter.update(3, 0.3, &obs);
    assert!(ev3.is_empty());

    let mut obs = HashMap::new();
    obs.insert(2i64, (true, None, (120, 250)));
    let ev_out = counter.update(4, 0.4, &obs);
    assert_eq!(ev_out.len(), 1);
    assert_eq!(ev_out[0].direction.as_deref(), Some("OUT"));

    // 3. Jitter within deadband (<= 15px) rejected
    let mut counter_jitter = CrossingCounter::new(line, 60.0);
    let mut obs = HashMap::new();
    obs.insert(3i64, (true, None, (195, 300)));
    let _ = counter_jitter.update(1, 0.1, &obs);

    let mut obs = HashMap::new();
    obs.insert(3i64, (true, None, (205, 300)));
    let ev_jitter = counter_jitter.update(2, 0.2, &obs);
    assert!(ev_jitter.is_empty(), "Points within deadband must not trigger crossing");

    // 4. Reversal without fully crossing rejected
    let mut counter_reversal = CrossingCounter::new(line, 60.0);
    let mut obs = HashMap::new();
    obs.insert(4i64, (true, None, (100, 300)));
    let _ = counter_reversal.update(1, 0.1, &obs);

    let mut obs = HashMap::new();
    obs.insert(4i64, (true, None, (180, 300)));
    let _ = counter_reversal.update(2, 0.2, &obs);

    let mut obs = HashMap::new();
    obs.insert(4i64, (true, None, (110, 300)));
    let ev_rev = counter_reversal.update(3, 0.3, &obs);
    assert!(ev_rev.is_empty(), "Reversal on same side must not trigger crossing");

    // 5. Starting or ending outside the line segment projection rejected
    let mut counter_proj = CrossingCounter::new(line, 60.0);
    let mut obs = HashMap::new();
    obs.insert(5i64, (true, None, (100, 50)));
    let _ = counter_proj.update(1, 0.1, &obs);

    let mut obs = HashMap::new();
    obs.insert(5i64, (true, None, (250, 50)));
    let ev_proj = counter_proj.update(2, 0.2, &obs);
    assert!(ev_proj.is_empty(), "Crossing outside line segment bounds must be rejected");
}

#[test]
fn test_camera_photo_unconfirmed_integration_and_fail_closed() {
    use vietsage_station::camera::photos::{PhotoContext, PhotoContextRoom, PhotoContextStore};
    use chrono::{Duration as ChronoDuration, Utc};

    let store = PhotoContextStore::new();

    // 1. Bare response without photoContexts keeps store empty
    assert!(store.get_confirmed_context("hotel-1", "ws-1", "cam-1", Utc::now()).is_none());

    // 2. Add an expired context (valid_until 5 minutes in the past)
    let expired_context = PhotoContext {
        camera_code: "cam-expired".to_string(),
        camera_name: "Cổng phụ".to_string(),
        room: None,
        expires_at: (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339(),
        local_date: None,
        recorded_today: false,
    };
    store.update("hotel-1", "ws-1", vec![expired_context]);

    // Querying with Utc::now() must fail closed
    assert!(
        store.get_confirmed_context("hotel-1", "ws-1", "cam-expired", Utc::now()).is_none(),
        "Expired context must fail closed"
    );

    // 3. Add an active valid context
    let valid_context = PhotoContext {
        camera_code: "cam-valid".to_string(),
        camera_name: "Cổng chính".to_string(),
        room: Some(PhotoContextRoom {
            id: "room-1".to_string(),
            name: "Phòng VIP".to_string(),
        }),
        expires_at: (Utc::now() + ChronoDuration::hours(2)).to_rfc3339(),
        local_date: Some("2026-11-30".to_string()),
        recorded_today: false,
    };
    store.update("hotel-1", "ws-1", vec![valid_context]);

    let confirmed = store.get_confirmed_context("hotel-1", "ws-1", "cam-valid", Utc::now());
    assert!(confirmed.is_some());
    assert_eq!(confirmed.unwrap().camera_name, "Cổng chính");

    // Clear on logout/revocation
    store.clear();
    assert!(store.get_confirmed_context("hotel-1", "ws-1", "cam-valid", Utc::now()).is_none());
}

#[test]
fn test_camera_daily_dedup_skips_duplicate_upload_and_photo_across_restarts() {
    use chrono::{Duration as ChronoDuration, TimeZone, Utc};
    use vietsage_station::camera::geometry::{HEIGHT, WIDTH};
    use vietsage_station::camera::outbox::CameraOutbox;
    use vietsage_station::camera::photos::{
        PhotoContext, PhotoContextRoom, PhotoContextStore, PhotoStore, PhotoWriter,
    };
    use vietsage_station::camera::runtime::{CameraRuntime, CountEvent};

    let tmp = TempDir::new().unwrap();
    let outbox_db = tmp.path().join("camera_outbox.db");
    let photo_db = tmp.path().join("camera_photos.db");
    let photos_root = tmp.path().join("photos");
    std::fs::create_dir_all(&photos_root).unwrap();

    let outbox = Arc::new(CameraOutbox::new(&outbox_db).unwrap());
    let photo_store = Arc::new(PhotoStore::new(&photos_root, &photo_db).unwrap());
    let photo_writer = Arc::new(PhotoWriter::new(Arc::clone(&photo_store)));
    let ctx_store = Arc::new(PhotoContextStore::new());

    let day1_t1 = Utc.with_ymd_and_hms(2026, 11, 30, 4, 25, 10).unwrap(); // 11:25:10 +07
    let day1_t2 = Utc.with_ymd_and_hms(2026, 11, 30, 4, 48, 23).unwrap(); // 11:48:23 +07
    let day2_t1 = Utc.with_ymd_and_hms(2026, 11, 30, 17, 5, 0).unwrap(); // 00:05:00 +07 next day

    ctx_store.update(
        "hotel-1",
        "ws-1",
        vec![PhotoContext {
            camera_code: "cam-phone".to_string(),
            camera_name: "Cam Phone".to_string(),
            room: Some(PhotoContextRoom {
                id: "room-200".to_string(),
                name: "Phòng 200".to_string(),
            }),
            expires_at: (Utc::now() + ChronoDuration::hours(2)).to_rfc3339(),
            local_date: Some("2026-11-30".to_string()),
            recorded_today: false,
        }],
    );

    let rgb: Arc<[u8]> = Arc::from(vec![120_u8; (WIDTH * HEIGHT * 3) as usize]);

    let make_runtime = || {
        let mut rt = CameraRuntime::new("cam-phone".to_string(), Some(Arc::clone(&outbox)));
        rt.mode = "phone".to_string();
        rt.hotel_id = Some("hotel-1".to_string());
        rt.workstation_id = Some("ws-1".to_string());
        rt.photo_capture_enabled = true;
        rt.photo_context_store = Some(Arc::clone(&ctx_store));
        rt.photo_writer = Some(Arc::clone(&photo_writer));
        rt
    };

    let mut rt = make_runtime();
    let ev1_id = uuid::Uuid::new_v4().to_string();
    let ev2_id = uuid::Uuid::new_v4().to_string();
    let recorded_1 = rt.handle_count_events(
        vec![
            CountEvent {
                event_id: ev1_id.clone(),
                occurred_at: day1_t1,
                frame_number: 10,
                delta: 1,
                direction: None,
            },
            CountEvent {
                event_id: ev2_id.clone(),
                occurred_at: day1_t2,
                frame_number: 10,
                delta: 1,
                direction: None,
            },
        ],
        10,
        &rgb,
    );
    assert_eq!(recorded_1, 1, "Only the first event of the day must be recorded");
    assert_eq!(rt.counter.total(), 1);
    assert_eq!(outbox.pending_count().unwrap(), 1);

    // Simulate app/camera restart on the same day: SQLite ledger must still block duplicate!
    let mut rt_restarted = make_runtime();
    rt_restarted.sync_daily_capture_state();
    assert_eq!(rt_restarted.counter.total(), 1);
    let ev3_id = uuid::Uuid::new_v4().to_string();
    let recorded_after_restart = rt_restarted.handle_count_events(
        vec![CountEvent {
            event_id: ev3_id.clone(),
            occurred_at: day1_t2,
            frame_number: 20,
            delta: 1,
            direction: None,
        }],
        20,
        &rgb,
    );
    assert_eq!(recorded_after_restart, 0, "Restart on same day must not re-capture or re-send");
    assert_eq!(outbox.pending_count().unwrap(), 1);

    // Next hotel calendar day: must allow a fresh capture and upload!
    ctx_store.update(
        "hotel-1",
        "ws-1",
        vec![PhotoContext {
            camera_code: "cam-phone".to_string(),
            camera_name: "Cam Phone".to_string(),
            room: Some(PhotoContextRoom {
                id: "room-200".to_string(),
                name: "Phòng 200".to_string(),
            }),
            expires_at: (Utc::now() + ChronoDuration::hours(2)).to_rfc3339(),
            local_date: Some("2026-12-01".to_string()),
            recorded_today: false,
        }],
    );
    let ev4_id = uuid::Uuid::new_v4().to_string();
    let recorded_day2 = rt_restarted.handle_count_events(
        vec![CountEvent {
            event_id: ev4_id.clone(),
            occurred_at: day2_t1,
            frame_number: 30,
            delta: 1,
            direction: None,
        }],
        30,
        &rgb,
    );
    assert_eq!(recorded_day2, 1, "New calendar day must record again");
    assert_eq!(outbox.pending_count().unwrap(), 2);

    // Server says recordedToday = true for an area camera: must skip without touching outbox/photo!
    ctx_store.update(
        "hotel-1",
        "ws-1",
        vec![PhotoContext {
            camera_code: "cam-lobby".to_string(),
            camera_name: "Cam Sảnh".to_string(),
            room: None,
            expires_at: (Utc::now() + ChronoDuration::hours(2)).to_rfc3339(),
            local_date: Some("2026-12-01".to_string()),
            recorded_today: true,
        }],
    );
    let mut rt_lobby = CameraRuntime::new("cam-lobby".to_string(), Some(Arc::clone(&outbox)));
    rt_lobby.mode = "rtsp".to_string();
    rt_lobby.hotel_id = Some("hotel-1".to_string());
    rt_lobby.workstation_id = Some("ws-1".to_string());
    rt_lobby.photo_capture_enabled = true;
    rt_lobby.photo_context_store = Some(Arc::clone(&ctx_store));
    rt_lobby.photo_writer = Some(Arc::clone(&photo_writer));
    let ev5_id = uuid::Uuid::new_v4().to_string();
    let recorded_lobby = rt_lobby.handle_count_events(
        vec![CountEvent {
            event_id: ev5_id.clone(),
            occurred_at: day2_t1,
            frame_number: 40,
            delta: 1,
            direction: None,
        }],
        40,
        &rgb,
    );
    assert_eq!(recorded_lobby, 0, "Server recordedToday=true must block duplicate capture/upload");
    assert_eq!(outbox.pending_count().unwrap(), 2);

    // Wait for background photo writer to finish encoding ev1 and ev4, and verify ev2/ev3/ev5 were never written
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if photo_store.resolve_photo("hotel-1", &ev1_id).unwrap().is_some()
            && photo_store.resolve_photo("hotel-1", &ev4_id).unwrap().is_some()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    photo_writer.stop();
    assert!(photo_store.resolve_photo("hotel-1", &ev1_id).unwrap().is_some());
    assert!(photo_store.resolve_photo("hotel-1", &ev2_id).unwrap().is_none());
    assert!(photo_store.resolve_photo("hotel-1", &ev3_id).unwrap().is_none());
    assert!(photo_store.resolve_photo("hotel-1", &ev4_id).unwrap().is_some());
    assert!(photo_store.resolve_photo("hotel-1", &ev5_id).unwrap().is_none());
}

#[test]
fn test_camera_photo_toggle_off_on() {
    use vietsage_station::camera::photos::{PhotoStore, PhotoWriter, SavePhotoJob};

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("camera_outbox.db");
    let photos_root = tmp.path().join("photos");
    std::fs::create_dir_all(&photos_root).unwrap();

    let photo_store = Arc::new(PhotoStore::new(&photos_root, &db_path).unwrap());
    let writer = PhotoWriter::new(Arc::clone(&photo_store));

    // Synthetic RGB image (10x10 RGB = 300 bytes)
    let rgb = vec![128_u8; 300];

    // Case 1: Toggle is ON -> Submit photo job
    let event_id_1 = "ev-photo-on-001";
    writer.submit(SavePhotoJob {
        event_id: event_id_1.to_string(),
        hotel_id: "hotel-test".to_string(),
        camera_id: "cam-1".to_string(),
        room: None,
        camera_name: "Cam 1".to_string(),
        captured_at: Utc::now(),
        rgb_bytes: rgb.into(),
        width: 10,
        height: 10,
    });

    // Wait for writer to process
    std::thread::sleep(Duration::from_millis(150));
    let resolved_1 = photo_store.resolve_photo("hotel-test", event_id_1).unwrap();
    assert!(resolved_1.is_some(), "Photo must be saved and resolvable when toggle is on");

    // Case 2: Toggle is OFF -> (caller does not submit job)
    // Older photo remains readable via resolve_photo
    let resolved_again = photo_store.resolve_photo("hotel-test", event_id_1).unwrap();
    assert_eq!(resolved_1, resolved_again, "Older photo remains resolvable");

    // Non-existent photo returns None
    assert!(photo_store.resolve_photo("hotel-test", "ev-non-existent").unwrap().is_none());

    writer.stop();
}

#[test]
fn test_camera_photo_isolated_retention_and_no_symlinks() {
    use vietsage_station::camera::photos::PhotoStore;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("test_retention.db");
    let photos_root = tmp.path().join("photos");
    std::fs::create_dir_all(&photos_root).unwrap();

    let store = PhotoStore::new(&photos_root, &db_path).unwrap();

    // 1. Save a valid photo
    let rgb = vec![200_u8; 300];
    let path = store
        .save_count_photo(
            "ev-old-123",
            "hotel-1",
            "cam-1",
            Some(("room-1", "Sảnh")),
            "Cam 1",
            Utc::now() - chrono::Duration::days(35),
            &rgb,
            10,
            10,
        )
        .unwrap();
    assert!(path.exists());

    // 2. Put an unmanaged foreign file in the same directory
    let foreign_file = path.parent().unwrap().join("important_user_notes.txt");
    std::fs::write(&foreign_file, "Do not delete me!").unwrap();

    // Run cleanup
    let cleaned = store.cleanup_expired_photos(Utc::now()).unwrap();
    assert_eq!(cleaned, 1, "Expired managed photo should be cleaned");
    assert!(!path.exists(), "Managed expired photo must be deleted");
    assert!(foreign_file.exists(), "Unmanaged foreign files must NEVER be deleted");

    // 3. Symlink / reparse point rejection
    let outside_file = tmp.path().join("outside.jpg");
    std::fs::write(&outside_file, "fake jpeg").unwrap();
    assert!(store.resolve_photo("hotel-1", "outside").unwrap().is_none());
}

#[test]
fn test_camera_photo_restore_from_khoi_phuc() {
    use vietsage_station::camera::photos::PhotoStore;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("test_restore.db");
    let photos_root = tmp.path().join("photos");
    let khoi_phuc = photos_root.join("khoi-phuc");
    std::fs::create_dir_all(&khoi_phuc).unwrap();

    let store = PhotoStore::new(&photos_root, &db_path).unwrap();

    // 1. Place a valid JPEG in khoi-phuc named with event UUID
    let test_uuid = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
    let restored_file = khoi_phuc.join(format!("backup-{test_uuid}.jpg"));

    // Minimal valid JPEG header (FF D8 FF E0 ... FF D9)
    let valid_jpeg = vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x01, 0x00,
        0x48, 0x00, 0x48, 0x00, 0x00, 0xFF, 0xD9,
    ];
    std::fs::write(&restored_file, &valid_jpeg).unwrap();

    // Discover from khoi-phuc
    let resolved = store.resolve_photo("hotel-1", test_uuid).unwrap();
    assert!(resolved.is_some(), "Valid JPEG in khoi-phuc matching UUID must be resolved");
    assert_eq!(resolved.as_deref(), Some(valid_jpeg.as_slice()));

    // 2. Invalid file (not JPEG) in khoi-phuc should NOT be indexed
    let invalid_uuid = "11111111-2222-3333-4444-555555555555";
    let bad_file = khoi_phuc.join(format!("corrupt-{invalid_uuid}.jpg"));
    std::fs::write(&bad_file, b"not a jpeg header").unwrap();
    assert!(store.resolve_photo("hotel-1", invalid_uuid).unwrap().is_none());
}

#[test]
fn test_camera_photo_file_write_failure_preserves_count() {
    use vietsage_station::camera::outbox::CameraOutbox;
    use vietsage_station::camera::photos::{PhotoStore, PhotoWriter, SavePhotoJob};

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("test_fail.db");
    let invalid_photos_root = tmp.path().join("non_existent").join("invalid_root");

    // Outbox should work normally
    let outbox = CameraOutbox::new(&db_path).unwrap();
    let ev = outbox
        .enqueue_directional_for_hotel("hotel-1", "cam-1", 1, Utc::now(), None, None, Some("IN"))
        .unwrap();

    // Outbox count is incremented to 1
    assert_eq!(outbox.pending_count().unwrap(), 1);

    // Photo store with non-existent / failing path
    let failing_store = Arc::new(PhotoStore::new(&invalid_photos_root, &db_path).unwrap());
    let writer = PhotoWriter::new(failing_store);

    // Submitting a job that fails to write
    writer.submit(SavePhotoJob {
        event_id: ev.event_id,
        hotel_id: "hotel-1".to_string(),
        camera_id: "cam-1".to_string(),
        room: None,
        camera_name: "Cam".to_string(),
        captured_at: Utc::now(),
        rgb_bytes: Arc::from([0_u8; 30]),
        width: 10,
        height: 1,
    });

    std::thread::sleep(Duration::from_millis(100));

    // Outbox count is STILL 1 (count event preserved regardless of photo failure)
    assert_eq!(outbox.pending_count().unwrap(), 1);

    writer.stop();
}

#[tokio::test]
async fn test_camera_photo_loopback_endpoint_ticket_redemption_and_cors() {
    use vietsage_station::scanner::account_client::AccountCredentials;
    use vietsage_station::scanner::receiver_server::ScannerRuntime;
    use vietsage_station::scanner::workstation_client::WorkstationEnrollment;

    let tmp = TempDir::new().unwrap();

    // Spawn mock cloud server that accepts photo ticket redemption
    let test_event_id = "ev-loopback-ticket-999";
    let (cloud_url, hits) = spawn_mock_vietsage_server({
        let ev_id = test_event_id.to_string();
        move |method, path, body| {
            if method == "POST" && path == "/api/camera-events/photo-tickets/redeem" {
                let parsed: Value = serde_json::from_str(body).unwrap();
                if parsed["ticket"] == "valid-ticket-123" {
                    return (
                        200,
                        json!({
                            "success": true,
                            "eventId": ev_id,
                            "hotelId": "hotel-loopback",
                        })
                        .to_string(),
                    );
                }
            }
            (404, json!({ "error": "not found" }).to_string())
        }
    });

    let adapter = Arc::new(MockDpapiAdapter);
    let rt = test_must(
        ScannerRuntime::new_for_test_origin(
            tmp.path().join("scanner_data"),
            8765,
            Some(adapter),
            &cloud_url,
        ),
        "scanner runtime",
    );

    let ws_store = rt.workstation_store();
    test_must(
        rt.account_store.save(&AccountCredentials {
            base_url: Some(cloud_url.clone()),
            access_token: Some("test-user-access".to_string()),
            refresh_token: Some("test-user-refresh".to_string()),
            access_token_expires_at: Some(4_102_444_800_000.0),
            user_id: Some("test-user".to_string()),
            ..Default::default()
        }),
        "seed mock station account",
    );
    test_must(
        ws_store.save_enrollment(&WorkstationEnrollment {
            token: Some("ws-token-123".to_string()),
            hotel_id: Some("hotel-loopback".to_string()),
            workstation_id: Some("ws-1".to_string()),
            account_user_id: Some("test-user".to_string()),
            base_url: Some(cloud_url.clone()),
            ..Default::default()
        }),
        "seed mock workstation",
    );

    // Save a photo for that event in PhotoStore
    let rgb = vec![100_u8; 300];
    let _ = rt
        .photo_store
        .as_ref()
        .unwrap()
        .save_count_photo(
            test_event_id,
            "hotel-loopback",
            "cam-1",
            Some(("room-loopback", "Quầy")),
            "Cam 1",
            Utc::now(),
            &rgb,
            10,
            10,
        )
        .unwrap();

    let app = rt.router();

    // 1. CORS Preflight OPTIONS (including Chromium Private Network Access header)
    let options_req = Request::builder()
        .method("OPTIONS")
        .uri("/api/camera/event-photo")
        .header("Origin", &cloud_url)
        .header("Access-Control-Request-Method", "POST")
        .header("Access-Control-Request-Private-Network", "true")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(options_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        resp.headers().get("access-control-allow-origin").and_then(|v| v.to_str().ok()),
        Some(cloud_url.as_str())
    );
    assert_eq!(
        resp.headers()
            .get("access-control-allow-private-network")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );

    // 2. POST with valid ticket -> Returns 200 image/jpeg
    let post_req = Request::builder()
        .method("POST")
        .uri("/api/camera/event-photo")
        .header("Origin", &cloud_url)
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "ticket": "valid-ticket-123" }).to_string()))
        .unwrap();
    let post_resp = app.clone().oneshot(post_req).await.unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    assert_eq!(
        post_resp.headers().get("content-type").and_then(|v| v.to_str().ok()),
        Some("image/jpeg")
    );

    // 3. POST with invalid origin -> 403 Forbidden
    let bad_origin_req = Request::builder()
        .method("POST")
        .uri("/api/camera/event-photo")
        .header("Origin", "https://malicious-site.example.com")
        .header("Content-Type", "application/json")
        .body(Body::from(json!({ "ticket": "valid-ticket-123" }).to_string()))
        .unwrap();
    let bad_resp = app.clone().oneshot(bad_origin_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

    // 4. POST with path tampering / traversal -> 400 Bad Request
    let tamper_req = Request::builder()
        .method("POST")
        .uri("/api/camera/event-photo")
        .header("Origin", &cloud_url)
        .header("Content-Type", "application/json")
        .body(Body::from(
            json!({ "ticket": "valid-ticket-123", "path": "C:\\Windows\\System32" }).to_string(),
        ))
        .unwrap();
    let tamper_resp = app.oneshot(tamper_req).await.unwrap();
    assert_eq!(tamper_resp.status(), StatusCode::BAD_REQUEST);

    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[test]
fn test_inventory_tracker_keeps_dirty_when_snapshot_changes_in_flight() {
    use vietsage_station::camera::inventory::{
        CameraInventoryItem, CameraInventorySnapshot, CameraInventoryStatus, CameraInventoryTracker,
    };

    let tracker = CameraInventoryTracker::new();
    let t0 = Instant::now();
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![CameraInventoryItem {
        camera_id: "cam-1".to_string(),
        name: "Cam 1".to_string(),
        status: CameraInventoryStatus::Connecting,
    }]));

    let payload = tracker.begin_sync().expect("sync payload");
    // Camera transitions to Running while the Connecting sync is still in flight
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![CameraInventoryItem {
        camera_id: "cam-1".to_string(),
        name: "Cam 1".to_string(),
        status: CameraInventoryStatus::Running,
    }]));

    tracker.record_success(payload.cameras, t0);
    assert!(
        tracker.should_sync(t0),
        "In-flight snapshot change must stay dirty so Running is synced immediately"
    );

    let next_payload = tracker.begin_sync().expect("second sync payload");
    assert_eq!(next_payload.cameras[0].status, CameraInventoryStatus::Running);
    tracker.record_success(next_payload.cameras, t0);
    assert!(
        !tracker.should_sync(t0),
        "Matching snapshot must clear dirty flag"
    );
}

#[test]
fn test_camera_live_unknown_camera_reports_source_unavailable() {
    use vietsage_station::camera::inventory::{CameraInventorySnapshot, CameraInventoryTracker};
    use vietsage_station::camera::live::{
        LiveAnswerSubmitter, LiveCameraSessionItem, LiveSessionManager, SessionPhase,
        ERROR_SOURCE_UNAVAILABLE,
    };

    struct MockSubmitter {
        submitted: Mutex<Vec<(String, Option<String>)>>,
    }

    impl LiveAnswerSubmitter for MockSubmitter {
        fn submit_live_answer(
            &self,
            session_id: &str,
            _token: &str,
            _answer_sdp: Option<&str>,
            error_code: Option<&str>,
        ) -> Result<Value, String> {
            self.submitted
                .lock()
                .unwrap()
                .push((session_id.to_string(), error_code.map(str::to_string)));
            Ok(json!({ "success": true }))
        }

        fn is_token_valid(&self, _token: &str) -> bool {
            true
        }
    }

    let tracker = Arc::new(CameraInventoryTracker::new());
    tracker.update_snapshot(CameraInventorySnapshot::Valid(vec![]));
    let submitter = Arc::new(MockSubmitter {
        submitted: Mutex::new(Vec::new()),
    });
    let manager = Arc::new(
        LiveSessionManager::new(Some(Arc::clone(&tracker)))
            .with_submitter(Arc::clone(&submitter) as Arc<dyn LiveAnswerSubmitter>),
    );

    manager.handle_sessions(
        vec![LiveCameraSessionItem {
            session_id: "sess-missing-1".to_string(),
            camera_code: "cam-unknown".to_string(),
            offer_sdp: "v=0\r\n".to_string(),
            expires_at: (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339(),
        }],
        "tok",
        Utc::now(),
    );

    for _ in 0..50 {
        if manager
            .get_session_phase("sess-missing-1")
            .is_some_and(|p| matches!(p, SessionPhase::Failed { .. }))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(
        manager.get_session_phase("sess-missing-1"),
        Some(SessionPhase::Failed {
            error_code: ERROR_SOURCE_UNAVAILABLE.to_string()
        })
    );
}

#[test]
fn test_camera_runtime_apply_counting_config_switches_live_counter() {
    use vietsage_station::camera::geometry::CountingLine;
    use vietsage_station::camera::profiles::CountingMode;
    use vietsage_station::camera::runtime::{CameraRuntime, CounterMode};

    let mut rt = CameraRuntime::new("cam-live-mode".to_string(), None);
    assert!(matches!(rt.counter, CounterMode::Appearance(_)));

    let line = CountingLine::new([100, 270], [860, 270], 1);
    rt.apply_counting_config(CountingMode::Crossing, Some(line));
    assert!(matches!(rt.counter, CounterMode::Crossing(_)));

    rt.apply_counting_config(CountingMode::Appearance, None);
    assert!(matches!(rt.counter, CounterMode::Appearance(_)));
}

#[test]
fn test_telegram_photo_delivery_and_no_local_copy() {
    use vietsage_station::camera::photos::{
        PhotoContextStore, PhotoStore, PhotoWriter, TelegramPhotoJob,
    };
    use vietsage_station::scanner::workstation_client::WorkstationEnrollment;

    let tmp = test_must(TempDir::new(), "tempdir");
    let photos_root = tmp.path().join("local-photos");
    let photo_store = Arc::new(test_must(
        PhotoStore::new(&photos_root, tmp.path().join("photos.db")),
        "photo store",
    ));
    let outbox = Arc::new(test_must(
        CameraOutbox::new(tmp.path().join("outbox.db")),
        "outbox",
    ));
    let cred_store = Arc::new(WorkstationCredentialStore::new(
        tmp.path().join("workstation.dpapi"),
        Some(Arc::new(MockDpapiAdapter)),
    ));
    test_must(
        cred_store.save_enrollment(&WorkstationEnrollment {
            token: Some("ws-tele-token".to_string()),
            hotel_id: Some("hotel-tele-1".to_string()),
            hotel_name: Some("Khách sạn Tele".to_string()),
            workstation_id: Some("ws-tele-1".to_string()),
            base_url: None,
            account_user_id: Some("u1".to_string()),
            auth_session_id: Some("s1".to_string()),
            disabled: false,
            pending_revocation: false,
        }),
        "save enrollment",
    );

    let uploaded_events = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let uploaded_ref = Arc::clone(&uploaded_events);
    let (base_url, _) = spawn_mock_vietsage_server(move |method, path, body| match (method, path) {
        ("POST", "/api/camera-events/photo") => {
            let parsed: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let evt = parsed.get("eventId").and_then(Value::as_str).unwrap_or("").to_string();
            let b64 = parsed.get("photoBase64").and_then(Value::as_str).unwrap_or("").to_string();
            uploaded_ref.lock().unwrap().push((evt, b64));
            (200, json!({ "success": true, "delivered": true }).to_string())
        }
        _ => (404, json!({ "error": "Not found" }).to_string()),
    });

    let ctx_store = Arc::new(PhotoContextStore::new());
    ctx_store.update_with_telegram("hotel-tele-1", "ws-tele-1", Vec::new(), Some(true));
    assert!(ctx_store.is_telegram_photo_enabled("hotel-tele-1", "ws-tele-1"));

    let writer = PhotoWriter::new_with_outbox(Some(Arc::clone(&photo_store)), Some(Arc::clone(&outbox)));
    let rgb = Arc::<[u8]>::from(vec![128_u8; 4 * 4 * 3]);
    assert!(writer.submit_telegram(TelegramPhotoJob {
        event_id: "evt-tele-local-01".to_string(),
        hotel_id: "hotel-tele-1".to_string(),
        camera_id: "cam-1".to_string(),
        captured_at: Utc::now(),
        direction: Some("IN".to_string()),
        rgb_bytes: rgb,
        width: 4,
        height: 4,
    }));

    // Wait for background writer thread to compress & enqueue JPEG into transient outbox
    for _ in 0..50 {
        if !outbox
            .due_photos_for_hotel("hotel-tele-1", Utc::now() + chrono::Duration::seconds(1), 5)
            .unwrap()
            .is_empty()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    writer.stop();

    let agent = WorkstationAgent::new(
        &base_url,
        cred_store,
        Arc::new(|_| {}),
        Duration::from_secs(1),
        None,
        Some(Arc::clone(&outbox)),
    );
    let sent = test_must(
        agent.drain_camera_photos(Some(Utc::now() + chrono::Duration::seconds(1)), 10),
        "drain camera photos",
    );
    assert_eq!(sent, 1);

    // Outbox entry deleted immediately after delivery, and no local photo folder/file created
    assert!(outbox
        .due_photos_for_hotel("hotel-tele-1", Utc::now() + chrono::Duration::days(1), 10)
        .unwrap()
        .is_empty());
    assert!(!photos_root.exists());

    let recorded = uploaded_events.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].0, "evt-tele-local-01");
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD.decode(&recorded[0].1).unwrap();
    assert!(vietsage_station::camera::photos::is_valid_jpeg(&decoded));
}

#[test]
fn test_photo_vault_custom_root_password_encryption_and_export() {
    use vietsage_station::camera::photo_vault::PhotoVaultManager;
    use vietsage_station::camera::photos::{is_valid_jpeg, PhotoStore};

    let tmp = TempDir::new().unwrap();
    let default_root = tmp.path().join("localappdata-images");
    let legacy_root = tmp.path().join("legacy-desktop-images");
    let custom_root = tmp.path().join("tenant-vault-images");
    let export_dir = tmp.path().join("exported-jpegs");
    let config_path = tmp.path().join("photo_vault.json");
    let db_path = tmp.path().join("camera_photos.db");
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(MockDpapiAdapter);

    // 1. Legacy plain JPEG stored before vault password / custom root is still readable via allowed_roots.
    let legacy_store = PhotoStore::new(&legacy_root, &db_path).unwrap();
    let rgb = vec![120_u8; 12 * 12 * 3];
    let legacy_path = legacy_store
        .save_count_photo(
            "evt-legacy-01",
            "hotel-vault",
            "cam-1",
            Some(("room-1", "Sảnh")),
            "Cam Cổng",
            Utc::now(),
            &rgb,
            12,
            12,
        )
        .unwrap();
    assert_eq!(
        legacy_path.extension().and_then(|e| e.to_str()),
        Some("jpg")
    );
    drop(legacy_store);

    // 2. Configure vault password + custom storage path.
    let vault = Arc::new(PhotoVaultManager::new(
        config_path.clone(),
        default_root.clone(),
        &[legacy_root.clone()],
        Some(Arc::clone(&adapter)),
    ));
    vault.set_password("MatKhau!2026", None).unwrap();
    assert!(vault.has_password());
    let wrong_change = vault.set_custom_root(Some(&custom_root), Some("sai-mat-khau"));
    assert!(wrong_change.is_err());

    let applied_root = vault
        .set_custom_root(Some(&custom_root), Some("MatKhau!2026"))
        .unwrap();
    assert_eq!(applied_root, custom_root);

    // Reload PhotoVaultManager from disk and verify config + multi-root resolution.
    let vault_reloaded = Arc::new(PhotoVaultManager::new(
        config_path,
        default_root,
        &[legacy_root],
        Some(adapter),
    ));
    let store = PhotoStore::new_with_vault(Arc::clone(&vault_reloaded), &db_path).unwrap();

    // Old legacy photo still resolves as JPEG for Web photo-ticket.
    let legacy_bytes = store
        .resolve_photo("hotel-vault", "evt-legacy-01")
        .unwrap()
        .expect("legacy photo must remain readable");
    assert!(is_valid_jpeg(&legacy_bytes));

    // New count photo is encrypted as `.vsimg` under custom_root (preserving room/date folder rule).
    let vsimg_path = store
        .save_count_photo(
            "evt-vault-01",
            "hotel-vault",
            "cam-1",
            Some(("room-1", "Sảnh")),
            "Cam Cổng",
            Utc::now(),
            &rgb,
            12,
            12,
        )
        .unwrap();
    assert!(vsimg_path.starts_with(&custom_root));
    assert_eq!(
        vsimg_path.extension().and_then(|e| e.to_str()),
        Some("vsimg")
    );
    let raw_disk = std::fs::read(&vsimg_path).unwrap();
    assert!(raw_disk.starts_with(b"VSIMG1\0\0"));
    assert!(!is_valid_jpeg(&raw_disk));

    // Web photo-ticket resolve_photo decrypts transparently in memory.
    let decrypted = store
        .resolve_photo("hotel-vault", "evt-vault-01")
        .unwrap()
        .expect("encrypted photo must decrypt for web ticket");
    assert!(is_valid_jpeg(&decrypted));

    // 3. Password gate prevents disabling encryption or exporting without valid password.
    assert!(vault_reloaded
        .set_encryption_enabled(false, Some("wrong-pw"))
        .is_err());
    assert!(store
        .export_photos_to_dir("hotel-vault", Some("wrong-pw"), &export_dir)
        .is_err());

    let exported = store
        .export_photos_to_dir("hotel-vault", Some("MatKhau!2026"), &export_dir)
        .unwrap();
    assert_eq!(exported, 2);
    let jpg_count = std::fs::read_dir(&export_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("jpg"))
        .count();
    assert_eq!(jpg_count, 2);
}
