//! Comprehensive integration test suite for VietSage Station (Pure Rust).

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
use vietsage_station::scanner::workstation_client::{ApiError, WorkstationCredentialStore};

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
    assert!(validate_stream("ezviz_c6n"));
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
        counter.update(f as f64 * 0.1, &obs);
    }
    assert_eq!(counter.total, 1);

    // Track 1 vanishes, Track 99 appears with identical signature -> matched, not double counted
    for f in 6..12 {
        let mut obs = HashMap::new();
        obs.insert(99i64, (true, Some(sig.clone()), pos));
        counter.update(f as f64 * 0.1, &obs);
    }
    assert_eq!(counter.total, 1);

    // PhonePresenceCounter: 8-frame streak increments peak and total
    let mut phone = PhonePresenceCounter::new(60.0);
    for f in 0..8 {
        phone.update(f as f64 * 0.1, vec![[100, 100, 200, 350]]);
    }
    assert_eq!(phone.total, 1);
    assert_eq!(phone.peak, 1);
    // After 60s empty, resets peak for next wave
    phone.update(70.0, vec![]);
    assert_eq!(phone.peak, 0);
}
