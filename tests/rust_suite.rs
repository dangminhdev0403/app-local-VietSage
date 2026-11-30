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
