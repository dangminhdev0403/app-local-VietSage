//! Optional HTTPS listener for ZKTeco Security PUSH on LAN (default 192.168.55.10:18081).
//!
//! Uses rustls with `.runtime/push_server.crt` and `.runtime/push_server.key`.
//! Reports `setupRequired = true` if certificate files are missing.

use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Query, State};
use axum::http::Uri;
use axum::routing::{get, post};
use axum::Router;
use rustls::ServerConfig;
use rustls_pemfile::{certs, private_key};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

use crate::scanner::security_push_protocol::{
    parse_ack, parse_rtlog_or_transaction, upload_response,
};
use crate::scanner::security_push_store::SecurityPushStore;

pub const DEFAULT_PUSH_HOST: &str = "192.168.55.10";
pub const DEFAULT_PUSH_PORT: u16 = 18081;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PushServerStatus {
    pub host: String,
    pub port: u16,
    pub setup_required: bool,
    pub running: bool,
}

pub struct SecurityPushServer {
    pub host: String,
    pub port: u16,
    pub crt_path: PathBuf,
    pub key_path: PathBuf,
    pub store: Arc<SecurityPushStore>,
    running: Arc<AtomicBool>,
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl SecurityPushServer {
    pub fn new(
        host: String,
        port: u16,
        runtime_dir: &Path,
        store: Arc<SecurityPushStore>,
    ) -> Self {
        Self {
            host,
            port,
            crt_path: runtime_dir.join("push_server.crt"),
            key_path: runtime_dir.join("push_server.key"),
            store,
            running: Arc::new(AtomicBool::new(false)),
            shutdown_tx: Mutex::new(None),
        }
    }

    pub fn is_setup_required(&self) -> bool {
        !(self.crt_path.is_file() && self.key_path.is_file())
    }

    pub fn get_status(&self) -> PushServerStatus {
        PushServerStatus {
            host: self.host.clone(),
            port: self.port,
            setup_required: self.is_setup_required(),
            running: self.running.load(Ordering::Relaxed),
        }
    }

    pub fn router(store: Arc<SecurityPushStore>) -> Router {
        Router::new()
            .route("/iclock/registry", get(handle_push_get))
            .route("/iclock/push", get(handle_push_get))
            .route("/iclock/cdata", get(handle_push_get).post(handle_push_post))
            .route("/iclock/cdata.php", get(handle_push_get).post(handle_push_post))
            .route("/iclock/ping", get(handle_push_get))
            .route("/iclock/getrequest", get(handle_push_get))
            .route("/iclock/getrequest.php", get(handle_push_get))
            .route("/iclock/fdata", get(handle_push_get).post(handle_push_post))
            .route("/iclock/devicecmd", post(handle_push_post))
            .route("/iclock/devicecmd.php", post(handle_push_post))
            .route("/iclock/querydata", post(handle_push_post))
            .fallback(get(handle_push_get).post(handle_push_post))
            .with_state(store)
    }

    pub fn start(&self, rt: &tokio::runtime::Handle) -> bool {
        if self.is_setup_required() {
            return false;
        }
        let tls_cfg = match load_tls_config(&self.crt_path, &self.key_path) {
            Ok(c) => Arc::new(c),
            Err(_) => {
                self.running.store(false, Ordering::Relaxed);
                return false;
            }
        };

        let addr = format!("{}:{}", self.host, self.port);
        let Ok(std_listener) = std::net::TcpListener::bind(&addr) else {
            self.running.store(false, Ordering::Relaxed);
            return false;
        };
        if std_listener.set_nonblocking(true).is_err() {
            return false;
        }

        let (tx, mut rx) = oneshot::channel::<()>();
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            *guard = Some(tx);
        }

        let store = Arc::clone(&self.store);
        let running = Arc::clone(&self.running);
        running.store(true, Ordering::Relaxed);

        rt.spawn(async move {
            let Ok(listener) = TcpListener::from_std(std_listener) else {
                running.store(false, Ordering::Relaxed);
                return;
            };
            let acceptor = TlsAcceptor::from(tls_cfg);
            let app = Self::router(store);

            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accept_res = listener.accept() => {
                        let Ok((stream, _)) = accept_res else { continue };
                        let acceptor = acceptor.clone();
                        let app = app.clone();
                        tokio::spawn(async move {
                            if let Ok(tls_stream) = acceptor.accept(stream).await {
                                let io = hyper_util_serve(tls_stream, app).await;
                                let _ = io;
                            }
                        });
                    }
                }
            }
            running.store(false, Ordering::Relaxed);
        });
        true
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(());
            }
        }
        self.running.store(false, Ordering::Relaxed);
    }
}

async fn hyper_util_serve(
    tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    app: Router,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Minimal HTTP/1.1 bridge over TLS directly into Axum Router via tower::ServiceExt::oneshot
    let mut stream = tls_stream;
    let mut buf = vec![0u8; 65536];
    let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(());
    }
    let raw = &buf[..n];
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("GET / HTTP/1.1");
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("GET");
    let uri = parts.get(1).copied().unwrap_or("/");
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len && body.len() < 4 * 1024 * 1024 {
        let mut chunk = vec![0u8; (content_len - body.len()).min(16384)];
        let read_n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if read_n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read_n]);
    }

    let req = axum::http::Request::builder()
        .method(method)
        .uri(uri)
        .body(axum::body::Body::from(body))
        .map_err(|e| e.to_string())?;

    let Ok(resp) = tower::ServiceExt::oneshot(app, req).await;
    let status = resp.status();
    let resp_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .map_err(|e| e.to_string())?;

    let resp_head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK"),
        resp_bytes.len()
    );
    stream
        .write_all(resp_head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&resp_bytes)
        .await
        .map_err(|e| e.to_string())?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn load_tls_config(crt_path: &Path, key_path: &Path) -> Result<ServerConfig, String> {
    let mut cert_reader = BufReader::new(File::open(crt_path).map_err(|e| e.to_string())?);
    let cert_chain = certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut key_reader = BufReader::new(File::open(key_path).map_err(|e| e.to_string())?);
    let key = private_key(&mut key_reader)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Missing private key in PEM".to_string())?;
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|e| e.to_string())
}

async fn handle_push_get(
    State(store): State<Arc<SecurityPushStore>>,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
) -> String {
    let path = uri.path().trim_end_matches('/');
    let sn = query.get("SN").or_else(|| query.get("sn")).map(|s| s.as_str());
    if let Some(serial) = sn {
        store.record_push_ping(serial);
    }

    match path {
        "/iclock/registry" | "/iclock/push" => {
            "RegistryCode=VietSage\nRealtime=1\nServerVersion=3.0.1".to_string()
        }
        "/iclock/cdata" | "/iclock/cdata.php" | "/iclock/ping" => "OK".to_string(),
        "/iclock/getrequest" | "/iclock/getrequest.php" => {
            if let Some(serial) = sn {
                store
                    .next_command(serial)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "OK".to_string())
            } else {
                "OK".to_string()
            }
        }
        "/iclock/fdata" => upload_response(path, &query),
        _ => "OK".to_string(),
    }
}

async fn handle_push_post(
    State(store): State<Arc<SecurityPushStore>>,
    uri: Uri,
    Query(query): Query<HashMap<String, String>>,
    body: String,
) -> String {
    let path = uri.path().trim_end_matches('/');
    let sn = query.get("SN").or_else(|| query.get("sn")).map(|s| s.as_str());
    if let Some(serial) = sn {
        store.record_push_ping(serial);
    }
    let table = query
        .get("table")
        .or_else(|| query.get("tablename"))
        .map(|s| s.as_str())
        .unwrap_or("");

    match path {
        "/iclock/devicecmd" | "/iclock/devicecmd.php" => {
            if let (Some(ack), Some(serial)) = (parse_ack(&body), sn) {
                store.ack(serial, &ack);
            }
            "OK".to_string()
        }
        "/iclock/cdata" | "/iclock/cdata.php" | "/iclock/querydata" => {
            if let (Some(ack), Some(serial)) = (parse_ack(&body), sn) {
                store.ack(serial, &ack);
            } else if !body.is_empty() {
                if let Some(serial) = sn {
                    for line in body.trim().lines() {
                        let clean = line.trim();
                        if !clean.is_empty() {
                            store.add_event(&parse_rtlog_or_transaction(clean, Some(serial), table));
                        }
                    }
                }
            }
            upload_response(path, &query)
        }
        "/iclock/fdata" => "OK".to_string(),
        _ => "OK".to_string(),
    }
}
