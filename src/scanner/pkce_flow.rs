//! PKCE S256 generation and ephemeral loopback callback server (127.0.0.1:0).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

const SUCCESS_HTML: &str = r#"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>VietSage Scanner · Đã nhận xác nhận</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f8fafc;
      color: #0f172a;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
    }
    .card {
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 12px;
      padding: 32px;
      max-width: 420px;
      text-align: center;
      box-shadow: 0 4px 6px -1px rgba(0,0,0,0.05);
    }
    .icon {
      width: 48px;
      height: 48px;
      background: #dcfce7;
      color: #15803d;
      border-radius: 50%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 24px;
      margin-bottom: 16px;
    }
    h1 { font-size: 20px; margin: 0 0 8px 0; color: #0f172a; }
    p { font-size: 14px; color: #64748b; margin: 0; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">✓</div>
    <h1>Đã nhận xác nhận</h1>
    <p>Quay lại VietSage Scanner để xem trạng thái kết nối.</p>
  </div>
</body>
</html>"#;

#[derive(Debug, Clone)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
    pub state: String,
}

pub fn generate_pkce() -> PkcePair {
    let mut verifier_bytes = [0u8; 32];
    let mut state_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut verifier_bytes);
    rand::thread_rng().fill_bytes(&mut state_bytes);

    let verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    PkcePair {
        verifier,
        challenge,
        state,
    }
}

#[derive(Debug, Clone)]
pub struct CallbackResult {
    pub code: String,
    pub state: String,
}

struct SharedState {
    done: bool,
    result: Option<CallbackResult>,
}

pub struct EphemeralCallbackServer {
    pub port: u16,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
}

impl EphemeralCallbackServer {
    pub fn start(callback_path: &str, expected_state: &str) -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Không mở được cổng callback cục bộ: {e}"))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Không lấy được cổng callback: {e}"))?
            .port();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Lỗi cấu hình socket callback: {e}"))?;

        let shared = Arc::new((
            Mutex::new(SharedState {
                done: false,
                result: None,
            }),
            Condvar::new(),
        ));

        let expected_path = callback_path.trim_end_matches('/').to_string();
        let expected_state = expected_state.to_string();
        let shared_clone = Arc::clone(&shared);

        thread::spawn(move || {
            loop {
                {
                    let (lock, _) = &*shared_clone;
                    if let Ok(guard) = lock.lock() {
                        if guard.done {
                            break;
                        }
                    }
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_callback_connection(
                            stream,
                            port,
                            &expected_path,
                            &expected_state,
                            &shared_clone,
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(50));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self { port, shared })
    }

    pub fn wait_for_callback(&self, timeout: Duration) -> Result<CallbackResult, String> {
        let (lock, cvar) = &*self.shared;
        let deadline = Instant::now() + timeout;
        let mut guard = lock.lock().map_err(|_| "Lock poisoned".to_string())?;
        while !guard.done {
            let now = Instant::now();
            if now >= deadline {
                guard.done = true;
                return Err("Hết thời gian chờ xác thực từ trình duyệt (120s)".to_string());
            }
            let wait_for = deadline.saturating_duration_since(now);
            let (new_guard, _) = cvar
                .wait_timeout(guard, wait_for)
                .map_err(|_| "Lock poisoned".to_string())?;
            guard = new_guard;
        }
        guard
            .result
            .clone()
            .ok_or_else(|| "Đã hủy chờ xác thực".to_string())
    }

    pub fn close(&self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.done = true;
            cvar.notify_all();
        }
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    extra_headers: &str,
) -> std::io::Result<()> {
    let bytes = body.as_bytes();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{extra_headers}Connection: close\r\n\r\n",
        bytes.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn handle_callback_connection(
    mut stream: TcpStream,
    port: u16,
    expected_path: &str,
    expected_state: &str,
    shared: &Arc<(Mutex<SharedState>, Condvar)>,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 || parts[0] != "GET" {
        return write_http_response(&mut stream, 405, "Method Not Allowed", "text/plain; charset=utf-8", "Method Not Allowed", "");
    }
    let raw_target = parts[1];

    let mut host_header = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host_header = v.trim().to_string();
            }
        }
    }

    let Ok(parsed) = Url::parse(&format!("http://127.0.0.1:{port}{raw_target}")) else {
        return write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            "Bad Request",
            "",
        );
    };

    let path = parsed.path().trim_end_matches('/');
    if path != expected_path {
        return write_http_response(&mut stream, 404, "Not Found", "text/plain; charset=utf-8", "Not Found", "");
    }

    if host_header != format!("127.0.0.1:{port}") {
        return write_http_response(&mut stream, 403, "Forbidden", "text/plain; charset=utf-8", "Forbidden", "");
    }

    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    let received_state = params.get("state").map(|s| s.as_str()).unwrap_or("");
    let code = params.get("code").map(|s| s.as_str()).unwrap_or("");
    let error = params.get("error").map(|s| s.as_str()).unwrap_or("");

    let state_matches = !received_state.is_empty()
        && received_state.len() == expected_state.len()
        && bool::from(received_state.as_bytes().ct_eq(expected_state.as_bytes()));

    if !state_matches {
        return write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            "Lỗi: State không khớp hoặc không hợp lệ.",
            "",
        );
    }

    if !error.is_empty() || code.is_empty() {
        let msg = format!(
            "Lỗi ủy quyền: {}",
            if !error.is_empty() {
                error
            } else {
                "Thiếu authorization code"
            }
        );
        return write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            &msg,
            "",
        );
    }

    {
        let (lock, cvar) = &**shared;
        let mut guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.done {
            return write_http_response(&mut stream, 409, "Conflict", "text/plain; charset=utf-8", "Conflict", "");
        }
        guard.result = Some(CallbackResult {
            code: code.to_string(),
            state: received_state.to_string(),
        });
        guard.done = true;
        cvar.notify_all();
    }

    write_http_response(
        &mut stream,
        200,
        "OK",
        "text/html; charset=utf-8",
        SUCCESS_HTML,
        "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n",
    )
}

pub struct ConnectFlow {
    pub connect_url: String,
    pub server: Arc<EphemeralCallbackServer>,
    pub verifier: String,
    pub state: String,
    pub port: u16,
}

fn build_flow(base_url: &str, route: &str, callback_path: &str) -> Result<ConnectFlow, String> {
    let pkce = generate_pkce();
    let server = Arc::new(EphemeralCallbackServer::start(callback_path, &pkce.state)?);
    let mut url = Url::parse(&format!("{}{}", base_url.trim_end_matches('/'), route))
        .map_err(|e| format!("URL VietSage không hợp lệ: {e}"))?;
    url.query_pairs_mut()
        .append_pair("port", &server.port.to_string())
        .append_pair("state", &pkce.state)
        .append_pair("challenge", &pkce.challenge);
    Ok(ConnectFlow {
        connect_url: url.to_string(),
        port: server.port,
        server,
        verifier: pkce.verifier,
        state: pkce.state,
    })
}

pub fn build_device_connect_flow(base_url: &str) -> Result<ConnectFlow, String> {
    build_flow(base_url, "/scanner/connect", "/vietsage-scanner/connect")
}

pub fn build_account_connect_flow(base_url: &str) -> Result<ConnectFlow, String> {
    build_flow(base_url, "/scanner/account", "/vietsage-scanner/account")
}
