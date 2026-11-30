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

const AUTO_REDIRECT_SECONDS: u8 = 3;

fn escape_html_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_js_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_workspace_redirect_url(base_url: &str) -> Result<String, String> {
    let mut url = Url::parse(&format!(
        "{}/api/auth/post-login",
        base_url.trim_end_matches('/')
    ))
    .map_err(|e| format!("URL VietSage không hợp lệ: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("URL VietSage phải sử dụng HTTP hoặc HTTPS".to_string());
    }
    url.set_query(None);
    url.set_fragment(None);
    Ok(url.to_string())
}

fn render_status_html(
    title: &str,
    heading: &str,
    desc: &str,
    is_cancel: bool,
    extra_head: &str,
    extra_body: &str,
    extra_script: &str,
) -> String {
    let escaped_title = escape_html_attr(title);
    let escaped_heading = escape_html_attr(heading);
    let escaped_desc = escape_html_attr(desc);
    let (icon_bg, icon_fg, icon_svg) = if is_cancel {
        (
            "#fef3c7",
            "#b45309",
            r#"<path d="M6 18L18 6M6 6l12 12" />"#,
        )
    } else {
        ("#dcfce7", "#15803d", r#"<path d="M5 13l4 4L19 7" />"#)
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>{escaped_title}</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
{extra_head}
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f1f5f9;
      color: #0f172a;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
      padding: 24px;
    }}
    .card {{
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 20px;
      padding: 48px 44px;
      width: 100%;
      max-width: 560px;
      text-align: center;
      box-shadow: 0 20px 45px -12px rgba(15, 23, 42, 0.12), 0 4px 12px -2px rgba(15, 23, 42, 0.05);
    }}
    .icon {{
      width: 80px;
      height: 80px;
      background: {icon_bg};
      color: {icon_fg};
      border-radius: 50%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      margin-bottom: 24px;
    }}
    .icon svg {{
      width: 40px;
      height: 40px;
    }}
    h1 {{
      font-size: 28px;
      line-height: 1.25;
      font-weight: 700;
      margin: 0 0 12px 0;
      color: #0f172a;
      text-wrap: balance;
    }}
    .desc {{
      font-size: 16px;
      line-height: 1.6;
      color: #475569;
      margin: 0;
      text-wrap: pretty;
    }}
    .countdown {{
      font-size: 15px;
      line-height: 1.5;
      color: #334155;
      background: #f8fafc;
      border: 1px solid #e2e8f0;
      border-radius: 12px;
      padding: 14px 18px;
      margin: 24px 0 0 0;
      text-wrap: pretty;
    }}
    .countdown strong {{
      color: #0f172a;
    }}
    .actions {{
      margin-top: 24px;
    }}
    .btn {{
      display: inline-flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      min-height: 52px;
      padding: 14px 28px;
      border-radius: 12px;
      background: #1d4ed8;
      color: #ffffff;
      font-size: 16px;
      font-weight: 600;
      text-decoration: none;
      white-space: nowrap;
      transition: background-color 0.15s ease;
    }}
    .btn:hover {{
      background: #1e40af;
    }}
    .btn:focus-visible {{
      outline: 3px solid #93c5fd;
      outline-offset: 2px;
    }}
    @media (max-width: 520px) {{
      .card {{ padding: 36px 24px; }}
      h1 {{ font-size: 24px; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      .btn {{ transition: none; }}
    }}
  </style>
</head>
<body>
  <main class="card">
    <div class="icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
        {icon_svg}
      </svg>
    </div>
    <h1>{escaped_heading}</h1>
    <p class="desc">{escaped_desc}</p>
{extra_body}
  </main>
{extra_script}
</body>
</html>"#
    )
}

fn render_success_html(workspace_url: Option<&str>) -> String {
    let (meta_refresh, redirect_block, redirect_script) = match workspace_url {
        Some(url) => {
            let escaped_href = escape_html_attr(url);
            let escaped_js = escape_js_string(url);
            let meta = format!(
                r#"  <meta http-equiv="refresh" content="{AUTO_REDIRECT_SECONDS};url={escaped_href}">"#
            );
            let block = format!(
                r#"    <p class="countdown" id="redirect-status" role="status" aria-live="polite">Tự động chuyển về trang làm việc sau <strong id="countdown">{AUTO_REDIRECT_SECONDS}</strong> giây...</p>
    <div class="actions">
      <a class="btn" id="workspace-link" href="{escaped_href}" rel="noopener noreferrer">Về trang làm việc</a>
    </div>"#
            );
            let script = format!(
                r#"  <script>
    (function () {{
      var targetUrl = "{escaped_js}";
      var remaining = {AUTO_REDIRECT_SECONDS};
      var countdownEl = document.getElementById("countdown");
      var statusEl = document.getElementById("redirect-status");
      var linkEl = document.getElementById("workspace-link");
      var timer = window.setInterval(function () {{
        remaining -= 1;
        if (remaining <= 0) {{
          window.clearInterval(timer);
          if (statusEl) {{
            statusEl.textContent = "Đang chuyển về trang làm việc...";
          }}
          window.location.replace(targetUrl);
          return;
        }}
        if (countdownEl) {{
          countdownEl.textContent = String(remaining);
        }}
      }}, 1000);
      if (linkEl) {{
        linkEl.addEventListener("click", function () {{
          window.clearInterval(timer);
        }});
      }}
    }})();
  </script>"#
            );
            (meta, block, script)
        }
        None => (String::new(), String::new(), String::new()),
    };

    render_status_html(
        "VietSage Scanner · Đã nhận xác nhận",
        "Đã nhận xác nhận",
        "Quay lại VietSage Scanner để xem trạng thái kết nối.",
        false,
        &meta_refresh,
        &redirect_block,
        &redirect_script,
    )
}

fn render_cancel_html(heading: &str, desc: &str) -> String {
    render_status_html(
        "VietSage Scanner · Đã hủy xác nhận",
        heading,
        desc,
        true,
        "",
        "",
        "",
    )
}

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
    cancelled_error: Option<String>,
}

pub struct EphemeralCallbackServer {
    pub port: u16,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
}

impl EphemeralCallbackServer {
    pub fn start(callback_path: &str, expected_state: &str) -> Result<Self, String> {
        Self::start_with_redirect(callback_path, expected_state, None)
    }

    pub fn start_with_redirect(
        callback_path: &str,
        expected_state: &str,
        workspace_url: Option<&str>,
    ) -> Result<Self, String> {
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
                cancelled_error: None,
            }),
            Condvar::new(),
        ));

        let expected_path = callback_path.trim_end_matches('/').to_string();
        let expected_state = expected_state.to_string();
        let success_html = render_success_html(workspace_url);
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
                            &success_html,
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
        guard.result.clone().ok_or_else(|| {
            guard
                .cancelled_error
                .clone()
                .unwrap_or_else(|| "Đã hủy chờ xác thực".to_string())
        })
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
    success_html: &str,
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
        let is_denied = error == "access_denied";
        let cancel_msg = if is_denied {
            "Bạn đã hủy xác nhận trên trình duyệt.".to_string()
        } else if !error.is_empty() {
            "Xác thực trên trình duyệt không thành công. Vui lòng thử lại.".to_string()
        } else {
            "Thiếu mã xác nhận từ trình duyệt.".to_string()
        };
        {
            let (lock, cvar) = &**shared;
            let mut guard = lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.done {
                return write_http_response(
                    &mut stream,
                    409,
                    "Conflict",
                    "text/plain; charset=utf-8",
                    "Conflict",
                    "",
                );
            }
            guard.cancelled_error = Some(cancel_msg);
            guard.done = true;
            cvar.notify_all();
        }
        let html = render_cancel_html(
            if is_denied {
                "Đã hủy xác nhận"
            } else {
                "Chưa hoàn tất xác nhận"
            },
            if is_denied {
                "Bạn có thể đóng tab này và quay lại ứng dụng VietSage Trạm lễ tân."
            } else {
                "Phiên xác nhận trên trình duyệt chưa thành công. Bạn có thể đóng tab này và thử lại từ ứng dụng."
            },
        );
        return write_http_response(
            &mut stream,
            if is_denied { 200 } else { 400 },
            if is_denied { "OK" } else { "Bad Request" },
            "text/html; charset=utf-8",
            &html,
            "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n",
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
        success_html,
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
    let workspace_url = build_workspace_redirect_url(base_url)?;
    let mut url = Url::parse(&format!("{}{}", base_url.trim_end_matches('/'), route))
        .map_err(|e| format!("URL VietSage không hợp lệ: {e}"))?;
    let server = Arc::new(EphemeralCallbackServer::start_with_redirect(
        callback_path,
        &pkce.state,
        Some(&workspace_url),
    )?);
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
