//! Process-isolated WebView2 window for opening VietSage (`/dangnhap`, auto-redirects
//! when signed in) with automatic credential pre-fill when saved in the app.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::{WebContext, WebViewBuilder};

use crate::scanner::local_storage::get_appdata_dir;
use crate::scanner::receiver_server::DEFAULT_BASE_URL;
use crate::scanner::web_account::{
    load_web_account, save_web_account, web_portal_data_dir, webview_profile_dir,
    WebAccountCredentials,
};
use crate::scanner::workstation_client::is_local_dev_mode;

const PORTAL_PORT_FILE: &str = "portal.port";

#[derive(Debug, Clone)]
enum PortalCommand {
    Focus(Option<String>),
}

/// Attempts to focus (and optionally navigate) an already-open `--web-portal` window.
/// Returns `true` if an existing window handled the request.
pub fn focus_existing_web_portal(url: Option<&str>) -> bool {
    let port_path = web_portal_data_dir().join(PORTAL_PORT_FILE);
    let Ok(raw) = std::fs::read_to_string(&port_path) else {
        return false;
    };
    let Ok(port) = raw.trim().parse::<u16>() else {
        return false;
    };
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        let _ = std::fs::remove_file(&port_path);
        return false;
    };
    let payload = serde_json::to_string(&url).unwrap_or_else(|_| "null".to_string());
    if stream.write_all(format!("{payload}\n").as_bytes()).is_err() {
        return false;
    }
    let _ = stream.flush();
    true
}

const SETTINGS_FILE: &str = "scanner_settings.json";

fn resolve_portal_base_url() -> String {
    let settings_path: PathBuf = get_appdata_dir().join(SETTINGS_FILE);
    if let Ok(raw) = std::fs::read_to_string(settings_path)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(url) = val.get("base_url").and_then(|v| v.as_str())
    {
        let trimmed = url.trim().trim_end_matches('/');
        if trimmed.starts_with("https://") || trimmed.starts_with("http://127.0.0.1") {
            return trimmed.to_string();
        }
    }
    if is_local_dev_mode() {
        "https://vietsage.localhost".to_string()
    } else {
        DEFAULT_BASE_URL.to_string()
    }
}

fn build_autofill_script(creds: Option<&WebAccountCredentials>) -> String {
    let email = creds.map(|c| c.email.as_str()).unwrap_or("");
    let pass = creds.map(|c| c.password.as_str()).unwrap_or("");
    let email_json = serde_json::to_string(email).unwrap_or_else(|_| "\"\"".to_string());
    let pass_json = serde_json::to_string(pass).unwrap_or_else(|_| "\"\"".to_string());

    format!(
        r#"(function() {{
  const EMAIL = {email_json};
  const PASS = {pass_json};

  function isLoginPath() {{
    const p = (window.location.pathname || '').toLowerCase();
    return p.startsWith('/dangnhap') || p.startsWith('/login');
  }}

  function setReactValue(el, val) {{
    if (!el || !val) return false;
    if (el.value && el.value.length > 0) return false;
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
    if (setter) {{
      setter.call(el, val);
    }} else {{
      el.value = val;
    }}
    el.dispatchEvent(new Event('input', {{ bubbles: true }}));
    el.dispatchEvent(new Event('change', {{ bubbles: true }}));
    return true;
  }}

  let filledForUrl = null;
  let autoSubmitted = false;
  const AUTO_LOGIN_KEY = 'vs_auto_login_attempted';
  const PENDING_CREDS_KEY = 'vs_pending_login_creds';

  function hasAttemptedAutoLogin() {{
    if (autoSubmitted) return true;
    try {{
      return window.sessionStorage.getItem(AUTO_LOGIN_KEY) === '1';
    }} catch {{
      return false;
    }}
  }}

  function markAutoLoginAttempted() {{
    autoSubmitted = true;
    try {{
      window.sessionStorage.setItem(AUTO_LOGIN_KEY, '1');
    }} catch {{}}
  }}

  function capturePendingCredentials() {{
    if (!isLoginPath()) return;
    const emailEl = document.querySelector('input[name="email"], input[type="email"]');
    const passEl = document.querySelector('input[name="password"], input[type="password"]');
    const emailVal = emailEl && emailEl.value ? emailEl.value.trim() : '';
    const passVal = passEl && passEl.value ? passEl.value : '';
    if (!emailVal || !passVal) return;
    try {{
      window.sessionStorage.setItem(
        PENDING_CREDS_KEY,
        JSON.stringify({{ email: emailVal, password: passVal }})
      );
    }} catch {{}}
  }}

  function flushSavedCredentialsOnSuccess() {{
    if (isLoginPath()) return;
    try {{
      const raw = window.sessionStorage.getItem(PENDING_CREDS_KEY);
      if (!raw) return;
      window.sessionStorage.removeItem(PENDING_CREDS_KEY);
      const parsed = JSON.parse(raw);
      if (!parsed || !parsed.email || !parsed.password) return;
      if (parsed.email === EMAIL && parsed.password === PASS) return;
      if (window.ipc && typeof window.ipc.postMessage === 'function') {{
        window.ipc.postMessage(JSON.stringify({{
          type: 'save_creds',
          email: parsed.email,
          password: parsed.password,
        }}));
      }}
    }} catch {{}}
  }}

  function attachSubmitCapture() {{
    if (!isLoginPath()) return;
    const form = document.querySelector('form');
    if (form && !form.dataset.vsCaptureBound) {{
      form.dataset.vsCaptureBound = '1';
      form.addEventListener('submit', capturePendingCredentials, true);
    }}
    const submitBtn = document.querySelector('button[type="submit"], input[type="submit"]');
    if (submitBtn && !submitBtn.dataset.vsCaptureBound) {{
      submitBtn.dataset.vsCaptureBound = '1';
      submitBtn.addEventListener('click', capturePendingCredentials, true);
    }}
  }}

  function isReactHydrated(el) {{
    if (!el) return false;
    return Object.keys(el).some(
      (k) => k.startsWith('__reactProps$') || k.startsWith('__reactFiber$')
    );
  }}

  function tryFill() {{
    if (!isLoginPath()) {{
      flushSavedCredentialsOnSuccess();
      return;
    }}
    attachSubmitCapture();
    if (!EMAIL && !PASS) return;
    if ((window.location.search || '').includes('reauth=1')) return;
    if (filledForUrl === window.location.href) return;
    const emailEl = document.querySelector('input[name="email"], input[type="email"]');
    const passEl = document.querySelector('input[name="password"], input[type="password"]');
    if (!emailEl || !passEl) return;
    if (!isReactHydrated(emailEl) || !isReactHydrated(passEl)) return;

    setReactValue(emailEl, EMAIL);
    setReactValue(passEl, PASS);

    if (emailEl.value === EMAIL && passEl.value === PASS) {{
      filledForUrl = window.location.href;
      if (EMAIL && PASS && !hasAttemptedAutoLogin()) {{
        markAutoLoginAttempted();
        window.setTimeout(() => {{
          if (!isLoginPath()) return;
          if (emailEl.value !== EMAIL || passEl.value !== PASS) return;
          const form = emailEl.closest('form') || passEl.closest('form');
          const submitBtn = form
            ? form.querySelector('button[type="submit"], input[type="submit"]')
            : document.querySelector('button[type="submit"], input[type="submit"]');
          if (submitBtn && !submitBtn.disabled) {{
            capturePendingCredentials();
            submitBtn.click();
          }}
        }}, 150);
      }}
    }}
  }}

  const observer = new MutationObserver(() => tryFill());
  if (document.documentElement) {{
    observer.observe(document.documentElement, {{ childList: true, subtree: true }});
  }}
  window.addEventListener('DOMContentLoaded', tryFill);
  window.addEventListener('load', tryFill);
  setInterval(tryFill, 350);
}})();"#,
        email_json = email_json,
        pass_json = pass_json,
    )
}

fn extract_cli_url(args: &[String]) -> Option<String> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--url"
            && let Some(raw) = args.get(i + 1)
        {
            let trimmed = raw.trim();
            if trimmed.starts_with("https://") || trimmed.starts_with("http://127.0.0.1") {
                return Some(trimmed.to_string());
            }
        }
        i += 1;
    }
    None
}

fn title_for_url(url: &str) -> &'static str {
    if url.contains("/scanner/connect") {
        "VietSage · Ghép trạm"
    } else {
        "VietSage · Cổng quản trị"
    }
}

#[cfg(windows)]
fn bring_window_to_front(window: &tao::window::Window) {
    use tao::platform::windows::WindowExtWindows;
    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IsIconic, SetForegroundWindow, ShowWindowAsync, SW_RESTORE, SW_SHOW,
    };
    let hwnd = window.hwnd() as HWND;
    if !hwnd.is_null() {
        // SAFETY: `hwnd` belongs to the portal window owned by this process.
        unsafe {
            let cmd = if IsIconic(hwnd) != 0 { SW_RESTORE } else { SW_SHOW };
            ShowWindowAsync(hwnd, cmd);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

#[cfg(not(windows))]
fn bring_window_to_front(_window: &tao::window::Window) {}

pub fn run_web_portal_cli(args: &[String]) -> i32 {
    let requested_url = extract_cli_url(args);
    if focus_existing_web_portal(requested_url.as_deref()) {
        return 0;
    }

    let base_url = resolve_portal_base_url();
    let target_url = requested_url.unwrap_or_else(|| format!("{base_url}/dangnhap"));
    let window_title = title_for_url(&target_url);
    let creds = load_web_account().ok().flatten();
    let init_script = build_autofill_script(creds.as_ref());
    let profile_dir = webview_profile_dir();
    let port_path = web_portal_data_dir().join(PORTAL_PORT_FILE);

    let event_loop = EventLoopBuilder::<PortalCommand>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    if let Ok(listener) = TcpListener::bind("127.0.0.1:0")
        && let Ok(local_addr) = listener.local_addr()
    {
        let _ = std::fs::write(&port_path, local_addr.port().to_string());
        std::thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let mut reader = BufReader::new(incoming);
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok() {
                    let maybe_url = serde_json::from_str::<Option<String>>(line.trim())
                        .ok()
                        .flatten();
                    let _ = proxy.send_event(PortalCommand::Focus(maybe_url));
                }
            }
        });
    }

    let window = match WindowBuilder::new()
        .with_title(window_title)
        .with_inner_size(tao::dpi::LogicalSize::new(1280.0, 820.0))
        .build(&event_loop)
    {
        Ok(w) => w,
        Err(e) => {
            let _ = std::fs::remove_file(&port_path);
            eprintln!("Không thể mở cửa sổ VietSage: {e}");
            return 1;
        }
    };

    let mut web_context = WebContext::new(Some(profile_dir));
    let builder = WebViewBuilder::with_web_context(&mut web_context)
        .with_url(&target_url)
        .with_initialization_script(&init_script)
        .with_ipc_handler(|request| {
            let body = request.body();
            let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
                return;
            };
            if val.get("type").and_then(|v| v.as_str()) != Some("save_creds") {
                return;
            }
            let Some(email) = val.get("email").and_then(|v| v.as_str()) else {
                return;
            };
            let Some(password) = val.get("password").and_then(|v| v.as_str()) else {
                return;
            };
            if email.trim().is_empty() || password.is_empty() {
                return;
            }
            let _ = save_web_account(&WebAccountCredentials {
                email: email.trim().to_string(),
                password: password.to_string(),
            });
        });

    let webview = match builder.build(&window) {
        Ok(wv) => wv,
        Err(e) => {
            let _ = std::fs::remove_file(&port_path);
            eprintln!("Không thể khởi tạo WebView2: {e}");
            return 1;
        }
    };

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(PortalCommand::Focus(maybe_url)) => {
                window.set_minimized(false);
                window.set_visible(true);
                window.set_focus();
                bring_window_to_front(&window);
                if let Some(url) = maybe_url {
                    window.set_title(title_for_url(&url));
                    let _ = webview.load_url(&url);
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let _ = std::fs::remove_file(&port_path);
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}
