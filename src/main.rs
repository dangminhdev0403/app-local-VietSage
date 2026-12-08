//! VietSage Trạm lễ tân — unified Pure Rust Windows tray application (CCCD HN-212 + Camera ONNX CPU).
//!
//! Also serves as the process-isolated camera worker when invoked with `--camera-worker`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::net::SocketAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use eframe::egui::ViewportBuilder;
use reqwest::blocking::Client;
use serde_json::Value;

use vietsage_station::camera::geometry::app_root_dir;
use vietsage_station::camera::photo_vault::{run_photo_vault_service_cli, run_vault_admin_cli};
use vietsage_station::camera::worker::run_worker_cli;
use vietsage_station::scanner::local_storage::get_appdata_dir;
use vietsage_station::scanner::receiver_server::{is_port_in_use, ScannerRuntime, LISTEN_PORT};
use vietsage_station::scanner::workstation_client::is_local_dev_mode;
use vietsage_station::ui::station_window::{StationApp, UiCommand, WindowWakeHandle};
use vietsage_station::ui::web_portal::run_web_portal_cli;
use vietsage_station::updater::{
    run_apply_update_cli, spawn_updater_helper, PendingUpdateLaunch,
};

fn resolve_listen_port() -> u16 {
    if is_local_dev_mode()
        && let Ok(raw) = env::var("VIETSAGE_LISTEN_PORT")
        && let Ok(port) = raw.trim().parse::<u16>()
        && port >= 1024
    {
        return port;
    }
    LISTEN_PORT
}

fn is_scanner_healthy(port: u16) -> bool {
    let Ok(client) = Client::builder().timeout(Duration::from_secs(1)).build() else {
        return false;
    };
    let Ok(resp) = client
        .get(format!("http://127.0.0.1:{port}/api/health"))
        .header("Host", format!("127.0.0.1:{port}"))
        .send()
    else {
        return false;
    };
    let Ok(val) = resp.json::<Value>() else {
        return false;
    };
    val.get("status").and_then(Value::as_str) == Some("online")
        && val.get("interface").and_then(Value::as_str) == Some("windows")
}

fn notify_foreground_instance(port: u16) -> bool {
    let Ok(client) = Client::builder().timeout(Duration::from_secs(3)).build() else {
        return false;
    };
    client
        .post(format!(
            "http://127.0.0.1:{port}/api/workstation/foreground"
        ))
        .header("Host", format!("127.0.0.1:{port}"))
        .header("Content-Type", "application/json")
        .body("{}")
        .send()
        .is_ok_and(|r| r.status().is_success())
}

#[cfg(windows)]
fn show_already_running_notice(port: u16) {
    use std::ptr;
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONINFORMATION, MB_OK};

    let title: Vec<u16> = "VietSage · Trạm lễ tân"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let msg: Vec<u16> = format!(
        "Ứng dụng đang chạy nền trên cổng {port}.\nHãy chọn Thoát từ khay hệ thống (hoặc kết thúc tiến trình cũ trong Task Manager) rồi mở lại."
    )
    .encode_utf16()
    .chain(std::iter::once(0))
    .collect();
    // SAFETY: `msg` and `title` are valid null-terminated UTF-16 slices alive across the call.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            msg.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

#[cfg(not(windows))]
fn show_already_running_notice(port: u16) {
    eprintln!(
        "Ứng dụng đang chạy trên cổng {port}. Chọn Thoát từ khay hệ thống rồi mở lại."
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--apply-update") {
        let code = run_apply_update_cli(&args);
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--web-portal") {
        let code = run_web_portal_cli(&args);
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--photo-vault-service") {
        let code = run_photo_vault_service_cli();
        std::process::exit(code);
    }

    if args
        .iter()
        .any(|a| a == "--vault-admin-lock" || a == "--vault-admin-unlock")
    {
        let code = run_vault_admin_cli(&args);
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--camera-worker") {
        let mut mode = String::new();
        let mut model: Option<String> = None;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--mode" if i + 1 < args.len() => {
                    mode = args[i + 1].clone();
                    i += 2;
                }
                "--model" if i + 1 < args.len() => {
                    model = Some(args[i + 1].clone());
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let code = run_worker_cli(&mode, model.as_deref());
        std::process::exit(code);
    }

    let is_silent = args
        .iter()
        .any(|a| matches!(a.as_str(), "--silent" | "--background" | "/SILENT"));

    let listen_port = resolve_listen_port();

    if is_scanner_healthy(listen_port) {
        if !is_silent {
            notify_foreground_instance(listen_port);
        }
        return;
    }
    if is_port_in_use(listen_port) {
        if !is_silent && !notify_foreground_instance(listen_port) {
            show_already_running_notice(listen_port);
        }
        return;
    }

    let runtime_dir = get_appdata_dir();
    // SAFETY: Called on the main thread at process startup before spawning any worker threads.
    unsafe {
        env::set_var("VIETSAGE_RUNTIME_DIR", &runtime_dir);
    }

    let (ui_cmd_tx, ui_cmd_rx) = mpsc::channel::<UiCommand>();
    let wake_handle = Arc::new(WindowWakeHandle::default());
    let wake_fg = Arc::clone(&wake_handle);
    let scanner = match ScannerRuntime::new(
        runtime_dir,
        listen_port,
        None,
        Some(Arc::new(move || {
            let _ = ui_cmd_tx.send(UiCommand::Show(None));
            wake_fg.wake();
        })),
    ) {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Không khởi tạo được ScannerRuntime: {err}");
            std::process::exit(1);
        }
    };

    let scanner_server = Arc::clone(&scanner);
    thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        else {
            eprintln!("Không khởi tạo được Tokio runtime");
            return;
        };
        scanner_server.start_background_services(rt.handle());
        rt.block_on(async move {
            let addr = SocketAddr::from(([127, 0, 0, 1], listen_port));
            let app = scanner_server.router();
            if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
                let _ = axum::serve(listener, app).await;
            }
        });
    });

    let camera_settings_path = app_root_dir().join("camera_settings.json");
    let window_title = if is_local_dev_mode() {
        "VietSage · Trạm lễ tân [LOCAL DEV]"
    } else {
        "VietSage · Trạm lễ tân"
    };

    let native_options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title(window_title)
            .with_icon(Arc::new(vietsage_station::ui::theme::app_icon_data()))
            .with_inner_size([1180.0, 680.0])
            .with_min_inner_size([980.0, 580.0])
            .with_visible(!is_silent),
        ..Default::default()
    };

    let scanner_ui = Arc::clone(&scanner);
    let pending_update: Arc<Mutex<Option<PendingUpdateLaunch>>> = Arc::new(Mutex::new(None));
    let pending_update_ui = Arc::clone(&pending_update);
    let wake_ui = Arc::clone(&wake_handle);
    let _ = eframe::run_native(
        window_title,
        native_options,
        Box::new(move |cc| {
            let station = StationApp::new(
                cc,
                Arc::clone(&scanner_ui),
                camera_settings_path,
                is_silent,
                ui_cmd_rx,
                pending_update_ui,
                Arc::clone(&wake_ui),
            );
            scanner_ui.start_service_alerts(move |title, message, urgent| {
                wake_ui.notify_service_alert(title, message, urgent)
            });
            Ok(Box::new(station))
        }),
    );

    scanner.stop();

    if let Some(launch) = pending_update.lock().ok().and_then(|mut g| g.take()) {
        if let Err(err) = spawn_updater_helper(&launch, std::process::id()) {
            eprintln!("Không khởi chạy được trình cập nhật: {err}");
        }
    }
}
