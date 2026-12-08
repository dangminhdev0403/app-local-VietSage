//! Unified eframe/egui window for VietSage Trạm lễ tân (Máy quét CCCD + Camera) with Windows Tray.

use std::cell::RefCell;
use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::rc::{Rc, Weak};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, ColorImage, Layout, Margin, Pos2, Rect, Rounding, Stroke, TextureHandle,
    TextureOptions, Vec2, ViewportCommand,
};
use serde_json::Value;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use url::Url;

use crate::scanner::hn212_client::{ScannedCardPreview, READER_STATE_FRESHNESS_S};
use crate::scanner::receiver_server::ScannerRuntime;
use crate::scanner::web_account::{load_web_account, save_web_account, WebAccountCredentials};
use crate::scanner::workstation_client::is_local_dev_mode;
use crate::ui::camera_panel::CameraPanel;
use crate::ui::web_portal::focus_existing_web_portal;
use crate::updater::{
    PendingUpdateLaunch, UpdatePhase, UpdateSnapshot, APP_VERSION,
};
use crate::ui::theme::{
    action_button, action_button_with_icon, app_icon_rgba, card_frame, configure_fonts_and_style,
    confirm_modal, create_botanical_bg_texture, hairline_divider,
    load_brand_logo_texture, notice_banner, paint_botanical_background, paint_brand_logo,
    paint_cccd_empty_illustration, rt_bold, rt_regular, rt_semibold, section_accent_bar,
    segmented_item, status_pill, status_pill_with_icon, toggle_switch, ButtonIcon, ButtonVariant,
    StatusTone, BORDER, GREEN_INK, INK, MUTED, SUBTLE, SURFACE_SUBTLE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StationTab {
    Scanner,
    Camera,
    Account,
}

#[derive(Debug, Clone)]
pub enum UiCommand {
    Show(Option<StationTab>),
}

/// Thread-safe handle used to unhide/restore the Win32 viewport when `eframe`
/// is hidden to the system tray (on Windows, `RedrawWindow` skips `WM_PAINT`
/// while `!WS_VISIBLE`, so `App::update` never runs until the HWND is shown).
#[derive(Default)]
pub struct WindowWakeHandle {
    #[cfg(windows)]
    hwnd: AtomicIsize,
    needs_visible_sync: AtomicBool,
    egui_ctx: Mutex<Option<egui::Context>>,
}

impl WindowWakeHandle {
    #[must_use]
    pub fn notify_service_alert(&self, title: &str, message: &str, urgent: bool) -> bool {
        let shown = {
            #[cfg(windows)]
            {
                let hwnd = self.hwnd.load(Ordering::Acquire);
                hwnd != 0 && super::windows_service_alert::notify(hwnd, title, message, urgent)
            }
            #[cfg(not(windows))]
            {
                let _ = (title, message, urgent);
                false
            }
        };
        if shown
            && let Some(ctx) = self
                .egui_ctx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .cloned()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                if urgent {
                    egui::UserAttentionType::Critical
                } else {
                    egui::UserAttentionType::Informational
                },
            ));
            ctx.request_repaint();
        }
        shown
    }

    pub fn bind(&self, ctx: &egui::Context, local_dev: bool) {
        *self
            .egui_ctx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ctx.clone());
        #[cfg(windows)]
        if self.hwnd.load(Ordering::Acquire) == 0
            && let Some(hwnd) = find_own_window_hwnd(local_dev)
        {
            self.hwnd.store(hwnd, Ordering::Release);
        }
        #[cfg(not(windows))]
        let _ = local_dev;
    }

    #[must_use]
    pub fn has_hwnd(&self) -> bool {
        #[cfg(windows)]
        {
            self.hwnd.load(Ordering::Acquire) != 0
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    #[must_use]
    pub fn is_visible(&self) -> bool {
        #[cfg(windows)]
        {
            let raw = self.hwnd.load(Ordering::Acquire);
            if raw == 0 {
                return false;
            }
            let hwnd = raw as windows_sys::Win32::Foundation::HWND;
            // SAFETY: `hwnd` is a live window handle belonging to this process's UI thread.
            unsafe {
                windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible(hwnd) != 0
                    && windows_sys::Win32::UI::WindowsAndMessaging::IsIconic(hwnd) == 0
            }
        }
        #[cfg(not(windows))]
        {
            true
        }
    }

    pub fn take_needs_visible_sync(&self) -> bool {
        self.needs_visible_sync.swap(false, Ordering::AcqRel)
    }

    pub fn wake(&self) {
        self.needs_visible_sync.store(true, Ordering::Release);
        #[cfg(windows)]
        {
            let raw = self.hwnd.load(Ordering::Acquire);
            if raw != 0 {
                let hwnd = raw as windows_sys::Win32::Foundation::HWND;
                // SAFETY: `hwnd` belongs to this application's root window; `ShowWindowAsync`
                // safely posts the show/restore command across threads without blocking.
                unsafe {
                    use windows_sys::Win32::UI::WindowsAndMessaging::{
                        IsIconic, SetForegroundWindow, ShowWindowAsync, SW_RESTORE, SW_SHOW,
                    };
                    let cmd = if IsIconic(hwnd) != 0 {
                        SW_RESTORE
                    } else {
                        SW_SHOW
                    };
                    ShowWindowAsync(hwnd, cmd);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
        if let Some(ref ctx) = *self
            .egui_ctx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            ctx.request_repaint();
        }
    }
}

enum ActionResult {
    Notice(StatusTone, String),
    Finished(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TrayMenuState {
    can_scanner: bool,
    can_camera: bool,
    paired: bool,
    startup: bool,
    hide_startup: bool,
    updater_enabled: bool,
    update_ready: bool,
}

#[derive(Clone)]
struct TrayMenuIds {
    id_open: MenuId,
    id_open_portal: MenuId,
    id_tab_scanner: Option<MenuId>,
    id_tab_camera: Option<MenuId>,
    id_tab_account: MenuId,
    id_check_hn212: Option<MenuId>,
    id_startup: Option<MenuId>,
    id_disconnect: Option<MenuId>,
    id_check_update: Option<MenuId>,
    id_exit: MenuId,
}

struct TrayHandles {
    tray: TrayIcon,
    state: TrayMenuState,
    ids: TrayMenuIds,
    item_startup: Option<CheckMenuItem>,
}

type SharedTray = Rc<RefCell<Option<TrayHandles>>>;

thread_local! {
    static TRAY_THREAD_REF: RefCell<Option<Weak<RefCell<Option<TrayHandles>>>>> = const { RefCell::new(None) };
}

struct HiddenExitContext {
    camera_stop: Arc<AtomicBool>,
    camera_panel: Arc<Mutex<CameraPanel>>,
    scanner: Arc<ScannerRuntime>,
    exiting: AtomicBool,
}

pub struct StationApp {
    scanner: Arc<ScannerRuntime>,
    camera_panel: Arc<Mutex<CameraPanel>>,
    camera_stop: Arc<AtomicBool>,
    brand_logo: Option<TextureHandle>,
    bg_texture: Option<TextureHandle>,
    active_tab: StationTab,
    is_silent_start: bool,
    applied_initial_hide: bool,
    #[allow(dead_code)]
    applied_border_color: bool,

    station_status_label: String,
    station_tone: StatusTone,
    station_host: Option<String>,
    reader_status_label: String,
    reader_tone: StatusTone,
    hotel_name: Option<String>,
    notice: String,
    notice_tone: StatusTone,
    notice_set_at: Option<Instant>,

    local_dev: bool,
    paired: bool,
    pending_connect: bool,
    pending_revocation: bool,
    needs_disconnect: bool,
    station_online: bool,
    can_use_scanner: bool,
    can_use_camera: bool,
    startup_enabled: bool,
    hide_startup_toggle: bool,

    busy: HashSet<String>,
    confirm_disconnect: bool,
    confirm_update: bool,
    exiting: bool,

    last_scanned_card: Option<ScannedCardPreview>,
    card_photo_texture: Option<TextureHandle>,
    card_photo_sequence: u64,

    web_email: String,
    web_password: String,
    web_show_password: bool,
    web_has_saved: bool,
    web_portal_child: Option<std::process::Child>,

    update_snapshot: UpdateSnapshot,
    prompted_mandatory_version: Option<String>,
    pending_update: Arc<Mutex<Option<PendingUpdateLaunch>>>,

    last_status_poll: Instant,
    action_tx: Sender<ActionResult>,
    action_rx: Receiver<ActionResult>,
    ui_cmd_rx: Receiver<UiCommand>,
    tray_ev_rx: Receiver<TrayIconEvent>,
    menu_ev_rx: Receiver<MenuEvent>,
    wake_handle: Arc<WindowWakeHandle>,
    tray_exit_id: Arc<Mutex<Option<MenuId>>>,
    tray: SharedTray,
}

fn spawn_web_portal_process(url: Option<&str>) -> Result<Option<std::process::Child>, String> {
    if focus_existing_web_portal(url) {
        return Ok(None);
    }
    let exe = env::current_exe().map_err(|_| "Không xác định được đường dẫn ứng dụng.".to_string())?;
    let mut cmd = Command::new(exe);
    cmd.arg("--web-portal");
    if let Some(target) = url {
        cmd.arg("--url").arg(target);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn().map(Some).map_err(|err| err.to_string())
}

impl StationApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        scanner: Arc<ScannerRuntime>,
        camera_settings_path: PathBuf,
        is_silent_start: bool,
        ui_cmd_rx: Receiver<UiCommand>,
        pending_update: Arc<Mutex<Option<PendingUpdateLaunch>>>,
        wake_handle: Arc<WindowWakeHandle>,
    ) -> Self {
        let local_dev = is_local_dev_mode();
        wake_handle.bind(&cc.egui_ctx, local_dev);
        configure_fonts_and_style(&cc.egui_ctx);
        let brand_logo = load_brand_logo_texture(&cc.egui_ctx);
        let bg_texture = Some(create_botanical_bg_texture(&cc.egui_ctx));
        let (action_tx, action_rx) = mpsc::channel();
        let camera_panel = Arc::new(Mutex::new(
            CameraPanel::new(
                camera_settings_path,
                Some(Arc::clone(&scanner.camera_outbox)),
                Some(Arc::clone(&scanner.camera_inventory)),
            )
            .with_photo_support(
                Some(Arc::clone(&scanner.photo_context_store)),
                scanner.photo_writer.clone(),
            )
            .with_photo_vault(
                Some(Arc::clone(&scanner.photo_vault)),
                scanner.photo_store.clone(),
            ),
        ));
        let camera_stop = Arc::new(AtomicBool::new(false));
        let panel_bg = Arc::clone(&camera_panel);
        let stop_bg = Arc::clone(&camera_stop);
        let scanner_bg = Arc::clone(&scanner);
        thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let (enabled, hotel_id, workstation_id) =
                    scanner_bg.camera_monitor_context_full();
                let active = {
                    let mut panel = panel_bg
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    panel.background_tick_full(
                        enabled,
                        hotel_id.as_deref(),
                        workstation_id.as_deref(),
                    );
                    panel.has_active_streams()
                };
                thread::sleep(Duration::from_millis(if active { 33 } else { 120 }));
            }
        });
        let hide_startup_toggle =
            local_dev || env::var("VIETSAGE_SCANNER_LOCAL_TEST").as_deref() == Ok("1");
        let startup_enabled = !hide_startup_toggle && is_startup_enabled();
        let last_update_outcome = scanner.updater.startup_housekeeping();
        let update_snapshot = scanner.updater.snapshot();

        let (tray_ev_tx, tray_ev_rx) = mpsc::channel::<TrayIconEvent>();
        let (menu_ev_tx, menu_ev_rx) = mpsc::channel::<MenuEvent>();
        let tray_exit_id: Arc<Mutex<Option<MenuId>>> = Arc::new(Mutex::new(None));

        let wake_tray = Arc::clone(&wake_handle);
        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            let should_wake = matches!(
                ev,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            );
            let _ = tray_ev_tx.send(ev);
            if should_wake {
                wake_tray.wake();
            }
        }));

        let wake_menu = Arc::clone(&wake_handle);
        let exit_id_ref = Arc::clone(&tray_exit_id);
        let hidden_exit = Arc::new(HiddenExitContext {
            camera_stop: Arc::clone(&camera_stop),
            camera_panel: Arc::clone(&camera_panel),
            scanner: Arc::clone(&scanner),
            exiting: AtomicBool::new(false),
        });
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            let is_exit = exit_id_ref
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                == Some(&ev.id);
            if is_exit && !wake_menu.is_visible() {
                if !hidden_exit.exiting.swap(true, Ordering::AcqRel) {
                    TRAY_THREAD_REF.with(|cell| {
                        if let Some(weak) = cell.borrow().as_ref()
                            && let Some(rc) = weak.upgrade()
                            && let Some(ref th) = *rc.borrow()
                        {
                            let _ = th.tray.set_visible(false);
                        }
                    });
                    let exit_ctx = Arc::clone(&hidden_exit);
                    thread::spawn(move || {
                        exit_ctx.camera_stop.store(true, Ordering::Release);
                        exit_ctx
                            .camera_panel
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .shutdown();
                        exit_ctx.scanner.stop();
                        std::process::exit(0);
                    });
                }
                return;
            }
            let _ = menu_ev_tx.send(ev);
            wake_menu.wake();
        }));

        let tray_handles = create_tray(
            startup_enabled,
            hide_startup_toggle,
            update_snapshot.enabled,
        )
        .ok();
        if let Some(ref th) = tray_handles {
            *tray_exit_id
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(th.ids.id_exit.clone());
        }
        let tray: SharedTray = Rc::new(RefCell::new(tray_handles));
        TRAY_THREAD_REF.with(|cell| {
            *cell.borrow_mut() = Some(Rc::downgrade(&tray));
        });

        let saved_web = load_web_account().ok().flatten();
        let (web_email, web_password, web_has_saved) = match saved_web {
            Some(c) => (c.email, c.password, true),
            None => (String::new(), String::new(), false),
        };

        let mut app = Self {
            scanner,
            camera_panel,
            camera_stop,
            brand_logo,
            bg_texture,
            active_tab: StationTab::Scanner,
            is_silent_start,
            applied_initial_hide: false,
            applied_border_color: false,
            station_status_label: "Đang kiểm tra".to_string(),
            station_tone: StatusTone::Neutral,
            station_host: None,
            reader_status_label: "Đang kiểm tra".to_string(),
            reader_tone: StatusTone::Neutral,
            hotel_name: None,
            notice: String::new(),
            notice_tone: StatusTone::Neutral,
            notice_set_at: None,
            local_dev,
            paired: false,
            pending_connect: false,
            pending_revocation: false,
            needs_disconnect: false,
            station_online: false,
            can_use_scanner: false,
            can_use_camera: false,
            startup_enabled,
            hide_startup_toggle,
            busy: HashSet::new(),
            confirm_disconnect: false,
            confirm_update: false,
            exiting: false,
            last_scanned_card: None,
            card_photo_texture: None,
            card_photo_sequence: 0,
            web_email,
            web_password,
            web_show_password: false,
            web_has_saved,
            web_portal_child: None,
            update_snapshot,
            prompted_mandatory_version: None,
            pending_update,
            last_status_poll: Instant::now() - Duration::from_secs(10),
            action_tx,
            action_rx,
            ui_cmd_rx,
            tray_ev_rx,
            menu_ev_rx,
            wake_handle,
            tray_exit_id,
            tray,
        };
        if let Some(outcome) = last_update_outcome {
            if outcome.ok {
                app.set_notice(
                    StatusTone::Success,
                    format!("Đã cập nhật lên phiên bản v{}.", outcome.version),
                );
            } else {
                let err = outcome
                    .error
                    .unwrap_or_else(|| "Không rõ nguyên nhân.".to_string());
                app.set_notice(
                    StatusTone::Danger,
                    format!("Không thể cập nhật lên v{}: {err}", outcome.version),
                );
            }
        }
        app.refresh_scanner_status();
        app
    }

    fn camera_panel(&self) -> std::sync::MutexGuard<'_, CameraPanel> {
        self.camera_panel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn refresh_scanner_status(&mut self) {
        self.last_status_poll = Instant::now();
        self.update_snapshot = self.scanner.updater.snapshot();
        if self.update_snapshot.phase == UpdatePhase::ReadyToInstall
            && self.update_snapshot.mandatory
            && self.prompted_mandatory_version.as_deref()
                != self.update_snapshot.available_version.as_deref()
        {
            self.prompted_mandatory_version = self.update_snapshot.available_version.clone();
            self.confirm_update = true;
        }
        let station = self.scanner.workstation_settings_json();
        let reader = self.scanner.reader_health_json();
        self.apply_status(&station, &reader);
    }

    fn apply_status(&mut self, station: &Value, reader: &Value) {
        let paired = station
            .get("paired")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let pending = station
            .get("connectionPending")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let revoking = station
            .get("pendingRevocation")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let status_str = station
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("offline");

        let (label, tone) = if revoking {
            ("Đang ngắt kết nối", StatusTone::Warning)
        } else if pending {
            ("Đang chờ xác nhận", StatusTone::Warning)
        } else if paired {
            match status_str {
                "online" => ("Đã kết nối VietSage", StatusTone::Success),
                "starting" | "connecting" => ("Đang lấy quyền tính năng", StatusTone::Neutral),
                _ => ("Trạm ngoại tuyến", StatusTone::Warning),
            }
        } else {
            ("Chưa kết nối", StatusTone::Neutral)
        };
        if paired && !self.paired {
            self.clear_notice();
        }
        self.paired = paired;
        self.station_online = status_str == "online";
        self.pending_connect = pending;
        self.pending_revocation = revoking;
        self.needs_disconnect = !paired
            && !revoking
            && station.get("needsDisconnect").and_then(Value::as_bool) == Some(true);
        self.station_status_label = label.to_string();
        self.station_tone = tone;
        self.station_host = station
            .get("baseUrl")
            .and_then(Value::as_str)
            .or_else(|| station.get("serverUrl").and_then(Value::as_str))
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_owned));

        let plugin_ok = reader
            .get("pluginConnected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let card_read = reader
            .get("cardRead")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (reader_label, reader_tone) = if card_read {
            ("Vừa đọc thẻ CCCD", StatusTone::Success)
        } else if plugin_ok {
            ("Đã kết nối plugin", StatusTone::Success)
        } else {
            ("Chưa kết nối plugin", StatusTone::Danger)
        };
        self.reader_status_label = reader_label.to_string();
        self.reader_tone = reader_tone;

        self.hotel_name = station
            .get("hotelName")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .map(str::to_owned);
        self.can_use_scanner = paired
            && station
                .get("canUseScanner")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        self.can_use_camera = paired
            && station
                .get("canUseCamera")
                .and_then(Value::as_bool)
                .unwrap_or(false);

        if !paired && !self.needs_disconnect {
            self.confirm_disconnect = false;
        }
        if self.active_tab != StationTab::Account {
            match (self.can_use_scanner, self.can_use_camera) {
                (true, false) => self.active_tab = StationTab::Scanner,
                (false, true) => self.active_tab = StationTab::Camera,
                _ => {}
            }
        }

        if let Some(err) = ["connectionError", "authError"]
            .iter()
            .filter_map(|key| station.get(*key).and_then(Value::as_str))
            .find(|message| !message.trim().is_empty())
        {
            self.set_notice(StatusTone::Danger, err);
        }

        self.sync_tray_menu();
    }

    fn set_notice(&mut self, tone: StatusTone, msg: impl Into<String>) {
        let next = msg.into();
        if self.notice == next && self.notice_tone == tone && self.notice_set_at.is_some() {
            return;
        }
        self.notice_tone = tone;
        self.notice = next;
        self.notice_set_at = (!self.notice.is_empty()).then(Instant::now);
    }

    fn clear_notice(&mut self) {
        self.notice.clear();
        self.notice_set_at = None;
    }

    fn sync_tray_menu(&mut self) {
        let mut tray_guard = self.tray.borrow_mut();
        let Some(ref mut tray) = *tray_guard else {
            return;
        };
        let next_state = TrayMenuState {
            can_scanner: self.can_use_scanner,
            can_camera: self.can_use_camera,
            paired: self.paired,
            startup: self.startup_enabled,
            hide_startup: self.hide_startup_toggle,
            updater_enabled: self.update_snapshot.enabled,
            update_ready: self.update_snapshot.phase == UpdatePhase::ReadyToInstall,
        };
        if tray.state == next_state {
            return;
        }
        let built = build_tray_menu(next_state);
        tray.tray.set_menu(Some(Box::new(built.menu)));
        let _ = tray.tray.set_tooltip(Some(tray_tooltip(next_state)));
        tray.state = next_state;
        *self
            .tray_exit_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(built.ids.id_exit.clone());
        tray.ids = built.ids;
        tray.item_startup = built.item_startup;
    }

    fn run_bg_action<F>(&mut self, key: &'static str, clear_notice: bool, work: F)
    where
        F: FnOnce(&Arc<ScannerRuntime>) -> Option<(StatusTone, String)> + Send + 'static,
    {
        if self.busy.contains(key) {
            return;
        }
        self.busy.insert(key.to_string());
        if clear_notice {
            self.clear_notice();
            self.scanner.clear_ui_errors();
        }
        let scanner = Arc::clone(&self.scanner);
        let tx = self.action_tx.clone();
        thread::spawn(move || {
            if let Some((tone, m)) = work(&scanner) {
                let _ = tx.send(ActionResult::Notice(tone, m));
            }
            let _ = tx.send(ActionResult::Finished(key.to_string()));
        });
    }

    fn run_check_updates(&mut self) {
        self.run_bg_action("check_updates", true, |scanner| {
            match scanner.updater.check_and_prepare(true) {
                Ok(snap) => match snap.phase {
                    UpdatePhase::ReadyToInstall => {
                        let ver = snap.available_version.unwrap_or_default();
                        Some((
                            StatusTone::Success,
                            format!("Đã sẵn sàng bản cập nhật v{ver}. Bấm Cập nhật để khởi động lại."),
                        ))
                    }
                    UpdatePhase::UpToDate => Some((
                        StatusTone::Success,
                        format!("Đang ở phiên bản mới nhất (v{APP_VERSION})."),
                    )),
                    _ => None,
                },
                Err(err) => Some((StatusTone::Danger, err)),
            }
        });
    }

    fn apply_staged_update(&mut self, ctx: &egui::Context) {
        if self.busy.contains("apply_update") {
            return;
        }
        self.busy.insert("apply_update".to_string());
        match self.scanner.updater.prepare_apply(false) {
            Ok(launch) => {
                if let Ok(mut guard) = self.pending_update.lock() {
                    *guard = Some(launch);
                }
                self.confirm_update = false;
                self.shutdown_and_exit(ctx);
            }
            Err(err) => {
                self.busy.remove("apply_update");
                self.confirm_update = false;
                self.set_notice(StatusTone::Danger, err);
            }
        }
    }

    fn run_action(&mut self, key: &'static str) {
        self.run_bg_action(key, true, move |scanner| match key {
            "web" => {
                scanner.open_vietsage();
                None
            }
            "reader" => {
                let st = &scanner.headless_engine.state;
                if st.has_valid_reader_state(READER_STATE_FRESHNESS_S) {
                    Some((
                        StatusTone::Success,
                        "Đầu đọc HN-212 vừa đọc thẻ thành công.".to_string(),
                    ))
                } else if st.get().online {
                    Some((
                        StatusTone::Success,
                        "Đã kết nối HN212 Plugin. Hãy quét thử trên VietSage để kiểm tra."
                            .to_string(),
                    ))
                } else {
                    scanner.ensure_hn212_plugin();
                    Some((
                        StatusTone::Danger,
                        "Chưa kết nối HN212 Plugin. Kiểm tra cài đặt plugin và cáp USB."
                            .to_string(),
                    ))
                }
            }
            "pair" => match scanner.device_connect_flow() {
                Ok(url) => match spawn_web_portal_process(Some(&url)) {
                    Ok(_) => None,
                    Err(_) => match open::that(&url) {
                        Ok(()) => None,
                        Err(_) => Some((
                            StatusTone::Danger,
                            "Chưa mở được cửa sổ ghép trạm. Vui lòng thử lại."
                                .to_string(),
                        )),
                    },
                },
                Err(error) => Some((StatusTone::Danger, error)),
            },
            "reconnect" => {
                let (val, status) = scanner.disconnect_workstation();
                if status.is_server_error() {
                    let message = val
                        .get("error")
                        .and_then(Value::as_str)
                        .filter(|message| !message.trim().is_empty())
                        .unwrap_or("Không thể ngắt kết nối trạm cũ. Vui lòng thử lại.");
                    return Some((StatusTone::Danger, message.to_owned()));
                }
                match scanner.device_connect_flow() {
                    Ok(url) => match spawn_web_portal_process(Some(&url)) {
                        Ok(_) => None,
                        Err(_) => match open::that(&url) {
                            Ok(()) => None,
                            Err(_) => Some((
                                StatusTone::Danger,
                                "Chưa mở được cửa sổ ghép trạm. Vui lòng thử lại."
                                    .to_string(),
                            )),
                        },
                    },
                    Err(error) => Some((StatusTone::Danger, error)),
                }
            }
            "disconnect" => {
                let (val, status) = scanner.disconnect_workstation();
                if status.is_server_error() {
                    let message = val
                        .get("error")
                        .and_then(Value::as_str)
                        .filter(|message| !message.trim().is_empty())
                        .unwrap_or("Không thể ngắt kết nối trạm. Vui lòng thử lại.");
                    return Some((StatusTone::Danger, message.to_owned()));
                }
                let pending = val
                    .get("pendingRevocation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if pending {
                    Some((
                        StatusTone::Warning,
                        "Đã ngắt kết nối trạm cục bộ. Sẽ gửi lệnh hủy ủy quyền khi có mạng."
                            .to_string(),
                    ))
                } else {
                    None
                }
            }
            _ => None,
        });
    }

    fn toggle_startup(&mut self) {
        if self.hide_startup_toggle {
            return;
        }
        match toggle_windows_startup() {
            Ok((enabled, _msg)) => {
                self.startup_enabled = enabled;
                self.clear_notice();
                if let Some(ref tray) = *self.tray.borrow()
                    && let Some(ref item) = tray.item_startup
                {
                    item.set_checked(enabled);
                }
                self.sync_tray_menu();
            }
            Err(msg) => {
                self.set_notice(StatusTone::Danger, msg);
            }
        }
    }

    fn show_window(&mut self, ctx: &egui::Context, tab: Option<StationTab>) {
        self.applied_initial_hide = true;
        self.refresh_scanner_status();
        if let Some(t) = tab
            && ((t == StationTab::Scanner && self.can_use_scanner)
                || (t == StationTab::Camera && self.can_use_camera)
                || t == StationTab::Account)
        {
            self.active_tab = t;
        }
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        self.applied_border_color = false;
    }

    fn shutdown_and_exit(&mut self, ctx: &egui::Context) {
        self.exiting = true;
        self.camera_stop.store(true, Ordering::Release);
        self.camera_panel().shutdown();
        self.scanner.stop();
        *self.tray.borrow_mut() = None;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        loop {
            match self.action_rx.try_recv() {
                Ok(ActionResult::Notice(tone, msg)) => {
                    self.set_notice(tone, msg);
                }
                Ok(ActionResult::Finished(key)) => {
                    self.busy.remove(&key);
                    self.refresh_scanner_status();
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        if let Some(set_at) = self.notice_set_at {
            let expired = match self.notice_tone {
                StatusTone::Success | StatusTone::Neutral => {
                    set_at.elapsed() >= Duration::from_millis(3500)
                }
                StatusTone::Warning if !self.pending_connect => {
                    set_at.elapsed() >= Duration::from_secs(5)
                }
                _ => false,
            };
            if expired {
                self.clear_notice();
            }
        }

        if self.wake_handle.take_needs_visible_sync() {
            self.show_window(ctx, None);
        }

        while let Ok(UiCommand::Show(tab)) = self.ui_cmd_rx.try_recv() {
            self.show_window(ctx, tab);
        }

        while let Ok(ev) = self.tray_ev_rx.try_recv() {
            if matches!(
                ev,
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    ..
                } | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                self.show_window(ctx, None);
            }
        }

        let mut clicked_menu_ids = Vec::new();
        while let Ok(ev) = self.menu_ev_rx.try_recv() {
            clicked_menu_ids.push(ev.id);
        }
        let tray_ids = self.tray.borrow().as_ref().map(|t| t.ids.clone());
        if let Some(ids) = tray_ids {
            for id in clicked_menu_ids {
                if id == ids.id_open {
                    self.show_window(ctx, None);
                } else if id == ids.id_open_portal {
                    self.open_vietsage_portal();
                } else if ids.id_tab_scanner.as_ref() == Some(&id) {
                    self.show_window(ctx, Some(StationTab::Scanner));
                } else if ids.id_tab_camera.as_ref() == Some(&id) {
                    self.show_window(ctx, Some(StationTab::Camera));
                } else if id == ids.id_tab_account {
                    self.show_window(ctx, Some(StationTab::Account));
                } else if ids.id_check_hn212.as_ref() == Some(&id) && self.can_use_scanner {
                    self.run_action("reader");
                } else if ids.id_startup.as_ref() == Some(&id) {
                    self.toggle_startup();
                } else if ids.id_disconnect.as_ref() == Some(&id) && self.paired {
                    self.show_window(ctx, None);
                    self.confirm_disconnect = self.paired;
                } else if ids.id_check_update.as_ref() == Some(&id) && self.update_snapshot.enabled
                {
                    if self.update_snapshot.phase == UpdatePhase::ReadyToInstall {
                        self.confirm_update = true;
                        self.show_window(ctx, None);
                    } else {
                        self.run_check_updates();
                    }
                } else if id == ids.id_exit {
                    self.shutdown_and_exit(ctx);
                    break;
                }
            }
        }

        let poll_interval = if matches!(
            self.update_snapshot.phase,
            UpdatePhase::Checking | UpdatePhase::Downloading
        ) {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(1500)
        };
        if self.last_status_poll.elapsed() >= poll_interval {
            self.refresh_scanner_status();
        }

        // Sync latest in-memory scanned CCCD card promptly (every frame check is cheap lock)
        let latest_card = self.scanner.headless_engine.state.get().last_card;
        let card_changed = match (&self.last_scanned_card, &latest_card) {
            (Some(a), Some(b)) => a.sequence != b.sequence,
            (None, None) => false,
            _ => true,
        };
        if card_changed {
            self.last_scanned_card = latest_card;
            if let Some(ref card) = self.last_scanned_card {
                if self.card_photo_sequence != card.sequence {
                    self.card_photo_sequence = card.sequence;
                    self.card_photo_texture = card.photo_jpeg.as_deref().and_then(|bytes| {
                        let img = image::load_from_memory(bytes).ok()?.to_rgba8();
                        let (w, h) = img.dimensions();
                        let color_img =
                            ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
                        Some(ctx.load_texture(
                            "cccd_card_portrait",
                            color_img,
                            TextureOptions::LINEAR,
                        ))
                    });
                }
            } else {
                self.card_photo_texture = None;
                self.card_photo_sequence = 0;
            }
        }
    }

    fn show_header(&mut self, ctx: &egui::Context) {
        let live_cams = self.camera_panel().live_camera_count();

        let header_resp = egui::TopBottomPanel::top("station_header")
            .exact_height(68.0)
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgba_unmultiplied(0xFF, 0xFD, 0xF7, 234))
                    .stroke(Stroke::NONE)
                    .inner_margin(Margin::symmetric(20.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    paint_brand_logo(ui, self.brand_logo.as_ref(), 34.0);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(rt_bold("VietSage", 19.5, GREEN_INK));
                        ui.label(rt_regular(format!("Trạm lễ tân · v{APP_VERSION}"), 13.5, MUTED));
                    });
                    if self.local_dev {
                        ui.add_space(10.0);
                        status_pill(ui, StatusTone::Warning, "LOCAL DEV");
                    }

                    ui.add_space(14.0);

                    egui::Frame::none()
                        .fill(SURFACE_SUBTLE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(20.0))
                        .inner_margin(Margin::same(3.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;
                                if !self.can_use_scanner
                                    && !self.can_use_camera
                                    && segmented_item(
                                        ui,
                                        "Máy trạm",
                                        self.active_tab != StationTab::Account,
                                        true,
                                        108.0,
                                        32.0,
                                        self.paired.then_some(StatusTone::Success),
                                    )
                                    .clicked()
                                {
                                    self.active_tab = StationTab::Scanner;
                                }

                                if self.can_use_scanner
                                    && segmented_item(
                                        ui,
                                        "Máy quét CCCD",
                                        self.active_tab == StationTab::Scanner,
                                        true,
                                        136.0,
                                        32.0,
                                        None,
                                    )
                                    .clicked()
                                {
                                    self.active_tab = StationTab::Scanner;
                                }

                                if self.can_use_camera {
                                    let cam_label = if live_cams > 0 {
                                        format!("Camera ({live_cams})")
                                    } else {
                                        "Camera".to_string()
                                    };
                                    let cam_indicator =
                                        (live_cams > 0).then_some(StatusTone::Success);
                                    if segmented_item(
                                        ui,
                                        &cam_label,
                                        self.active_tab == StationTab::Camera,
                                        true,
                                        116.0,
                                        32.0,
                                        cam_indicator,
                                    )
                                    .clicked()
                                    {
                                        self.active_tab = StationTab::Camera;
                                    }
                                }

                                let account_indicator =
                                    self.web_has_saved.then_some(StatusTone::Success);
                                if segmented_item(
                                    ui,
                                    "Tài khoản",
                                    self.active_tab == StationTab::Account,
                                    true,
                                    108.0,
                                    32.0,
                                    account_indicator,
                                )
                                .clicked()
                                {
                                    self.sync_saved_web_account();
                                    self.active_tab = StationTab::Account;
                                }
                            });
                        });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if action_button(
                            ui,
                            "Mở VietSage",
                            ButtonVariant::Primary,
                            true,
                            Some(124.0),
                            32.0,
                        )
                        .clicked()
                        {
                            self.open_vietsage_portal();
                        }
                        if self.update_snapshot.enabled {
                            match self.update_snapshot.phase {
                                UpdatePhase::ReadyToInstall => {
                                    let ver = self
                                        .update_snapshot
                                        .available_version
                                        .as_deref()
                                        .unwrap_or("");
                                    let label = if ver.is_empty() {
                                        "Cập nhật mới".to_string()
                                    } else {
                                        format!("Cập nhật v{ver}")
                                    };
                                    if action_button(
                                        ui,
                                        &label,
                                        ButtonVariant::Gold,
                                        !self.busy.contains("apply_update"),
                                        Some(150.0),
                                        32.0,
                                    )
                                    .clicked()
                                    {
                                        self.confirm_update = true;
                                    }
                                }
                                UpdatePhase::Downloading => {
                                    let ver = self
                                        .update_snapshot
                                        .available_version
                                        .as_deref()
                                        .unwrap_or("");
                                    let pct = (self.update_snapshot.downloaded_bytes * 100)
                                        .checked_div(self.update_snapshot.total_bytes)
                                        .map_or_else(String::new, |p| format!(" ({}%)", p.min(100)));
                                    status_pill(
                                        ui,
                                        StatusTone::Warning,
                                        &format!("Đang tải v{ver}{pct}"),
                                    );
                                }
                                UpdatePhase::Checking => {
                                    status_pill(ui, StatusTone::Neutral, "Đang kiểm tra…");
                                }
                                _ => {}
                            }
                        }
                    });
                });
            });

        let header_rect = header_resp.response.rect;
        ctx.layer_painter(header_resp.response.layer_id)
            .line_segment(
                [header_rect.left_bottom(), header_rect.right_bottom()],
                Stroke::new(1.0_f32, BORDER),
            );
    }

    fn sync_saved_web_account(&mut self) {
        if let Ok(Some(creds)) = load_web_account() {
            self.web_email = creds.email;
            self.web_password = creds.password;
            self.web_has_saved = true;
        }
    }

    fn open_vietsage_portal(&mut self) {
        if focus_existing_web_portal(None) {
            self.set_notice(
                StatusTone::Success,
                "Đã mở lại cửa sổ VietSage đang chạy.",
            );
            return;
        }
        if let Some(child) = self.web_portal_child.as_mut() {
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(_)) | Err(_) => {
                    self.web_portal_child = None;
                    self.sync_saved_web_account();
                }
            }
        }

        match spawn_web_portal_process(None) {
            Ok(Some(child)) => {
                self.web_portal_child = Some(child);
                self.set_notice(StatusTone::Success, "Đang mở VietSage…");
            }
            Ok(None) => {
                self.set_notice(
                    StatusTone::Success,
                    "Đã mở lại cửa sổ VietSage đang chạy.",
                );
            }
            Err(err) => {
                self.set_notice(
                    StatusTone::Danger,
                    format!("Không thể mở cửa sổ VietSage: {err}"),
                );
            }
        }
    }

    fn show_account_tab(&mut self, ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        let card_w = avail_w.clamp(380.0, 560.0);
        let side_pad = ((avail_w - card_w) * 0.5).max(0.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if side_pad > 0.0 {
                        ui.add_space(side_pad);
                    }
                    card_frame(24.0).show(ui, |ui| {
                        let inner_w = (card_w - 48.0).max(300.0);
                        ui.set_width(inner_w);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 12.0;

                            ui.horizontal(|ui| {
                                section_accent_bar(ui);
                                ui.add_space(8.0);
                                ui.label(rt_bold("Tài khoản VietSage", 17.0, GREEN_INK));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if self.web_has_saved {
                                        status_pill(ui, StatusTone::Success, "Đã lưu");
                                    } else {
                                        status_pill(ui, StatusTone::Neutral, "Chưa lưu");
                                    }
                                });
                            });

                            ui.label(rt_regular(
                                "Tự động đăng nhập khi mở VietSage.",
                                13.5,
                                MUTED,
                            ));

                            hairline_divider(ui);

                            ui.label(rt_semibold("Email / Tài khoản", 13.5, INK));
                            ui.add_sized(
                                [inner_w, 36.0],
                                egui::TextEdit::singleline(&mut self.web_email)
                                    .hint_text("VD: letan@khachsan.vn")
                                    .margin(Margin::symmetric(10.0, 8.0)),
                            );

                            ui.horizontal(|ui| {
                                ui.label(rt_semibold("Mật khẩu", 13.5, INK));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let toggle_text = if self.web_show_password {
                                        "Ẩn mật khẩu"
                                    } else {
                                        "Hiện mật khẩu"
                                    };
                                    if ui
                                        .small_button(rt_regular(toggle_text, 12.5, GREEN_INK))
                                        .clicked()
                                    {
                                        self.web_show_password = !self.web_show_password;
                                    }
                                });
                            });
                            ui.add_sized(
                                [inner_w, 36.0],
                                egui::TextEdit::singleline(&mut self.web_password)
                                    .password(!self.web_show_password)
                                    .hint_text("Nhập mật khẩu đăng nhập VietSage")
                                    .margin(Margin::symmetric(10.0, 8.0)),
                            );

                            if !self.notice.is_empty()
                                && notice_banner(ui, self.notice_tone, &self.notice, true)
                            {
                                self.clear_notice();
                            }

                            ui.add_space(4.0);
                            if action_button(
                                ui,
                                "Lưu tài khoản",
                                ButtonVariant::Primary,
                                true,
                                Some(inner_w),
                                40.0,
                            )
                            .clicked()
                            {
                                let creds = WebAccountCredentials {
                                    email: self.web_email.clone(),
                                    password: self.web_password.clone(),
                                };
                                match save_web_account(&creds) {
                                    Ok(()) => {
                                        self.web_email = creds.email.trim().to_string();
                                        self.web_has_saved = true;
                                        self.set_notice(
                                            StatusTone::Success,
                                            "Đã lưu tài khoản thành công.",
                                        );
                                    }
                                    Err(msg) => {
                                        self.set_notice(StatusTone::Danger, msg);
                                    }
                                }
                            }
                        });
                    });
                });
                ui.add_space(16.0);
            });
    }

    fn show_connection_gate(&mut self, ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        let avail_h = ui.available_height();
        let card_w = avail_w.clamp(340.0, 450.0);
        let top_pad = ((avail_h - 160.0) * 0.42).max(20.0);
        let side_pad = ((avail_w - card_w) * 0.5).max(0.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(top_pad);
                ui.horizontal(|ui| {
                    if side_pad > 0.0 {
                        ui.add_space(side_pad);
                    }
                    card_frame(24.0).show(ui, |ui| {
                        let inner_w = (card_w - 48.0).max(260.0);
                        ui.set_width(inner_w);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 10.0;
                            ui.horizontal(|ui| {
                                section_accent_bar(ui);
                                ui.add_space(6.0);
                                ui.label(rt_bold(&self.station_status_label, 20.5, INK));
                                if let Some(ref host) = self.station_host {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(rt_regular(host, 13.5, SUBTLE));
                                    });
                                }
                            });

                            hairline_divider(ui);

                            if self.pending_connect {
                                ui.label(rt_regular(
                                    "Xác nhận khách sạn trên trang ghép trạm.",
                                    15.0,
                                    MUTED,
                                ));
                            }

                            if !self.notice.is_empty()
                                && notice_banner(ui, self.notice_tone, &self.notice, true)
                            {
                                self.clear_notice();
                                self.scanner.clear_ui_errors();
                            }

                            if self.needs_disconnect {
                                ui.add(
                                    egui::Label::new(rt_regular(
                                        "Cần thu hồi quyền của trạm cũ trước khi ghép lại.",
                                        15.0,
                                        MUTED,
                                    ))
                                    .wrap(),
                                );
                                self.show_disconnect_button(ui, inner_w, 40.0);
                                return;
                            }

                            let reader_state = self.scanner.headless_engine.state.get();
                            let reader_detected = reader_state.online
                                || self
                                    .scanner
                                    .headless_engine
                                    .state
                                    .has_valid_reader_state(READER_STATE_FRESHNESS_S);
                            let camera_count = self.camera_panel().total_camera_count();
                            let has_detected_device = reader_detected || camera_count > 0;

                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                ui.horizontal(|ui| {
                                    ui.label(rt_regular("Đầu đọc CCCD HN-212", 14.0, MUTED));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        status_pill(
                                            ui,
                                            if reader_detected {
                                                StatusTone::Success
                                            } else {
                                                StatusTone::Neutral
                                            },
                                            if reader_detected {
                                                "Đã phát hiện"
                                            } else {
                                                "Chưa phát hiện"
                                            },
                                        );
                                    });
                                });
                                ui.horizontal(|ui| {
                                    ui.label(rt_regular("Camera", 14.0, MUTED));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        status_pill(
                                            ui,
                                            if camera_count > 0 {
                                                StatusTone::Success
                                            } else {
                                                StatusTone::Neutral
                                            },
                                            if camera_count > 0 {
                                                "Đã cấu hình"
                                            } else {
                                                "Chưa có"
                                            },
                                        );
                                    });
                                });
                            });

                            if !has_detected_device {
                                notice_banner(
                                    ui,
                                    StatusTone::Neutral,
                                    "Chưa phát hiện đầu đọc hoặc Camera. Bạn vẫn có thể ghép trạm trước, khi cắm thiết bị sau app sẽ tự nhận diện.",
                                    false,
                                );
                            }

                            let busy = self.busy.contains("pair");
                            let label = if busy {
                                "Đang mở cửa sổ ghép trạm…"
                            } else if self.pending_connect {
                                "Mở lại trang ghép trạm"
                            } else {
                                "Ghép trạm với khách sạn"
                            };
                            if action_button(
                                ui,
                                label,
                                ButtonVariant::Primary,
                                !busy && !self.pending_revocation,
                                Some(inner_w),
                                40.0,
                            )
                            .clicked()
                            {
                                self.run_action("pair");
                            }

                            if !has_detected_device
                                && action_button_with_icon(
                                    ui,
                                    "Kiểm tra lại thiết bị",
                                    ButtonVariant::Secondary,
                                    !self.busy.contains("reader"),
                                    Some(inner_w),
                                    36.0,
                                    Some(ButtonIcon::Refresh),
                                )
                                .clicked()
                            {
                                self.run_action("reader");
                            }
                        });
                    });
                });
            });
    }

    fn show_no_features_panel(&mut self, ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        let avail_h = ui.available_height();
        let card_w = avail_w.clamp(360.0, 500.0);
        let side_pad = ((avail_w - card_w) * 0.5).max(0.0);
        let top_pad = ((avail_h - 260.0) * 0.42).max(24.0);

        ui.add_space(top_pad);
        ui.horizontal(|ui| {
            if side_pad > 0.0 {
                ui.add_space(side_pad);
            }
            card_frame(24.0).show(ui, |ui| {
                let inner_w = (card_w - 48.0).max(280.0);
                ui.set_width(inner_w);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 12.0;
                    ui.horizontal(|ui| {
                        section_accent_bar(ui);
                        ui.add_space(6.0);
                        let title = if self.station_online {
                            "Chưa bật tính năng trạm"
                        } else {
                            &self.station_status_label
                        };
                        ui.label(rt_semibold(title, 19.0, INK));
                    });
                    if let Some(ref hotel_name) = self.hotel_name {
                        ui.label(rt_regular(hotel_name, 15.0, MUTED));
                    }
                    if self.station_online {
                        ui.add(
                            egui::Label::new(rt_regular(
                                "Bật Máy quét CCCD hoặc Camera cho khách sạn trên VietSage.",
                                15.0,
                                MUTED,
                            ))
                            .wrap(),
                        );
                    }
                    if !self.notice.is_empty()
                        && notice_banner(ui, self.notice_tone, &self.notice, true)
                    {
                        self.clear_notice();
                        self.scanner.clear_ui_errors();
                    }
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if action_button(
                            ui,
                            "Mở VietSage",
                            ButtonVariant::Primary,
                            true,
                            Some(124.0),
                            38.0,
                        )
                        .clicked()
                        {
                            self.open_vietsage_portal();
                        }
                        self.show_reconnect_button(ui, 120.0, 38.0);
                        self.show_disconnect_button(ui, 128.0, 38.0);
                    });
                });
            });
        });
    }

    fn show_camera_connection_bar(&mut self, ui: &mut egui::Ui) {
        card_frame(14.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(rt_semibold("Trạm VietSage", 16.0, INK));
                if let Some(ref name) = self.hotel_name {
                    ui.add(egui::Label::new(rt_regular(name, 15.0, MUTED)).truncate());
                }
                status_pill(ui, self.station_tone, &self.station_status_label);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    self.show_disconnect_button(ui, 128.0, 34.0);
                    self.show_reconnect_button(ui, 118.0, 34.0);
                });
            });
        });
        ui.add_space(10.0);
    }

    fn show_reconnect_button(&mut self, ui: &mut egui::Ui, width: f32, height: f32) {
        let busy = self.busy.contains("reconnect") || self.busy.contains("disconnect") || self.busy.contains("pair");
        let label = if self.busy.contains("reconnect") {
            "Đang kết nối lại…"
        } else {
            "Kết nối lại"
        };
        if action_button_with_icon(
            ui,
            label,
            ButtonVariant::Secondary,
            (self.paired || self.needs_disconnect) && !self.pending_revocation && !busy,
            Some(width),
            height,
            Some(ButtonIcon::Refresh),
        )
        .clicked()
        {
            self.run_action("reconnect");
        }
    }

    fn show_disconnect_button(&mut self, ui: &mut egui::Ui, width: f32, height: f32) {
        let label = if self.needs_disconnect {
            "Ngắt kết nối trạm cũ"
        } else {
            "Ngắt kết nối"
        };
        if action_button(
            ui,
            label,
            ButtonVariant::DangerSoft,
            (self.paired || self.needs_disconnect)
                && !self.pending_revocation
                && !self.busy.contains("disconnect"),
            Some(width),
            height,
        )
        .clicked()
        {
            self.confirm_disconnect = true;
        }
    }

    fn show_scanner_tab(&mut self, ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        let avail_h = ui.available_height();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;

                let gap = 16.0;
                let content_w = avail_w.clamp(740.0, 1120.0);
                let side_pad = ((avail_w - content_w) * 0.5).max(0.0);
                let col_w = ((content_w - gap) * 0.5).floor().max(360.0);
                let right_w = (content_w - gap - col_w).max(360.0);
                let col_h = (avail_h - 32.0).clamp(430.0, 500.0);
                let top_pad = ((avail_h - col_h) * 0.5).max(8.0);

                ui.add_space(top_pad);

                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    if side_pad > 0.0 {
                        ui.add_space(side_pad);
                    }

                    let mut left_actual_h = col_h;

                    // Left column: exact 50% width & base height
                    ui.allocate_ui_with_layout(
                        Vec2::new(col_w, col_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            left_actual_h = self.show_connection_card(ui, col_w, col_h);
                        },
                    );

                    ui.add_space(gap);

                    // Right column: exact 50% width & pixel-exact same total height as Left
                    ui.allocate_ui_with_layout(
                        Vec2::new(right_w, left_actual_h),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            let pref_h = self.show_preferences_card(ui, right_w);
                            ui.add_space(gap);
                            let scanned_h = (left_actual_h - pref_h - gap).max(200.0);
                            self.show_scanned_card_panel(ui, right_w, scanned_h);
                        },
                    );
                });
            });
    }

    fn show_connection_card(&mut self, ui: &mut egui::Ui, card_w: f32, card_h: f32) -> f32 {
        let inner_w = (card_w - 44.0).max(260.0);
        let inner_h = (card_h - 44.0).max(320.0);
        let btn_w = 172.0;
        let info_w = (inner_w - btn_w - 16.0).max(160.0);

        let resp = card_frame(22.0).show(ui, |ui| {
            ui.set_width(inner_w);
            ui.set_min_height(inner_h);
            let card_top = ui.cursor().top();
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;

                // Card header + subtle host context
                ui.horizontal(|ui| {
                    section_accent_bar(ui);
                    ui.add_space(6.0);
                    ui.label(rt_semibold("Trạng thái kết nối", 18.5, INK));
                    if let Some(ref host) = self.station_host {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(rt_regular(host, 14.0, SUBTLE));
                        });
                    }
                });

                ui.add_space(12.0);
                hairline_divider(ui);

                let header_used = (ui.cursor().top() - card_top).max(36.0);
                let rows_total_h = (inner_h - header_used).max(204.0);
                let row_h = ((rows_total_h - 1.0) / 2.0).floor().clamp(104.0, 154.0);
                let row_info_top_pad = ((row_h - 64.0) * 0.5).max(10.0);

                // Row 1: Trạm VietSage
                ui.allocate_ui_with_layout(
                    Vec2::new(inner_w, row_h),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_min_size(Vec2::new(inner_w, row_h));
                        ui.allocate_ui_with_layout(
                            Vec2::new(info_w, row_h),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_min_size(Vec2::new(info_w, row_h));
                                ui.add_space(row_info_top_pad);
                                ui.spacing_mut().item_spacing.y = 6.0;
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    ui.label(rt_semibold("Trạm VietSage", 16.5, INK));
                                    if let Some(ref hname) = self.hotel_name {
                                        ui.label(rt_regular(format!("· {hname}"), 14.5, MUTED));
                                    }
                                });
                                status_pill(ui, self.station_tone, &self.station_status_label);
                            },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                self.show_reconnect_button(ui, btn_w, 34.0);
                                self.show_disconnect_button(ui, btn_w, 34.0);
                            });
                        });
                    },
                );

                hairline_divider(ui);

                // Row 2: Đầu đọc CCCD HN-212
                ui.allocate_ui_with_layout(
                    Vec2::new(inner_w, row_h),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.set_min_size(Vec2::new(inner_w, row_h));
                        ui.allocate_ui_with_layout(
                            Vec2::new(info_w, row_h),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_min_size(Vec2::new(info_w, row_h));
                                ui.add_space(row_info_top_pad);
                                ui.spacing_mut().item_spacing.y = 6.0;
                                ui.label(rt_semibold("Đầu đọc CCCD HN-212", 16.5, INK));
                                status_pill(ui, self.reader_tone, &self.reader_status_label);
                            },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button_with_icon(
                                ui,
                                "Kiểm tra đầu đọc",
                                ButtonVariant::Secondary,
                                !self.busy.contains("reader"),
                                Some(btn_w),
                                40.0,
                                Some(ButtonIcon::Refresh),
                            )
                            .clicked()
                            {
                                self.run_action("reader");
                            }
                        });
                    },
                );
            });
        });
        resp.response.rect.height()
    }

    fn show_preferences_card(&mut self, ui: &mut egui::Ui, card_w: f32) -> f32 {
        let inner_w = (card_w - 44.0).max(260.0);

        let resp = card_frame(22.0).show(ui, |ui| {
            ui.set_width(inner_w);
            ui.vertical(|ui| {
                // Header + primary quick-open action button
                ui.horizontal(|ui| {
                    ui.label(rt_semibold("Truy cập VietSage", 18.5, INK));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(
                            ui,
                            "Mở VietSage",
                            ButtonVariant::Primary,
                            true,
                            Some(148.0),
                            38.0,
                        )
                        .clicked()
                        {
                            self.open_vietsage_portal();
                        }
                    });
                });

                if !self.hide_startup_toggle || self.update_snapshot.enabled {
                    ui.add_space(12.0);
                    hairline_divider(ui);
                }

                if !self.hide_startup_toggle {
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(rt_regular("Khởi động cùng Windows", 15.5, MUTED));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if toggle_switch(ui, self.startup_enabled, true).clicked() {
                                self.toggle_startup();
                            }
                        });
                    });
                }

                if self.update_snapshot.enabled {
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(rt_regular(format!("Phiên bản v{APP_VERSION}"), 15.5, MUTED));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.update_snapshot.phase == UpdatePhase::ReadyToInstall {
                                let ver = self
                                    .update_snapshot
                                    .available_version
                                    .as_deref()
                                    .unwrap_or("");
                                if action_button(
                                    ui,
                                    &format!("Cập nhật v{ver}"),
                                    ButtonVariant::Gold,
                                    !self.busy.contains("apply_update"),
                                    Some(156.0),
                                    32.0,
                                )
                                .clicked()
                                {
                                    self.confirm_update = true;
                                }
                            } else {
                                let checking = self.busy.contains("check_updates")
                                    || matches!(
                                        self.update_snapshot.phase,
                                        UpdatePhase::Checking | UpdatePhase::Downloading
                                    );
                                let btn_label = if checking {
                                    "Đang kiểm tra…"
                                } else {
                                    "Kiểm tra bản mới"
                                };
                                if action_button(
                                    ui,
                                    btn_label,
                                    ButtonVariant::Secondary,
                                    !checking,
                                    Some(156.0),
                                    32.0,
                                )
                                .clicked()
                                {
                                    self.run_check_updates();
                                }
                            }
                        });
                    });
                }
            });
        });
        resp.response.rect.height()
    }

    fn show_scanned_card_panel(&mut self, ui: &mut egui::Ui, card_w: f32, card_h: f32) {
        let inner_w = (card_w - 44.0).max(260.0);
        let inner_h = (card_h - 44.0).max(196.0);
        let card = self.last_scanned_card.clone();
        let mut clear_requested = false;

        card_frame(22.0).show(ui, |ui| {
            ui.set_width(inner_w);
            ui.set_min_height(inner_h);
            let card_top = ui.cursor().top();
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                // Header: Title + status pill + Clear button
                ui.horizontal(|ui| {
                    ui.label(rt_semibold("Thông tin quét CCCD", 18.5, INK));
                    ui.add_space(8.0);
                    if let Some(ref c) = card {
                        let pill_text = if c.scanned_at_label.is_empty() {
                            "Đã quét".to_string()
                        } else {
                            format!("Đã quét · {}", c.scanned_at_label)
                        };
                        status_pill(ui, StatusTone::Success, &pill_text);
                    } else {
                        status_pill_with_icon(
                            ui,
                            StatusTone::Warning,
                            "Chờ quét thẻ",
                            Some(ButtonIcon::Clock),
                        );
                    }

                    if card.is_some() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button(
                                ui,
                                "Xóa",
                                ButtonVariant::Secondary,
                                true,
                                Some(70.0),
                                30.0,
                            )
                            .clicked()
                            {
                                clear_requested = true;
                            }
                        });
                    }
                });

                ui.add_space(12.0);
                hairline_divider(ui);

                let header_used = (ui.cursor().top() - card_top).max(38.0);
                let body_h = (inner_h - header_used).max(130.0);

                let Some(ref c) = card else {
                    let empty_h_id = ui.id().with("scanned_empty_h");
                    let prev_empty_h = ui
                        .ctx()
                        .data(|d| d.get_temp::<f32>(empty_h_id))
                        .unwrap_or(148.0);
                    let empty_top_pad = ((body_h - prev_empty_h) * 0.5).max(10.0);
                    ui.add_space(empty_top_pad);

                    let box_resp = egui::Frame::none()
                        .fill(SURFACE_SUBTLE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(12.0))
                        .inner_margin(Margin::symmetric(20.0, 22.0))
                        .show(ui, |ui| {
                            ui.set_width((inner_w - 40.0).max(180.0));
                            ui.vertical_centered(|ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                paint_cccd_empty_illustration(ui);
                                ui.add_space(4.0);
                                ui.label(rt_semibold("Chưa có dữ liệu quét", 17.5, INK));
                                ui.label(rt_regular(
                                    "Đặt thẻ CCCD lên đầu đọc HN-212 để tự điền thông tin.",
                                    14.5,
                                    MUTED,
                                ));
                            });
                        });
                    ui.ctx()
                        .data_mut(|d| d.insert_temp(empty_h_id, box_resp.response.rect.height()));
                    return;
                };

                // Vertically centered portrait + metadata readout inside the remaining card height
                let photo_w = 84.0;
                let photo_h = 108.0;
                let info_gap = 18.0;
                let info_w = (inner_w - photo_w - info_gap).max(220.0);

                let body_h_id = ui.id().with("scanned_body_h");
                let prev_body_h = ui
                    .ctx()
                    .data(|d| d.get_temp::<f32>(body_h_id))
                    .unwrap_or(photo_h);
                let body_top_pad = ((body_h - prev_body_h) * 0.5).max(14.0);
                ui.add_space(body_top_pad);

                let content_resp = ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;

                    // Portrait thumbnail
                    let (photo_rect, _) =
                        ui.allocate_exact_size(Vec2::new(photo_w, photo_h), egui::Sense::hover());
                    let painter = ui.painter();
                    painter.rect(
                        photo_rect,
                        Rounding::same(10.0),
                        SURFACE_SUBTLE,
                        Stroke::new(1.0_f32, BORDER),
                    );
                    if let Some(ref tex) = self.card_photo_texture {
                        painter.image(
                            tex.id(),
                            photo_rect.shrink(1.5),
                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                            Color32::WHITE,
                        );
                    } else {
                        let center = photo_rect.center();
                        let icon_col = Color32::from_rgb(0xC9, 0xB8, 0x92);
                        painter.circle_filled(Pos2::new(center.x, center.y - 14.0), 13.0, icon_col);
                        painter.rect_filled(
                            Rect::from_center_size(
                                Pos2::new(center.x, center.y + 16.0),
                                Vec2::new(40.0, 22.0),
                            ),
                            Rounding {
                                nw: 12.0,
                                ne: 12.0,
                                sw: 3.0,
                                se: 3.0,
                            },
                            icon_col,
                        );
                    }

                    ui.add_space(info_gap);

                    // Right side: all fields aligned alongside the portrait
                    ui.allocate_ui_with_layout(
                        Vec2::new(info_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_min_width(info_w);
                            ui.set_max_width(info_w);

                            // Row 1: Họ và tên | Số CCCD on the same row
                            let row1_gap = 12.0;
                            let name_w = ((info_w - row1_gap) * 0.56).floor().max(120.0);
                            let id_w = (info_w - row1_gap - name_w).max(100.0);
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                paint_card_field_sized(
                                    ui,
                                    name_w,
                                    "Họ và tên",
                                    &c.person_name,
                                    18.0,
                                    INK,
                                    true,
                                );
                                ui.add_space(row1_gap);
                                paint_card_field_sized(
                                    ui,
                                    id_w,
                                    "Số CCCD",
                                    &c.id_code,
                                    17.5,
                                    GREEN_INK,
                                    false,
                                );
                            });

                            ui.add_space(12.0);
                            hairline_divider(ui);
                            ui.add_space(12.0);

                            // Row 2: Metadata cells evenly spread across the full width
                            let expiry_or_issue = match (
                                c.expiry_date.is_empty(),
                                c.issue_date.is_empty(),
                            ) {
                                (false, _) => ("Hết hạn", c.expiry_date.as_str()),
                                (true, false) => ("Ngày cấp", c.issue_date.as_str()),
                                (true, true) => ("Hết hạn", "—"),
                            };
                            let meta_items: [(&str, &str); 4] = [
                                (
                                    "Ngày sinh",
                                    if c.date_of_birth.is_empty() {
                                        "—"
                                    } else {
                                        c.date_of_birth.as_str()
                                    },
                                ),
                                (
                                    "Giới tính",
                                    if c.gender.is_empty() {
                                        "—"
                                    } else {
                                        c.gender.as_str()
                                    },
                                ),
                                (
                                    "Quốc tịch",
                                    if c.nationality.is_empty() {
                                        "—"
                                    } else {
                                        c.nationality.as_str()
                                    },
                                ),
                                expiry_or_issue,
                            ];

                            let cell_gap = 8.0;
                            let cell_w = ((info_w - cell_gap * 3.0) / 4.0).floor().max(56.0);
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                for (idx, (lbl, val)) in meta_items.iter().enumerate() {
                                    if idx > 0 {
                                        ui.add_space(cell_gap);
                                    }
                                    let col = if *val == "—" { SUBTLE } else { INK };
                                    paint_card_field_sized(ui, cell_w, lbl, val, 15.0, col, false);
                                }
                            });

                            // Row 3: Show residence address or chip verification ONLY when present
                            if !c.residence_place.is_empty() {
                                ui.add_space(12.0);
                                paint_card_field_sized(
                                    ui,
                                    info_w,
                                    "Nơi thường trú",
                                    &c.residence_place,
                                    15.0,
                                    INK,
                                    false,
                                );
                            }
                            if c.chip_authenticated == Some(true) {
                                ui.add_space(8.0);
                                status_pill(ui, StatusTone::Success, "Xác thực chip hợp lệ");
                            }
                        },
                    );
                });
                ui.ctx()
                    .data_mut(|d| d.insert_temp(body_h_id, content_resp.response.rect.height()));
            });
        });

        if clear_requested {
            self.scanner.headless_engine.state.clear_last_card();
            self.last_scanned_card = None;
            self.card_photo_texture = None;
            self.card_photo_sequence = 0;
        }
    }

    fn show_disconnect_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_disconnect {
            return;
        }
        let message = if self.needs_disconnect {
            "VietSage sẽ thu hồi quyền của trạm cũ. Sau đó có thể ghép lại máy này."
        } else {
            "Trạm này sẽ dừng nhận lệnh và đồng bộ với VietSage."
        };
        match confirm_modal(
            ctx,
            "disconnect",
            "Ngắt kết nối trạm",
            message,
            "Ngắt kết nối",
            ButtonVariant::Danger,
            136.0,
        ) {
            Some(true) => {
                self.confirm_disconnect = false;
                self.run_action("disconnect");
            }
            Some(false) => {
                self.confirm_disconnect = false;
            }
            None => {}
        }
    }

    fn show_update_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_update || self.update_snapshot.phase != UpdatePhase::ReadyToInstall {
            return;
        }
        let ver = self
            .update_snapshot
            .available_version
            .clone()
            .unwrap_or_default();
        let body = match self.update_snapshot.notes.as_deref().map(str::trim) {
            Some(notes) if !notes.is_empty() => format!(
                "Phiên bản v{ver} đã tải xong. Ứng dụng sẽ khởi động lại để hoàn tất.\n\n{notes}"
            ),
            _ => format!("Phiên bản v{ver} đã tải xong. Ứng dụng sẽ khởi động lại để hoàn tất."),
        };
        let title = if self.update_snapshot.mandatory {
            format!("Cập nhật bắt buộc v{ver}")
        } else {
            format!("Cập nhật lên v{ver}")
        };
        match confirm_modal(
            ctx,
            "apply_update",
            &title,
            &body,
            "Cập nhật ngay",
            ButtonVariant::Primary,
            148.0,
        ) {
            Some(true) => {
                self.apply_staged_update(ctx);
            }
            Some(false) => {
                self.confirm_update = false;
            }
            None => {}
        }
    }

    fn show_toast_alert(&mut self, ctx: &egui::Context) {
        if self.notice.is_empty()
            || !self.paired
            || (!self.can_use_scanner && !self.can_use_camera)
        {
            return;
        }
        let mut dismissed = false;
        egui::Area::new(egui::Id::new("station_toast"))
            .order(egui::Order::Tooltip)
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-18.0, -18.0))
            .show(ctx, |ui| {
                ui.set_max_width(356.0);
                ui.set_width(340.0);
                if notice_banner(ui, self.notice_tone, &self.notice, true) {
                    dismissed = true;
                }
            });
        if dismissed {
            self.clear_notice();
            self.scanner.clear_ui_errors();
        }
    }
}

impl eframe::App for StationApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.wake_handle.has_hwnd() {
            self.wake_handle.bind(ctx, self.local_dev);
        }

        if self.is_silent_start && !self.applied_initial_hide {
            self.applied_initial_hide = true;
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        if !self.applied_border_color {
            self.applied_border_color = apply_botanical_window_chrome(self.local_dev);
        }

        // Hide to tray on X button instead of quitting (keeps CCCD scanner + cameras alive)
        if ctx.input(|i| i.viewport().close_requested())
            && !self.exiting
            && self.tray.borrow().is_some()
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        self.poll_events(ctx);
        paint_botanical_background(ctx, self.bg_texture.as_ref());
        self.show_header(ctx);

        // Main workspace
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(Margin::symmetric(16.0, 14.0)),
            )
            .show(ctx, |ui| {
                if self.active_tab == StationTab::Account {
                    self.show_account_tab(ui);
                } else if !self.paired {
                    self.show_connection_gate(ui);
                } else if !self.can_use_scanner && !self.can_use_camera {
                    self.show_no_features_panel(ui);
                } else {
                    match self.active_tab {
                        StationTab::Scanner => self.show_scanner_tab(ui),
                        StationTab::Camera => {
                            self.show_camera_connection_bar(ui);
                            self.camera_panel().show(ctx, ui);
                        }
                        StationTab::Account => self.show_account_tab(ui),
                    }
                }
            });

        self.show_toast_alert(ctx);
        self.show_disconnect_modal(ctx);
        self.show_update_modal(ctx);

        // Repaint cadence: ~30 FPS while camera streaming, ~8 FPS otherwise for snappy tray events
        if self.camera_panel().has_active_streams() {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.camera_stop.store(true, Ordering::Release);
        self.camera_panel().shutdown();
        self.scanner.stop();
    }
}

fn paint_card_field_sized(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    value: &str,
    value_size: f32,
    value_color: Color32,
    bold: bool,
) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 0.0),
        Layout::top_down(Align::Min),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.spacing_mut().item_spacing.y = 3.0;
            ui.label(rt_regular(label, 14.0, SUBTLE));
            let text = if bold {
                rt_bold(value, value_size, value_color)
            } else {
                rt_semibold(value, value_size, value_color)
            };
            ui.add(egui::Label::new(text).wrap());
        },
    );
}

struct TrayMenuBuild {
    menu: Menu,
    ids: TrayMenuIds,
    item_startup: Option<CheckMenuItem>,
}

fn tray_tooltip(state: TrayMenuState) -> &'static str {
    if !state.paired {
        return "VietSage · Trạm lễ tân (Chưa kết nối)";
    }
    match (state.can_scanner, state.can_camera) {
        (true, true) => "VietSage · Trạm lễ tân (CCCD + Camera)",
        (true, false) => "VietSage · Trạm lễ tân (Máy quét CCCD)",
        (false, true) => "VietSage · Trạm lễ tân (Camera)",
        (false, false) => "VietSage · Trạm lễ tân (Đã ghép trạm)",
    }
}

fn build_tray_menu(state: TrayMenuState) -> TrayMenuBuild {
    let menu = Menu::new();
    let item_header = MenuItem::new(
        format!("VietSage Trạm lễ tân v{APP_VERSION}"),
        false,
        None,
    );
    let item_open = MenuItem::new("Mở VietSage Trạm lễ tân", true, None);
    let id_open = item_open.id().clone();
    let item_open_portal = MenuItem::new("Mở VietSage", true, None);
    let id_open_portal = item_open_portal.id().clone();
    let item_tab_account = MenuItem::new("Tab Tài khoản", true, None);
    let id_tab_account = item_tab_account.id().clone();

    let _ = menu.append(&item_header);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_open);
    let _ = menu.append(&item_open_portal);
    let _ = menu.append(&item_tab_account);

    let mut id_tab_scanner = None;
    let mut id_tab_camera = None;
    let mut id_check_hn212 = None;
    let mut id_startup = None;
    let mut item_startup_out = None;
    let mut id_disconnect = None;
    let mut id_check_update = None;

    if state.paired {
        if state.can_scanner {
            let item = MenuItem::new("Tab Máy quét CCCD", true, None);
            id_tab_scanner = Some(item.id().clone());
            let _ = menu.append(&item);
        }
        if state.can_camera {
            let item = MenuItem::new("Tab Camera", true, None);
            id_tab_camera = Some(item.id().clone());
            let _ = menu.append(&item);
        }
        let _ = menu.append(&PredefinedMenuItem::separator());

        let item = MenuItem::new("Ngắt kết nối trạm", true, None);
        id_disconnect = Some(item.id().clone());
        let _ = menu.append(&item);

        if state.can_scanner {
            let item = MenuItem::new("Kiểm tra kết nối HN-212", true, None);
            id_check_hn212 = Some(item.id().clone());
            let _ = menu.append(&item);
        }
    }

    if !state.hide_startup {
        let startup_item = CheckMenuItem::new("Khởi động cùng Windows", true, state.startup, None);
        id_startup = Some(startup_item.id().clone());
        let _ = menu.append(&startup_item);
        item_startup_out = Some(startup_item);
    }

    if state.updater_enabled {
        let label = if state.update_ready {
            "Cập nhật phiên bản mới"
        } else {
            "Kiểm tra cập nhật"
        };
        let update_item = MenuItem::new(label, true, None);
        id_check_update = Some(update_item.id().clone());
        let _ = menu.append(&update_item);
    }

    let _ = menu.append(&PredefinedMenuItem::separator());
    let exit_label = if state.can_camera {
        "Thoát (Dừng camera & giữ ghép nối)"
    } else {
        "Thoát"
    };
    let item_exit = MenuItem::new(exit_label, true, None);
    let id_exit = item_exit.id().clone();
    let _ = menu.append(&item_exit);

    TrayMenuBuild {
        menu,
        ids: TrayMenuIds {
            id_open,
            id_open_portal,
            id_tab_scanner,
            id_tab_camera,
            id_tab_account,
            id_check_hn212,
            id_startup,
            id_disconnect,
            id_check_update,
            id_exit,
        },
        item_startup: item_startup_out,
    }
}

fn create_tray(
    startup: bool,
    hide_startup: bool,
    updater_enabled: bool,
) -> Result<TrayHandles, String> {
    let state = TrayMenuState {
        can_scanner: false,
        can_camera: false,
        paired: false,
        startup,
        hide_startup,
        updater_enabled,
        update_ready: false,
    };
    let built = build_tray_menu(state);

    let (rgba, w, h) = app_icon_rgba();
    let icon = Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(built.menu))
        .with_tooltip(tray_tooltip(state))
        .with_icon(icon)
        .build()
        .map_err(|e| e.to_string())?;

    Ok(TrayHandles {
        tray,
        state,
        ids: built.ids,
        item_startup: built.item_startup,
    })
}

fn startup_link_path() -> Result<PathBuf, String> {
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Console]::Write([Environment]::GetFolderPath('Startup'))",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err("Không tìm thấy thư mục tự khởi động Windows.".to_string());
    }
    let folder = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if !folder.is_absolute() {
        return Err("Không tìm thấy thư mục tự khởi động Windows.".to_string());
    }
    Ok(folder.join("VietSageScanner.lnk"))
}

pub fn is_startup_enabled() -> bool {
    startup_link_path().map(|p| p.is_file()).unwrap_or(false)
}

fn toggle_windows_startup() -> Result<(bool, String), String> {
    let link = startup_link_path()?;
    if link.is_file() {
        std::fs::remove_file(&link)
            .map_err(|_| "Không thể thay đổi cài đặt khởi động cùng Windows.".to_string())?;
        return Ok((false, "Đã tắt tự khởi động cùng Windows.".to_string()));
    }
    let exe = env::current_exe()
        .map_err(|_| "Không thể thay đổi cài đặt khởi động cùng Windows.".to_string())?;
    let exe_dir = exe
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    if let Some(parent) = link.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "$ErrorActionPreference='Stop'; $shell=New-Object -ComObject WScript.Shell; \
         $link=$shell.CreateShortcut($env:VIETSAGE_SCANNER_STARTUP_LINK); \
         $link.TargetPath=$env:VIETSAGE_SCANNER_STARTUP_EXE; \
         $link.Arguments=$env:VIETSAGE_SCANNER_STARTUP_ARGS; \
         $link.WorkingDirectory=$env:VIETSAGE_SCANNER_STARTUP_DIR; $link.Save()",
    ])
    .env("VIETSAGE_SCANNER_STARTUP_LINK", &link)
    .env("VIETSAGE_SCANNER_STARTUP_EXE", &exe)
    .env("VIETSAGE_SCANNER_STARTUP_ARGS", "--silent")
    .env("VIETSAGE_SCANNER_STARTUP_DIR", &exe_dir)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let status = cmd
        .status()
        .map_err(|_| "Không thể thay đổi cài đặt khởi động cùng Windows.".to_string())?;
    if !status.success() || !link.is_file() {
        return Err("Không thể thay đổi cài đặt khởi động cùng Windows.".to_string());
    }
    Ok((true, "Đã bật tự khởi động cùng Windows.".to_string()))
}

#[cfg(windows)]
fn find_own_window_hwnd(local_dev: bool) -> Option<isize> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumThreadWindows, FindWindowW, GetWindowTextW,
    };

    let title = if local_dev {
        "VietSage · Trạm lễ tân [LOCAL DEV]"
    } else {
        "VietSage · Trạm lễ tân"
    };
    let target_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();

    struct SearchState {
        target_len: usize,
        target_ptr: *const u16,
        found: isize,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` points to `SearchState` owned by `find_own_window_hwnd`.
        let state = unsafe { &mut *(lparam as *mut SearchState) };
        let mut buf = [0_u16; 256];
        // SAFETY: `hwnd` is a valid window handle supplied by `EnumThreadWindows`.
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len > 0 && (len as usize) == state.target_len {
            // SAFETY: `target_ptr` points to a slice of `target_len` UTF-16 code units.
            let expected = unsafe { std::slice::from_raw_parts(state.target_ptr, state.target_len) };
            if buf[..len as usize] == *expected {
                state.found = hwnd as isize;
                return 0;
            }
        }
        1
    }

    let mut state = SearchState {
        target_len: target_title.len().saturating_sub(1),
        target_ptr: target_title.as_ptr(),
        found: 0,
    };
    // SAFETY: `enum_proc` and `state` stay valid for the synchronous `EnumThreadWindows` call.
    unsafe {
        EnumThreadWindows(
            GetCurrentThreadId(),
            Some(enum_proc),
            (&raw mut state) as LPARAM,
        );
    }
    if state.found != 0 {
        return Some(state.found);
    }

    // SAFETY: `target_title` is a valid null-terminated UTF-16 string slice.
    let hwnd = unsafe { FindWindowW(ptr::null(), target_title.as_ptr()) };
    (!hwnd.is_null()).then_some(hwnd as isize)
}

#[cfg(windows)]
fn apply_botanical_window_chrome(local_dev: bool) -> bool {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr;
    use windows_sys::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR,
        DWMWA_USE_IMMERSIVE_DARK_MODE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::FindWindowW;

    let title = if local_dev {
        "VietSage · Trạm lễ tân [LOCAL DEV]"
    } else {
        "VietSage · Trạm lễ tân"
    };
    let wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is a valid null-terminated UTF-16 string slice alive across the call.
    let hwnd = unsafe { FindWindowW(ptr::null(), wide.as_ptr()) };
    if hwnd.is_null() {
        return false;
    }

    // Win32 COLORREF byte order is 0x00BBGGRR.
    let dark_mode: i32 = 1;
    let light_mode: i32 = 0;
    let deep_forest_caption: u32 = 0x0037_4B16; // #164B37 Deep Forest
    let ivory_text: u32 = 0x00EF_F8FA; // #FAF8EF Ivory
    let champagne_border: u32 = 0x005B_A1C9; // #C9A15B Champagne Gold

    // SAFETY: `hwnd` is non-null from `FindWindowW` and each pointer points to an initialized
    // 4-byte stack value matching `size_of::<i32>()` / `size_of::<u32>()`.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&raw const dark_mode).cast::<c_void>(),
            size_of::<i32>() as u32,
        );
        let caption_hr = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR as u32,
            (&raw const deep_forest_caption).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        if caption_hr < 0 {
            // Fall back to light system chrome on older Windows builds lacking caption tinting.
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&raw const light_mode).cast::<c_void>(),
                size_of::<i32>() as u32,
            );
        }
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR as u32,
            (&raw const ivory_text).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR as u32,
            (&raw const champagne_border).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
    true
}

#[cfg(not(windows))]
fn apply_botanical_window_chrome(_local_dev: bool) -> bool {
    true
}
