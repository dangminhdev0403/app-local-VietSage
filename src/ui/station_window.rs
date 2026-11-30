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

use crate::scanner::account_client::{AccountHotelInfo, AccountSettings};
use crate::scanner::hn212_client::{ScannedCardPreview, READER_STATE_FRESHNESS_S};
use crate::scanner::receiver_server::ScannerRuntime;
use crate::scanner::workstation_client::is_local_dev_mode;
use crate::ui::camera_panel::CameraPanel;
use crate::updater::{
    PendingUpdateLaunch, UpdatePhase, UpdateSnapshot, APP_VERSION,
};
use crate::ui::theme::{
    action_button, action_button_with_icon, app_icon_rgba, card_frame, configure_fonts_and_style,
    confirm_modal, create_botanical_bg_texture, hairline_divider, header_mode_pill,
    load_brand_logo_texture, notice_banner, paint_botanical_background, paint_brand_logo,
    paint_cccd_empty_illustration, rt_bold, rt_regular, rt_semibold, section_accent_bar,
    segmented_item, status_pill, status_pill_with_icon, toggle_switch, ButtonIcon, ButtonVariant,
    StatusTone, AMBER_BORDER, AMBER_SOFT, BORDER, GREEN_INK, INK, LIVE_DOT, MUTED, PLACEHOLDER,
    SUBTLE, SURFACE, SURFACE_SUBTLE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StationTab {
    Scanner,
    Camera,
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
    logged_in: bool,
    can_scanner: bool,
    can_camera: bool,
    paired: bool,
    auto_open: bool,
    startup: bool,
    hide_startup: bool,
    updater_enabled: bool,
    update_ready: bool,
}

#[derive(Clone)]
struct TrayMenuIds {
    id_open: MenuId,
    id_tab_scanner: Option<MenuId>,
    id_tab_camera: Option<MenuId>,
    id_connect: Option<MenuId>,
    id_auto_open: Option<MenuId>,
    id_account_connect: Option<MenuId>,
    id_account_logout: Option<MenuId>,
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
    item_auto_open: Option<CheckMenuItem>,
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
    account_email: Option<String>,
    account_role_name: Option<String>,
    hotel_name: Option<String>,
    hotels: Vec<AccountHotelInfo>,
    selected_hotel_id: Option<String>,
    workstation_conflict: Option<(String, Option<String>)>,
    notice: String,
    notice_tone: StatusTone,
    notice_set_at: Option<Instant>,

    local_dev: bool,
    paired: bool,
    pending_connect: bool,
    pending_revocation: bool,
    account_logged_in: bool,
    was_account_logged_in: bool,
    can_use_scanner: bool,
    can_use_camera: bool,
    auto_open_enabled: bool,
    startup_enabled: bool,
    hide_startup_toggle: bool,

    login_email: String,
    login_password: String,
    show_password: bool,
    login_trusted_pc: bool,
    busy: HashSet<String>,
    confirm_disconnect: bool,
    confirm_logout: bool,
    confirm_update: bool,
    exiting: bool,

    last_scanned_card: Option<ScannedCardPreview>,
    card_photo_texture: Option<TextureHandle>,
    card_photo_sequence: u64,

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
        let auto_open_enabled = scanner.account_settings.load().auto_open_on_foreground;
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
            auto_open_enabled,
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
            account_email: None,
            account_role_name: None,
            hotel_name: None,
            hotels: Vec::new(),
            selected_hotel_id: None,
            workstation_conflict: None,
            notice: String::new(),
            notice_tone: StatusTone::Neutral,
            notice_set_at: None,
            local_dev,
            paired: false,
            pending_connect: false,
            pending_revocation: false,
            account_logged_in: false,
            was_account_logged_in: false,
            can_use_scanner: false,
            can_use_camera: false,
            auto_open_enabled,
            startup_enabled,
            hide_startup_toggle,
            login_email: String::new(),
            login_password: String::new(),
            show_password: false,
            login_trusted_pc: true,
            busy: HashSet::new(),
            confirm_disconnect: false,
            confirm_logout: false,
            confirm_update: false,
            exiting: false,
            last_scanned_card: None,
            card_photo_texture: None,
            card_photo_sequence: 0,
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
            if status_str == "online" {
                ("Đã kết nối VietSage", StatusTone::Success)
            } else {
                ("Ngoại tuyến", StatusTone::Warning)
            }
        } else {
            ("Chưa kết nối", StatusTone::Neutral)
        };
        self.paired = paired;
        self.pending_connect = pending;
        self.pending_revocation = revoking;
        self.station_status_label = label.to_string();
        self.station_tone = tone;
        self.station_host = station
            .get("baseUrl")
            .or_else(|| station.get("serverUrl"))
            .and_then(Value::as_str)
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

        let account = station.get("account").and_then(Value::as_object);
        let signed_in = station
            .get("accountLoggedIn")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| {
                account
                    .and_then(|a| a.get("isLoggedIn"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            });
        self.account_logged_in = signed_in;
        self.account_email = account
            .and_then(|a| a.get("email"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.account_role_name = account
            .and_then(|a| a.get("roleName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.selected_hotel_id = account
            .and_then(|a| a.get("selectedHotelId"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.hotels = account
            .and_then(|a| a.get("hotels"))
            .and_then(|v| serde_json::from_value::<Vec<AccountHotelInfo>>(v.clone()).ok())
            .unwrap_or_default();
        self.hotel_name = station
            .get("hotelName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.can_use_scanner = signed_in
            && station
                .get("canUseScanner")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        self.can_use_camera = signed_in
            && station
                .get("canUseCamera")
                .and_then(Value::as_bool)
                .unwrap_or(false);

        self.workstation_conflict = station
            .get("workstationConflict")
            .and_then(Value::as_object)
            .and_then(|obj| {
                let msg = obj.get("message").and_then(Value::as_str)?.to_string();
                let by_email = obj
                    .get("boundByEmail")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let by_role = obj
                    .get("boundByRoleName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let detail = match (by_email, by_role) {
                    (Some(em), Some(rn)) => Some(format!("Đang gắn bởi: {em} ({rn})")),
                    (Some(em), None) => Some(format!("Đang gắn bởi: {em}")),
                    _ => None,
                };
                Some((msg, detail))
            });

        if !self.was_account_logged_in && signed_in {
            self.login_password.clear();
            if matches!(self.notice_tone, StatusTone::Warning)
                && self.notice.contains("trình duyệt")
            {
                self.clear_notice();
            }
        }
        self.was_account_logged_in = signed_in;
        if !signed_in {
            self.confirm_disconnect = false;
            self.confirm_logout = false;
        }

        if (!signed_in || !self.can_use_camera)
            && self.active_tab == StationTab::Camera
            && self.can_use_scanner
        {
            self.active_tab = StationTab::Scanner;
        }
        if signed_in {
            if !self.can_use_scanner && self.can_use_camera {
                self.active_tab = StationTab::Camera;
            } else if self.can_use_scanner && !self.can_use_camera {
                self.active_tab = StationTab::Scanner;
            }
        }

        if let Some(err) = station
            .get("connectionError")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if self.workstation_conflict.is_none() {
                self.set_notice(StatusTone::Danger, err);
            }
        } else if let Some(err) = station
            .get("accountConnectionError")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.set_notice(StatusTone::Danger, err);
        }

        self.auto_open_enabled = self.scanner.account_settings.load().auto_open_on_foreground;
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
            logged_in: self.account_logged_in,
            can_scanner: self.can_use_scanner,
            can_camera: self.can_use_camera,
            paired: self.paired,
            auto_open: self.auto_open_enabled,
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
        tray.item_auto_open = built.item_auto_open;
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

    fn run_login_with_password(&mut self) {
        let email = self.login_email.trim().to_string();
        let password = std::mem::take(&mut self.login_password);
        let trusted_consent = self.login_trusted_pc;
        self.run_bg_action("account_login", true, move |scanner| {
            match scanner.login_with_password_with_consent(&email, &password, trusted_consent) {
                Ok(_) => None,
                Err(msg) => Some((StatusTone::Danger, msg)),
            }
        });
    }

    fn run_bind_workstation(&mut self, replace_existing: bool) {
        let hotel_id = self.selected_hotel_id.clone();
        let key = if replace_existing {
            "bind_replace"
        } else {
            "connect"
        };
        self.run_bg_action(key, true, move |scanner| {
            match scanner.bind_workstation_with_account(hotel_id.as_deref(), replace_existing) {
                Ok(_) => None,
                Err((status, val)) => {
                    if status == axum::http::StatusCode::CONFLICT
                        || val.get("error").and_then(Value::as_str)
                            == Some("WORKSTATION_ALREADY_CONNECTED")
                    {
                        return None;
                    }
                    let msg = val
                        .get("message")
                        .or_else(|| val.get("error"))
                        .and_then(Value::as_str)
                        .unwrap_or("Chưa thể kết nối trạm VietSage.")
                        .to_string();
                    Some((StatusTone::Danger, msg))
                }
            }
        });
    }

    fn run_select_hotel(&mut self, hotel_id: String) {
        self.selected_hotel_id = Some(hotel_id.clone());
        self.run_bg_action("select_hotel", true, move |scanner| {
            match scanner.select_hotel(&hotel_id) {
                Ok(_) => None,
                Err(e) => Some((StatusTone::Danger, e)),
            }
        });
    }

    fn run_refresh_context(&mut self) {
        self.run_bg_action("refresh_context", true, |scanner| {
            match scanner.refresh_account_context() {
                Ok(_) => Some((
                    StatusTone::Success,
                    "Đã cập nhật quyền tính năng từ VietSage.".to_string(),
                )),
                Err(e) => Some((StatusTone::Danger, e)),
            }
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
        if key == "connect" {
            self.run_bind_workstation(false);
            return;
        }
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
            "account_connect" => match scanner.account_connect_flow() {
                Ok(url) => {
                    let _ = open::that(&url);
                    Some((
                        StatusTone::Warning,
                        "Đang mở trình duyệt để đăng nhập VietSage…".to_string(),
                    ))
                }
                Err(e) => Some((
                    StatusTone::Danger,
                    format!("Không thể bắt đầu đăng nhập trình duyệt: {e}"),
                )),
            },
            "account_logout" => {
                let ok = scanner.logout_account_and_disconnect();
                if ok {
                    None
                } else {
                    Some((
                        StatusTone::Warning,
                        "Đã đăng xuất trên máy này. Hệ thống sẽ tự đồng bộ khi có mạng."
                            .to_string(),
                    ))
                }
            }
            "disconnect" => {
                let (val, _) = scanner.disconnect_workstation();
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

    fn toggle_auto_open(&mut self) {
        let next = !self.auto_open_enabled;
        match self.scanner.account_settings.save(&AccountSettings {
            auto_open_on_foreground: next,
        }) {
            Ok(()) => {
                self.auto_open_enabled = next;
                self.clear_notice();
                if let Some(ref tray) = *self.tray.borrow()
                    && let Some(ref item) = tray.item_auto_open
                {
                    item.set_checked(next);
                }
                self.sync_tray_menu();
            }
            Err(e) => {
                self.set_notice(StatusTone::Danger, format!("Không thể lưu cài đặt: {e}"));
            }
        }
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
            && self.account_logged_in
            && ((t == StationTab::Scanner && self.can_use_scanner)
                || (t == StationTab::Camera && self.can_use_camera))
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
                } else if ids.id_tab_scanner.as_ref() == Some(&id) {
                    self.show_window(ctx, Some(StationTab::Scanner));
                } else if ids.id_tab_camera.as_ref() == Some(&id) {
                    self.show_window(ctx, Some(StationTab::Camera));
                } else if ids.id_connect.as_ref() == Some(&id)
                    && self.account_logged_in
                    && !self.paired
                    && (self.can_use_scanner || self.can_use_camera)
                {
                    self.run_action("connect");
                } else if ids.id_auto_open.as_ref() == Some(&id) && self.account_logged_in {
                    self.toggle_auto_open();
                } else if ids.id_account_connect.as_ref() == Some(&id) && !self.account_logged_in {
                    self.run_action("account_connect");
                } else if ids.id_account_logout.as_ref() == Some(&id) && self.account_logged_in {
                    self.run_action("account_logout");
                } else if ids.id_check_hn212.as_ref() == Some(&id)
                    && self.account_logged_in
                    && self.can_use_scanner
                {
                    self.run_action("reader");
                } else if ids.id_startup.as_ref() == Some(&id) {
                    self.toggle_startup();
                } else if ids.id_disconnect.as_ref() == Some(&id)
                    && self.account_logged_in
                    && self.paired
                {
                    self.run_action("disconnect");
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

                    if self.account_logged_in && self.can_use_scanner && self.can_use_camera {
                        ui.add_space(14.0);

                        egui::Frame::none()
                            .fill(SURFACE_SUBTLE)
                            .stroke(Stroke::new(1.0_f32, BORDER))
                            .rounding(Rounding::same(20.0))
                            .inner_margin(Margin::same(3.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 3.0;
                                    if segmented_item(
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
                                });
                            });
                    } else if self.account_logged_in && self.can_use_scanner {
                        ui.add_space(14.0);
                        header_mode_pill(ui, ButtonIcon::IdCard, "Máy quét CCCD");
                    } else if self.account_logged_in && self.can_use_camera {
                        ui.add_space(14.0);
                        let cam_label = if live_cams > 0 {
                            format!("Camera ({live_cams})")
                        } else {
                            "Camera".to_string()
                        };
                        header_mode_pill(ui, ButtonIcon::Camera, &cam_label);
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if self.account_logged_in {
                            let logout_busy = self.busy.contains("account_logout");
                            if action_button_with_icon(
                                ui,
                                "Đăng xuất",
                                ButtonVariant::GoldSoft,
                                !logout_busy,
                                Some(110.0),
                                32.0,
                                Some(ButtonIcon::Logout),
                            )
                            .clicked()
                            {
                                if self.paired {
                                    self.confirm_logout = true;
                                } else {
                                    self.run_action("account_logout");
                                }
                            }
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

                        if self.account_logged_in {
                            // Show station status pill in Header only when Camera view is paired
                            // (Scanner tab already displays station status in Row 1, Camera unpaired has connection bar)
                            if (self.active_tab == StationTab::Camera && self.paired)
                                || (!self.can_use_scanner && !self.can_use_camera)
                            {
                                status_pill(ui, self.station_tone, &self.station_status_label);
                            }

                            if let Some(ref email) = self.account_email {
                                let full_identity = match self.account_role_name.as_deref() {
                                    Some(role) => format!("{email} | {role}"),
                                    None => email.clone(),
                                };
                                let display_text = match self.account_role_name.as_deref() {
                                    Some(role) => {
                                        let name = email.split('@').next().unwrap_or(email);
                                        format!("{name} · {role}")
                                    }
                                    None => email.clone(),
                                };
                                egui::Frame::none()
                                    .fill(SURFACE)
                                    .stroke(Stroke::new(1.0_f32, BORDER))
                                    .rounding(Rounding::same(16.0))
                                    .inner_margin(Margin::symmetric(10.0, 5.0))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            let (dot_rect, _) = ui.allocate_exact_size(
                                                Vec2::splat(8.0),
                                                egui::Sense::hover(),
                                            );
                                            ui.painter().circle_filled(
                                                dot_rect.center(),
                                                3.5,
                                                LIVE_DOT,
                                            );
                                            ui.add(
                                                egui::Label::new(rt_regular(&display_text, 13.5, INK))
                                                    .truncate(),
                                            );
                                        });
                                    })
                                    .response
                                    .on_hover_text(full_identity);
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

    fn show_hotel_selector(&mut self, ui: &mut egui::Ui, combo_id: &'static str, width: f32) {
        if self.hotels.len() <= 1 || self.paired {
            return;
        }
        let selected_name = self
            .hotels
            .iter()
            .find(|h| Some(h.id.as_str()) == self.selected_hotel_id.as_deref())
            .or_else(|| self.hotels.first())
            .map_or("Chọn khách sạn", |h| h.name.as_str())
            .to_string();
        let mut next_hotel_id: Option<String> = None;
        let current_id = self.selected_hotel_id.clone().unwrap_or_default();
        ui.add_enabled_ui(!self.busy.contains("select_hotel") && !self.busy.contains("connect"), |ui| {
            egui::ComboBox::from_id_salt(combo_id)
                .width(width)
                .selected_text(selected_name)
                .show_ui(ui, |ui| {
                    for hotel in &self.hotels {
                        let is_selected = hotel.id == current_id;
                        if ui.selectable_label(is_selected, &hotel.name).clicked() && !is_selected {
                            next_hotel_id = Some(hotel.id.clone());
                        }
                    }
                });
        });
        if let Some(hid) = next_hotel_id {
            self.run_select_hotel(hid);
        }
    }

    fn show_login_gate(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let avail_w = ui.available_width();
        let avail_h = ui.available_height();
        let card_w = avail_w.clamp(340.0, 450.0);
        let top_pad = ((avail_h - 380.0) * 0.42).max(20.0);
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
                                ui.label(rt_bold("Đăng nhập VietSage", 20.5, INK));
                                if let Some(ref host) = self.station_host {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.label(rt_regular(host, 13.5, SUBTLE));
                                    });
                                }
                            });

                            hairline_divider(ui);

                            let busy_login = self.busy.contains("account_login");
                            let busy_browser = self.busy.contains("account_connect");

                            ui.label(rt_semibold("Email", 15.0, INK));
                            let email_resp = ui.add_enabled(
                                !busy_login,
                                egui::TextEdit::singleline(&mut self.login_email)
                                    .desired_width(inner_w)
                                    .margin(Margin::symmetric(10.0, 8.0))
                                    .hint_text(
                                        egui::RichText::new("Nhập email tài khoản")
                                            .color(PLACEHOLDER),
                                    ),
                            );

                            ui.label(rt_semibold("Mật khẩu", 15.0, INK));
                            let mut submitted_via_enter = false;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                let toggle_w = 64.0;
                                let pass_w = (inner_w - toggle_w - 6.0).max(160.0);
                                let pass_resp = ui.add_enabled(
                                    !busy_login,
                                    egui::TextEdit::singleline(&mut self.login_password)
                                        .password(!self.show_password)
                                        .desired_width(pass_w)
                                        .margin(Margin::symmetric(10.0, 8.0))
                                        .hint_text(
                                            egui::RichText::new("Nhập mật khẩu")
                                                .color(PLACEHOLDER),
                                        ),
                                );
                                if pass_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                {
                                    submitted_via_enter = true;
                                }
                                let toggle_label = if self.show_password { "Ẩn" } else { "Hiện" };
                                if action_button(
                                    ui,
                                    toggle_label,
                                    ButtonVariant::Secondary,
                                    !busy_login,
                                    Some(toggle_w),
                                    36.0,
                                )
                                .clicked()
                                {
                                    self.show_password = !self.show_password;
                                }
                            });

                            if email_resp.lost_focus()
                                && ctx.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                submitted_via_enter = true;
                            }

                            ui.horizontal(|ui| {
                                ui.add_enabled(
                                    !busy_login,
                                    egui::Checkbox::new(
                                        &mut self.login_trusted_pc,
                                        rt_regular(
                                            "Tin cậy máy này (vào thẳng VietSage không cần đăng nhập lại)",
                                            13.0,
                                            MUTED,
                                        ),
                                    ),
                                );
                            });

                            if !self.notice.is_empty()
                                && notice_banner(ui, self.notice_tone, &self.notice, true)
                            {
                                self.clear_notice();
                                self.scanner.clear_ui_errors();
                            }

                            let can_submit = !busy_login
                                && !self.login_email.trim().is_empty()
                                && !self.login_password.is_empty();
                            let login_label = if busy_login {
                                "Đang đăng nhập…"
                            } else {
                                "Đăng nhập"
                            };
                            if action_button(
                                ui,
                                login_label,
                                ButtonVariant::Primary,
                                can_submit,
                                Some(inner_w),
                                40.0,
                            )
                            .clicked()
                                || (submitted_via_enter && can_submit)
                            {
                                self.run_login_with_password();
                            }

                            hairline_divider(ui);

                            let browser_label = if busy_browser {
                                "Đang mở trình duyệt…"
                            } else {
                                "Hoặc đăng nhập qua trình duyệt"
                            };
                            if action_button(
                                ui,
                                browser_label,
                                ButtonVariant::Secondary,
                                !busy_login && !busy_browser,
                                Some(inner_w),
                                38.0,
                            )
                            .clicked()
                            {
                                self.run_action("account_connect");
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
                        ui.label(rt_semibold("Chưa kích hoạt tính năng trạm", 19.0, INK));
                    });
                    if let Some(ref hotel_name) = self.hotel_name {
                        ui.label(rt_regular(hotel_name, 15.0, MUTED));
                    }
                    self.show_hotel_selector(ui, "locked_hotel_combo", inner_w);
                    ui.add(
                        egui::Label::new(rt_regular(
                            "Khách sạn hiện tại chưa được bật Máy quét CCCD hoặc Camera trên VietSage.",
                            15.0,
                            MUTED,
                        ))
                        .wrap(),
                    );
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
                            "Làm mới quyền",
                            ButtonVariant::Secondary,
                            !self.busy.contains("refresh_context"),
                            Some(156.0),
                            38.0,
                        )
                        .clicked()
                        {
                            self.run_refresh_context();
                        }
                        if action_button(
                            ui,
                            "Đăng xuất",
                            ButtonVariant::DangerSoft,
                            !self.busy.contains("account_logout"),
                            Some(124.0),
                            38.0,
                        )
                        .clicked()
                        {
                            self.run_action("account_logout");
                        }
                    });
                });
            });
        });
    }

    fn show_camera_connection_bar(&mut self, ui: &mut egui::Ui) {
        let can_connect = !self.paired
            && !self.pending_connect
            && !self.pending_revocation
            && !self.busy.contains("connect")
            && !self.busy.contains("bind_replace");
        let can_disconnect =
            self.paired && !self.pending_revocation && !self.busy.contains("disconnect");

        card_frame(14.0).show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 8.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(rt_semibold("Trạm VietSage", 16.0, INK));
                    if let Some(ref hname) = self.hotel_name {
                        ui.label(rt_regular(format!("· {hname}"), 15.0, MUTED));
                    }
                    status_pill(ui, self.station_tone, &self.station_status_label);
                    self.show_hotel_selector(ui, "camera_hotel_combo", 210.0);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.paired {
                            if action_button(
                                ui,
                                "Ngắt kết nối",
                                ButtonVariant::DangerSoft,
                                can_disconnect,
                                Some(138.0),
                                34.0,
                            )
                            .clicked()
                            {
                                self.confirm_disconnect = true;
                            }
                        } else if action_button_with_icon(
                            ui,
                            "Kết nối trạm",
                            ButtonVariant::Gold,
                            can_connect,
                            Some(154.0),
                            34.0,
                            Some(ButtonIcon::ChevronRight),
                        )
                        .clicked()
                        {
                            self.run_bind_workstation(false);
                        }
                    });
                });

                if let Some((ref msg, ref detail)) = self.workstation_conflict.clone() {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let text = match detail {
                            Some(d) => format!("{msg} ({d})"),
                            None => msg.clone(),
                        };
                        ui.label(rt_regular(text, 14.5, MUTED));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button(
                                ui,
                                "Thay thế trạm cũ",
                                ButtonVariant::Danger,
                                !self.busy.contains("bind_replace"),
                                Some(168.0),
                                34.0,
                            )
                            .clicked()
                            {
                                self.run_bind_workstation(true);
                            }
                        });
                    });
                }
            });
        });
        ui.add_space(10.0);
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
        let can_connect = !self.paired
            && !self.pending_connect
            && !self.pending_revocation
            && !self.busy.contains("connect")
            && !self.busy.contains("bind_replace");
        let can_disconnect =
            self.paired && !self.pending_revocation && !self.busy.contains("disconnect");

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
                let conflict_reserve = if self.workstation_conflict.is_some() {
                    94.0
                } else {
                    0.0
                };
                let rows_total_h = (inner_h - header_used - conflict_reserve).max(204.0);
                let row_h = ((rows_total_h - 1.0) / 2.0).floor().clamp(104.0, 154.0);
                let row_info_top_pad = ((row_h - 64.0) * 0.5).max(10.0);

                // Row 1: Trạm VietSage (account-bound directly via desktop token)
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
                                self.show_hotel_selector(ui, "scanner_hotel_combo", info_w);
                            },
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.paired {
                                if action_button(
                                    ui,
                                    "Ngắt kết nối",
                                    ButtonVariant::DangerSoft,
                                    can_disconnect,
                                    Some(btn_w),
                                    40.0,
                                )
                                .clicked()
                                {
                                    self.confirm_disconnect = true;
                                }
                            } else if action_button_with_icon(
                                ui,
                                "Kết nối trạm",
                                ButtonVariant::Gold,
                               can_connect,
                                Some(btn_w),
                                40.0,
                                Some(ButtonIcon::ChevronRight),
                            )
                            .clicked()
                            {
                                self.run_bind_workstation(false);
                            }
                        });
                    },
                );

                if let Some((ref msg, ref detail)) = self.workstation_conflict.clone() {
                    ui.add_space(6.0);
                    egui::Frame::none()
                        .fill(AMBER_SOFT)
                        .stroke(Stroke::new(1.0_f32, AMBER_BORDER))
                        .rounding(Rounding::same(10.0))
                        .inner_margin(Margin::symmetric(12.0, 10.0))
                        .show(ui, |ui| {
                            ui.set_width((inner_w - 24.0).max(200.0));
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 6.0;
                                let summary = match detail {
                                    Some(d) => format!("{msg} {d}."),
                                    None => msg.clone(),
                                };
                                ui.add(
                                    egui::Label::new(rt_regular(summary, 14.5, INK)).wrap(),
                                );
                                if action_button(
                                    ui,
                                    "Thay thế trạm cũ & kết nối máy này",
                                    ButtonVariant::Danger,
                                    !self.busy.contains("bind_replace"),
                                    Some(292.0),
                                    36.0,
                                )
                                .clicked()
                                {
                                    self.run_bind_workstation(true);
                                }
                            });
                        });
                    ui.add_space(6.0);
                }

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
                        let open_variant = if self.paired {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        };
                        if action_button(
                            ui,
                            "Mở VietSage",
                            open_variant,
                            !self.busy.contains("web"),
                            Some(148.0),
                            38.0,
                        )
                        .clicked()
                        {
                            self.run_action("web");
                        }
                    });
                });

                ui.add_space(12.0);
                hairline_divider(ui);
                ui.add_space(12.0);

                // Toggle rows
                ui.horizontal(|ui| {
                    ui.label(rt_regular("Tự mở VietSage khi vào ca", 15.5, MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if toggle_switch(ui, self.auto_open_enabled, true).clicked() {
                            self.toggle_auto_open();
                        }
                    });
                });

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
        match confirm_modal(
            ctx,
            "disconnect",
            "Ngắt kết nối trạm",
            "Trạm này sẽ dừng nhận lệnh quét từ VietSage.",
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

    fn show_logout_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_logout {
            return;
        }
        match confirm_modal(
            ctx,
            "logout",
            "Đăng xuất tài khoản",
            "Đăng xuất sẽ ngắt kết nối trạm này và dừng nhận lệnh từ VietSage.",
            "Đăng xuất",
            ButtonVariant::Danger,
            124.0,
        ) {
            Some(true) => {
                self.confirm_logout = false;
                self.run_action("account_logout");
            }
            Some(false) => {
                self.confirm_logout = false;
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
            || !self.account_logged_in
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
                if !self.account_logged_in {
                    self.show_login_gate(ctx, ui);
                } else if !self.can_use_scanner && !self.can_use_camera {
                    self.show_no_features_panel(ui);
                } else if !self.can_use_scanner && self.can_use_camera {
                    self.show_camera_connection_bar(ui);
                    self.camera_panel().show(ctx, ui);
                } else {
                    match self.active_tab {
                        StationTab::Scanner => self.show_scanner_tab(ui),
                        StationTab::Camera => {
                            if !self.paired {
                                self.show_camera_connection_bar(ui);
                            }
                            self.camera_panel().show(ctx, ui);
                        }
                    }
                }
            });

        self.show_toast_alert(ctx);
        self.show_disconnect_modal(ctx);
        self.show_logout_modal(ctx);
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
    item_auto_open: Option<CheckMenuItem>,
    item_startup: Option<CheckMenuItem>,
}

fn tray_tooltip(state: TrayMenuState) -> &'static str {
    if !state.logged_in {
        return "VietSage · Trạm lễ tân (Chưa đăng nhập)";
    }
    match (state.can_scanner, state.can_camera) {
        (true, true) => "VietSage · Trạm lễ tân (CCCD + Camera)",
        (true, false) => "VietSage · Trạm lễ tân (Máy quét CCCD)",
        (false, true) => "VietSage · Trạm lễ tân (Camera)",
        (false, false) => "VietSage · Trạm lễ tân (Chưa bật tính năng)",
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

    let _ = menu.append(&item_header);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_open);

    let mut id_tab_scanner = None;
    let mut id_tab_camera = None;
    let mut id_connect = None;
    let mut id_auto_open = None;
    let mut item_auto_open_out = None;
    let mut id_account_connect = None;
    let mut id_account_logout = None;
    let mut id_check_hn212 = None;
    let mut id_startup = None;
    let mut item_startup_out = None;
    let mut id_disconnect = None;
    let mut id_check_update = None;

    if state.logged_in {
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

        if state.can_scanner || state.can_camera {
            if state.paired {
                let item = MenuItem::new("Hủy ghép nối trạm", true, None);
                id_disconnect = Some(item.id().clone());
                let _ = menu.append(&item);
            } else {
                let item = MenuItem::new("Kết nối trạm VietSage", true, None);
                id_connect = Some(item.id().clone());
                let _ = menu.append(&item);
            }
        }

        let auto_item = CheckMenuItem::new("Tự mở VietSage khi vào ca", true, state.auto_open, None);
        id_auto_open = Some(auto_item.id().clone());
        let _ = menu.append(&auto_item);
        item_auto_open_out = Some(auto_item);

        if state.can_scanner {
            let item = MenuItem::new("Kiểm tra kết nối HN-212", true, None);
            id_check_hn212 = Some(item.id().clone());
            let _ = menu.append(&item);
        }
    } else {
        let item = MenuItem::new("Đăng nhập qua trình duyệt", true, None);
        id_account_connect = Some(item.id().clone());
        let _ = menu.append(&item);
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
    if state.logged_in {
        let logout_item = MenuItem::new("Đăng xuất tài khoản VietSage", true, None);
        id_account_logout = Some(logout_item.id().clone());
        let _ = menu.append(&logout_item);
    }
    let exit_label = if state.logged_in && state.can_camera {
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
            id_tab_scanner,
            id_tab_camera,
            id_connect,
            id_auto_open,
            id_account_connect,
            id_account_logout,
            id_check_hn212,
            id_startup,
            id_disconnect,
            id_check_update,
            id_exit,
        },
        item_auto_open: item_auto_open_out,
        item_startup: item_startup_out,
    }
}

fn create_tray(
    auto_open: bool,
    startup: bool,
    hide_startup: bool,
    updater_enabled: bool,
) -> Result<TrayHandles, String> {
    let state = TrayMenuState {
        logged_in: false,
        can_scanner: false,
        can_camera: false,
        paired: false,
        auto_open,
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
        item_auto_open: built.item_auto_open,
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
