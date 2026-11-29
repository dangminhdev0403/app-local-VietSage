//! Unified eframe/egui window for VietSage Trạm lễ tân (Máy quét CCCD + Camera) with Windows Tray.

use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Layout, Margin, Rounding, Stroke, TextureHandle, Vec2, ViewportCommand,
};
use serde_json::Value;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, TrayIcon, TrayIconBuilder, TrayIconEvent};
use url::Url;

use crate::scanner::account_client::AccountSettings;
use crate::scanner::hn212_client::READER_STATE_FRESHNESS_S;
use crate::scanner::receiver_server::{ScannerRuntime, LISTEN_PORT};
use crate::scanner::workstation_client::is_local_dev_mode;
use crate::ui::camera_panel::CameraPanel;
use crate::ui::theme::{
    action_button, app_icon_rgba, card_frame, configure_fonts_and_style, hairline_divider,
    load_brand_logo_texture, modal_frame, notice_banner, paint_brand_logo, paint_modal_backdrop,
    paint_status_dot, rt_bold, rt_regular, rt_semibold, segmented_item, status_pill, toggle_switch,
    ButtonVariant, StatusTone, AMBER_INK, BG, BORDER, GREEN_INK, INK, MUTED, SUBTLE, SURFACE,
    SURFACE_SUBTLE,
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

enum ActionResult {
    Notice(StatusTone, String),
    Finished(String),
}

struct TrayHandles {
    _tray: TrayIcon,
    id_open: MenuId,
    id_tab_scanner: MenuId,
    id_tab_camera: MenuId,
    id_connect: MenuId,
    id_auto_open: MenuId,
    item_auto_open: CheckMenuItem,
    id_account_connect: MenuId,
    id_account_logout: MenuId,
    id_check_hn212: MenuId,
    id_startup: MenuId,
    item_startup: CheckMenuItem,
    id_disconnect: MenuId,
    id_exit: MenuId,
}

pub struct StationApp {
    scanner: Arc<ScannerRuntime>,
    camera_panel: CameraPanel,
    brand_logo: Option<TextureHandle>,
    active_tab: StationTab,
    is_silent_start: bool,
    applied_initial_hide: bool,

    station_status_label: String,
    station_tone: StatusTone,
    station_host: Option<String>,
    reader_status_label: String,
    reader_tone: StatusTone,
    account_status_label: String,
    account_tone: StatusTone,
    account_email: Option<String>,
    notice: String,
    notice_tone: StatusTone,

    local_dev: bool,
    paired: bool,
    pending_connect: bool,
    pending_revocation: bool,
    account_logged_in: bool,
    auto_open_enabled: bool,
    startup_enabled: bool,
    hide_startup_toggle: bool,

    busy: HashSet<String>,
    confirm_disconnect: bool,
    exiting: bool,

    last_status_poll: Instant,
    action_tx: Sender<ActionResult>,
    action_rx: Receiver<ActionResult>,
    ui_cmd_rx: Receiver<UiCommand>,
    tray: Option<TrayHandles>,
}

impl StationApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        scanner: Arc<ScannerRuntime>,
        camera_settings_path: PathBuf,
        is_silent_start: bool,
        ui_cmd_rx: Receiver<UiCommand>,
    ) -> Self {
        configure_fonts_and_style(&cc.egui_ctx);
        let brand_logo = load_brand_logo_texture(&cc.egui_ctx);
        let (action_tx, action_rx) = mpsc::channel();
        let camera_panel = CameraPanel::new(
            camera_settings_path,
            Some(Arc::clone(&scanner.camera_outbox)),
        );
        let local_dev = is_local_dev_mode();
        let hide_startup_toggle =
            local_dev || env::var("VIETSAGE_SCANNER_LOCAL_TEST").as_deref() == Ok("1");
        let auto_open_enabled = scanner.account_settings.load().auto_open_on_foreground;
        let startup_enabled = !hide_startup_toggle && is_startup_enabled();
        let tray = create_tray(auto_open_enabled, startup_enabled, hide_startup_toggle).ok();

        let mut app = Self {
            scanner,
            camera_panel,
            brand_logo,
            active_tab: StationTab::Scanner,
            is_silent_start,
            applied_initial_hide: false,
            station_status_label: "Đang kiểm tra".to_string(),
            station_tone: StatusTone::Neutral,
            station_host: None,
            reader_status_label: "Đang kiểm tra".to_string(),
            reader_tone: StatusTone::Neutral,
            account_status_label: "Đang kiểm tra".to_string(),
            account_tone: StatusTone::Neutral,
            account_email: None,
            notice: String::new(),
            notice_tone: StatusTone::Neutral,
            local_dev,
            paired: false,
            pending_connect: false,
            pending_revocation: false,
            account_logged_in: false,
            auto_open_enabled,
            startup_enabled,
            hide_startup_toggle,
            busy: HashSet::new(),
            confirm_disconnect: false,
            exiting: false,
            last_status_poll: Instant::now() - Duration::from_secs(10),
            action_tx,
            action_rx,
            ui_cmd_rx,
            tray,
        };
        app.refresh_scanner_status();
        app
    }

    fn refresh_scanner_status(&mut self) {
        self.last_status_poll = Instant::now();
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
        let signed_in = account
            .and_then(|a| a.get("isLoggedIn"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.account_logged_in = signed_in;
        self.account_email = account
            .and_then(|a| a.get("email"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if signed_in {
            self.account_status_label = "Đã liên kết".to_string();
            self.account_tone = StatusTone::Success;
        } else {
            self.account_status_label = "Chưa đăng nhập".to_string();
            self.account_tone = StatusTone::Neutral;
        }

        if let Some(err) = station
            .get("connectionError")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.notice = err.to_string();
            self.notice_tone = StatusTone::Danger;
        }

        self.auto_open_enabled = self.scanner.account_settings.load().auto_open_on_foreground;
        if let Some(ref tray) = self.tray {
            tray.item_auto_open.set_checked(self.auto_open_enabled);
            tray.item_startup.set_checked(self.startup_enabled);
        }
    }

    fn run_action(&mut self, key: &'static str) {
        if self.busy.contains(key) {
            return;
        }
        self.busy.insert(key.to_string());
        self.notice.clear();

        let scanner = Arc::clone(&self.scanner);
        let tx = self.action_tx.clone();

        thread::spawn(move || {
            let msg = match key {
                "connect" => match scanner.device_connect_flow() {
                    Ok(url) => {
                        let _ = open::that(&url);
                        Some((
                            StatusTone::Warning,
                            "Đang mở trình duyệt để kết nối trạm VietSage…".to_string(),
                        ))
                    }
                    Err(e) => Some((
                        StatusTone::Danger,
                        format!("Không thể bắt đầu kết nối: {e}"),
                    )),
                },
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
                            "Đang mở trình duyệt để liên kết tài khoản…".to_string(),
                        ))
                    }
                    Err(e) => Some((
                        StatusTone::Danger,
                        format!("Không thể bắt đầu liên kết tài khoản: {e}"),
                    )),
                },
                "account_logout" => {
                    let ok = scanner.account_client.logout();
                    Some(if ok {
                        (
                            StatusTone::Success,
                            "Đã đăng xuất tài khoản VietSage.".to_string(),
                        )
                    } else {
                        (
                            StatusTone::Warning,
                            "Đã đăng xuất trên trạm. VietSage sẽ xác nhận khi có mạng.".to_string(),
                        )
                    })
                }
                "disconnect" => {
                    let (val, _) = scanner.disconnect_workstation();
                    let pending = val
                        .get("pendingRevocation")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    Some(if pending {
                        (
                            StatusTone::Warning,
                            "Đã ngắt kết nối trạm cục bộ. Sẽ gửi lệnh hủy ủy quyền khi có mạng."
                                .to_string(),
                        )
                    } else {
                        (
                            StatusTone::Success,
                            "Đã hủy ghép nối trạm thành công.".to_string(),
                        )
                    })
                }
                _ => None,
            };
            if let Some((tone, m)) = msg {
                let _ = tx.send(ActionResult::Notice(tone, m));
            }
            let _ = tx.send(ActionResult::Finished(key.to_string()));
        });
    }

    fn toggle_auto_open(&mut self) {
        let next = !self.auto_open_enabled;
        match self.scanner.account_settings.save(&AccountSettings {
            auto_open_on_foreground: next,
        }) {
            Ok(()) => {
                self.auto_open_enabled = next;
                self.notice_tone = StatusTone::Success;
                self.notice = if next {
                    "Đã bật tự mở VietSage khi vào ca."
                } else {
                    "Đã tắt tự mở VietSage."
                }
                .to_string();
                if let Some(ref tray) = self.tray {
                    tray.item_auto_open.set_checked(next);
                }
            }
            Err(e) => {
                self.notice_tone = StatusTone::Danger;
                self.notice = format!("Không thể lưu cài đặt: {e}");
            }
        }
    }

    fn toggle_startup(&mut self) {
        if self.hide_startup_toggle {
            return;
        }
        match toggle_windows_startup() {
            Ok((enabled, msg)) => {
                self.startup_enabled = enabled;
                self.notice_tone = StatusTone::Success;
                self.notice = msg;
                if let Some(ref tray) = self.tray {
                    tray.item_startup.set_checked(enabled);
                }
            }
            Err(msg) => {
                self.notice_tone = StatusTone::Danger;
                self.notice = msg;
            }
        }
    }

    fn show_window(&mut self, ctx: &egui::Context, tab: Option<StationTab>) {
        if let Some(t) = tab {
            self.active_tab = t;
        }
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        self.refresh_scanner_status();
    }

    fn shutdown_and_exit(&mut self, ctx: &egui::Context) {
        self.exiting = true;
        self.camera_panel.shutdown();
        self.scanner.stop();
        self.tray = None;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    fn poll_events(&mut self, ctx: &egui::Context) {
        loop {
            match self.action_rx.try_recv() {
                Ok(ActionResult::Notice(tone, msg)) => {
                    self.notice_tone = tone;
                    self.notice = msg;
                }
                Ok(ActionResult::Finished(key)) => {
                    self.busy.remove(&key);
                    self.refresh_scanner_status();
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        while let Ok(UiCommand::Show(tab)) = self.ui_cmd_rx.try_recv() {
            self.show_window(ctx, tab);
        }

        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                ..
            } = ev
            {
                self.show_window(ctx, None);
            }
        }

        let mut clicked_menu_ids = Vec::new();
        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            clicked_menu_ids.push(ev.id);
        }
        for id in clicked_menu_ids {
            let Some(ref tray) = self.tray else {
                break;
            };
            if id == tray.id_open {
                self.show_window(ctx, None);
            } else if id == tray.id_tab_scanner {
                self.show_window(ctx, Some(StationTab::Scanner));
            } else if id == tray.id_tab_camera {
                self.show_window(ctx, Some(StationTab::Camera));
            } else if id == tray.id_connect {
                self.run_action("connect");
            } else if id == tray.id_auto_open {
                self.toggle_auto_open();
            } else if id == tray.id_account_connect {
                self.run_action("account_connect");
            } else if id == tray.id_account_logout {
                self.run_action("account_logout");
            } else if id == tray.id_check_hn212 {
                self.run_action("reader");
            } else if id == tray.id_startup {
                self.toggle_startup();
            } else if id == tray.id_disconnect {
                self.run_action("disconnect");
            } else if id == tray.id_exit {
                self.shutdown_and_exit(ctx);
            }
        }

        if self.last_status_poll.elapsed() >= Duration::from_millis(1500) {
            self.refresh_scanner_status();
        }
    }

    fn show_header(&mut self, ctx: &egui::Context) {
        let live_cams = self.camera_panel.live_camera_count();

        egui::TopBottomPanel::top("station_header")
            .exact_height(60.0)
            .frame(
                egui::Frame::none()
                    .fill(SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(20.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    // Official VietSage logo + brand name
                    paint_brand_logo(ui, self.brand_logo.as_ref(), 32.0);
                    ui.add_space(6.0);
                    ui.label(rt_bold("VietSage", 16.5, GREEN_INK));
                    ui.label(rt_regular("·", 15.0, SUBTLE));
                    ui.label(rt_regular("Trạm lễ tân", 14.0, MUTED));
                    if self.local_dev {
                        ui.add_space(6.0);
                        status_pill(ui, StatusTone::Warning, "LOCAL DEV");
                    }

                    ui.add_space(24.0);

                    // Unified segmented navigation bar
                    egui::Frame::none()
                        .fill(SURFACE_SUBTLE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(3.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;
                                if segmented_item(
                                    ui,
                                    "Máy quét CCCD",
                                    self.active_tab == StationTab::Scanner,
                                    true,
                                    138.0,
                                    30.0,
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
                                    118.0,
                                    30.0,
                                    cam_indicator,
                                )
                                .clicked()
                                {
                                    self.active_tab = StationTab::Camera;
                                }
                            });
                        });

                    // Right-aligned live station status pill
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status_pill(ui, self.station_tone, &self.station_status_label);
                    });
                });
            });
    }

    fn show_scanner_tab(&mut self, ui: &mut egui::Ui) {
        // Bottom subtle footer anchoring the workspace (same geometry as Camera tab)
        egui::TopBottomPanel::bottom("scanner_footer")
            .show_separator_line(false)
            .frame(egui::Frame::none().inner_margin(Margin {
                left: 0.0,
                right: 0.0,
                top: 10.0,
                bottom: 0.0,
            }))
            .show_inside(ui, |ui| {
                egui::Frame::none()
                    .fill(SURFACE)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(Margin::symmetric(14.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            let (dot_rect, _) =
                                ui.allocate_exact_size(Vec2::splat(8.0), egui::Sense::hover());
                            paint_status_dot(
                                ui.painter(),
                                dot_rect.center(),
                                StatusTone::Success,
                                false,
                            );
                            ui.label(rt_regular(
                                format!("Dịch vụ cục bộ đang chạy tại 127.0.0.1:{LISTEN_PORT}"),
                                12.5,
                                MUTED,
                            ));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(rt_regular(
                                    "Đóng cửa sổ sẽ thu nhỏ xuống khay hệ thống",
                                    12.0,
                                    SUBTLE,
                                ));
                            });
                        });
                    });
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show_inside(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let avail_w = ui.available_width();
                        let gap = 16.0;
                        let left_w = ((avail_w - gap) * 0.60).floor().max(420.0);
                        let right_w = (avail_w - gap - left_w).max(280.0);

                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;

                            // Left column: Connection & devices status list
                            ui.allocate_ui_with_layout(
                                Vec2::new(left_w, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    self.show_connection_card(ui, left_w);
                                },
                            );

                            ui.add_space(gap);

                            // Right column: Quick access + preferences + live station summary
                            ui.allocate_ui_with_layout(
                                Vec2::new(right_w, 0.0),
                                Layout::top_down(Align::Min),
                                |ui| {
                                    self.show_preferences_card(ui, right_w);
                                    ui.add_space(14.0);
                                    self.show_station_overview_card(ui, right_w);
                                },
                            );
                        });
                    });
            });
    }

    fn show_connection_card(&mut self, ui: &mut egui::Ui, card_w: f32) {
        let can_connect = !self.paired
            && !self.pending_connect
            && !self.pending_revocation
            && !self.busy.contains("connect");
        let can_disconnect =
            self.paired && !self.pending_revocation && !self.busy.contains("disconnect");
        let account_label = if self.account_logged_in {
            "Đăng xuất"
        } else {
            "Liên kết tài khoản"
        };
        let account_key = if self.account_logged_in {
            "account_logout"
        } else {
            "account_connect"
        };

        let inner_w = (card_w - 44.0).max(260.0);
        let btn_w = 148.0;
        let info_w = (inner_w - btn_w - 16.0).max(160.0);

        card_frame(22.0).show(ui, |ui| {
            ui.set_width(inner_w);
            ui.set_min_height(332.0);
            ui.vertical(|ui| {
                // Card header + subtle host context
                ui.horizontal(|ui| {
                    ui.label(rt_semibold("Trạng thái kết nối", 16.0, INK));
                    if let Some(ref host) = self.station_host {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(rt_regular(host, 12.5, SUBTLE));
                        });
                    }
                });

                ui.add_space(12.0);
                hairline_divider(ui);
                ui.add_space(16.0);

                // Row 1: Trạm VietSage
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(info_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            ui.label(rt_semibold("Trạm VietSage", 14.0, INK));
                            status_pill(ui, self.station_tone, &self.station_status_label);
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
                                36.0,
                            )
                            .clicked()
                            {
                                self.confirm_disconnect = true;
                            }
                        } else if action_button(
                            ui,
                            "Kết nối trạm",
                            ButtonVariant::Primary,
                            can_connect,
                            Some(btn_w),
                            36.0,
                        )
                        .clicked()
                        {
                            self.run_action("connect");
                        }
                    });
                });

                ui.add_space(16.0);
                hairline_divider(ui);
                ui.add_space(16.0);

                // Row 2: Đầu đọc CCCD HN-212
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(info_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            ui.label(rt_semibold("Đầu đọc CCCD HN-212", 14.0, INK));
                            status_pill(ui, self.reader_tone, &self.reader_status_label);
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(
                            ui,
                            "Kiểm tra đầu đọc",
                            ButtonVariant::Secondary,
                            !self.busy.contains("reader"),
                            Some(btn_w),
                            36.0,
                        )
                        .clicked()
                        {
                            self.run_action("reader");
                        }
                    });
                });

                ui.add_space(16.0);
                hairline_divider(ui);
                ui.add_space(16.0);

                // Row 3: Tài khoản VietSage
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(info_w, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 6.0;
                            ui.label(rt_semibold("Tài khoản VietSage", 14.0, INK));
                            ui.horizontal(|ui| {
                                status_pill(ui, self.account_tone, &self.account_status_label);
                                if let Some(ref email) = self.account_email {
                                    ui.label(rt_regular(email, 12.5, MUTED));
                                }
                            });
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let variant = if self.account_logged_in {
                            ButtonVariant::DangerSoft
                        } else {
                            ButtonVariant::Secondary
                        };
                        if action_button(
                            ui,
                            account_label,
                            variant,
                            !self.busy.contains(account_key),
                            Some(btn_w),
                            36.0,
                        )
                        .clicked()
                        {
                            self.run_action(account_key);
                        }
                    });
                });

                if !self.notice.is_empty() {
                    ui.add_space(16.0);
                    if notice_banner(ui, self.notice_tone, &self.notice, true) {
                        self.notice.clear();
                    }
                }
            });
        });
    }

    fn show_preferences_card(&mut self, ui: &mut egui::Ui, card_w: f32) {
        let inner_w = (card_w - 40.0).max(220.0);

        card_frame(20.0).show(ui, |ui| {
            ui.set_width(inner_w);
            ui.vertical(|ui| {
                ui.label(rt_semibold("Truy cập VietSage", 15.5, INK));
                ui.add_space(12.0);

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
                    Some(inner_w),
                    38.0,
                )
                .clicked()
                {
                    self.run_action("web");
                }

                ui.add_space(16.0);
                hairline_divider(ui);
                ui.add_space(14.0);

                ui.label(rt_semibold("Tùy chọn trạm", 14.0, INK));
                ui.add_space(12.0);

                // Toggle row 1
                ui.horizontal(|ui| {
                    ui.label(rt_regular("Tự mở VietSage khi vào ca", 13.5, INK));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if toggle_switch(ui, self.auto_open_enabled, true).clicked() {
                            self.toggle_auto_open();
                        }
                    });
                });

                if !self.hide_startup_toggle {
                    ui.add_space(12.0);
                    hairline_divider(ui);
                    ui.add_space(12.0);

                    // Toggle row 2
                    ui.horizontal(|ui| {
                        ui.label(rt_regular("Khởi động cùng Windows", 13.5, INK));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if toggle_switch(ui, self.startup_enabled, true).clicked() {
                                self.toggle_startup();
                            }
                        });
                    });
                }
            });
        });
    }

    fn show_station_overview_card(&mut self, ui: &mut egui::Ui, card_w: f32) {
        let inner_w = (card_w - 40.0).max(220.0);
        let live_cams = self.camera_panel.live_camera_count();
        let total_cams = self.camera_panel.total_camera_count();
        let pending_events = self.camera_panel.outbox_pending_count();

        card_frame(20.0).show(ui, |ui| {
            ui.set_width(inner_w);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(rt_semibold("Camera & Sự kiện", 15.0, INK));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(
                            ui,
                            "Mở Camera",
                            ButtonVariant::Secondary,
                            true,
                            Some(98.0),
                            28.0,
                        )
                        .clicked()
                        {
                            self.active_tab = StationTab::Camera;
                        }
                    });
                });

                ui.add_space(12.0);
                hairline_divider(ui);
                ui.add_space(12.0);

                ui.horizontal(|ui| {
                    ui.label(rt_regular("Camera đang hoạt động", 13.0, MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let cam_color = if live_cams > 0 { GREEN_INK } else { INK };
                        ui.label(rt_semibold(format!("{live_cams} / {total_cams}"), 13.5, cam_color));
                    });
                });

                ui.add_space(10.0);
                hairline_divider(ui);
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    ui.label(rt_regular("Hàng đợi sự kiện gửi", 13.0, MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (lbl, color) = match pending_events {
                            Some(0) => ("0".to_string(), GREEN_INK),
                            Some(n) => (format!("{n} chờ gửi"), AMBER_INK),
                            None => ("—".to_string(), SUBTLE),
                        };
                        ui.label(rt_semibold(lbl, 13.5, color));
                    });
                });
            });
        });
    }

    fn show_disconnect_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_disconnect {
            return;
        }
        paint_modal_backdrop(ctx, "disconnect_backdrop");

        let mut confirmed = false;
        let mut cancelled = false;
        egui::Window::new("disconnect_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame())
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(380.0)
            .max_width(380.0)
            .show(ctx, |ui| {
                ui.label(rt_semibold("Ngắt kết nối trạm", 16.0, INK));
                ui.add_space(8.0);
                ui.add(
                    egui::Label::new(rt_regular(
                        "Trạm này sẽ dừng nhận lệnh quét từ VietSage.",
                        13.5,
                        MUTED,
                    ))
                    .wrap(),
                );
                ui.add_space(18.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if action_button(
                        ui,
                        "Ngắt kết nối",
                        ButtonVariant::Danger,
                        true,
                        Some(118.0),
                        34.0,
                    )
                    .clicked()
                    {
                        confirmed = true;
                    }
                    ui.add_space(4.0);
                    if action_button(ui, "Hủy", ButtonVariant::Secondary, true, Some(84.0), 34.0)
                        .clicked()
                    {
                        cancelled = true;
                    }
                });
            });

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancelled = true;
        }
        if confirmed {
            self.confirm_disconnect = false;
            self.run_action("disconnect");
        } else if cancelled {
            self.confirm_disconnect = false;
        }
    }
}

impl eframe::App for StationApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.is_silent_start && !self.applied_initial_hide {
            self.applied_initial_hide = true;
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        // Hide to tray on X button instead of quitting (keeps CCCD scanner + cameras alive)
        if ctx.input(|i| i.viewport().close_requested()) && !self.exiting && self.tray.is_some() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }

        self.poll_events(ctx);
        self.show_header(ctx);

        // Main workspace
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(16.0, 14.0)),
            )
            .show(ctx, |ui| match self.active_tab {
                StationTab::Scanner => self.show_scanner_tab(ui),
                StationTab::Camera => self.camera_panel.show(ctx, ui),
            });

        self.show_disconnect_modal(ctx);

        // Repaint cadence: ~30 FPS while camera streaming, ~8 FPS otherwise for snappy tray events
        if self.camera_panel.has_active_streams() {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.camera_panel.shutdown();
        self.scanner.stop();
    }
}

fn create_tray(
    auto_open: bool,
    startup: bool,
    hide_startup: bool,
) -> Result<TrayHandles, String> {
    let menu = Menu::new();
    let item_header = MenuItem::new("VietSage Trạm lễ tân (Đang chạy)", false, None);
    let item_open = MenuItem::new("Mở VietSage Trạm lễ tân", true, None);
    let item_tab_scanner = MenuItem::new("Tab Máy quét CCCD", true, None);
    let item_tab_camera = MenuItem::new("Tab Camera", true, None);
    let item_connect = MenuItem::new("Kết nối trạm VietSage", true, None);
    let item_auto_open = CheckMenuItem::new("Tự mở VietSage khi vào ca", true, auto_open, None);
    let item_account_connect = MenuItem::new("Liên kết tài khoản VietSage", true, None);
    let item_account_logout = MenuItem::new("Đăng xuất tài khoản VietSage", true, None);
    let item_check_hn212 = MenuItem::new("Kiểm tra kết nối HN-212", true, None);
    let item_startup = CheckMenuItem::new("Khởi động cùng Windows", !hide_startup, startup, None);
    let item_disconnect = MenuItem::new("Hủy ghép nối trạm", true, None);
    let item_exit = MenuItem::new("Thoát (Dừng camera & giữ ghép nối)", true, None);

    let _ = menu.append(&item_header);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_open);
    let _ = menu.append(&item_tab_scanner);
    let _ = menu.append(&item_tab_camera);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_connect);
    let _ = menu.append(&item_auto_open);
    let _ = menu.append(&item_account_connect);
    let _ = menu.append(&item_account_logout);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_check_hn212);
    if !hide_startup {
        let _ = menu.append(&item_startup);
    }
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&item_disconnect);
    let _ = menu.append(&item_exit);

    let (rgba, w, h) = app_icon_rgba();
    let icon = Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("VietSage · Trạm lễ tân (CCCD + Camera)")
        .with_icon(icon)
        .build()
        .map_err(|e| e.to_string())?;

    Ok(TrayHandles {
        _tray: tray,
        id_open: item_open.id().clone(),
        id_tab_scanner: item_tab_scanner.id().clone(),
        id_tab_camera: item_tab_camera.id().clone(),
        id_connect: item_connect.id().clone(),
        id_auto_open: item_auto_open.id().clone(),
        item_auto_open,
        id_account_connect: item_account_connect.id().clone(),
        id_account_logout: item_account_logout.id().clone(),
        id_check_hn212: item_check_hn212.id().clone(),
        id_startup: item_startup.id().clone(),
        item_startup,
        id_disconnect: item_disconnect.id().clone(),
        id_exit: item_exit.id().clone(),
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
