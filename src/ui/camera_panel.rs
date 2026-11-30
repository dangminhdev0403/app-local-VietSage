//! In-place egui Camera workspace embedded inside StationWindow.

use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, ColorImage, CursorIcon, Layout, Margin, Pos2, Rect, Rounding,
    Sense, Stroke, TextureHandle, TextureOptions, Vec2,
};
use uuid::Uuid;

use crate::camera::capture::probe_rtsp;
use crate::camera::geometry::{app_root_dir, foot, Zone, HEIGHT, WIDTH};
use crate::camera::outbox::CameraOutbox;
use crate::camera::profiles::{
    load_profiles, save_profiles, validate_rtsp_url, CameraProfile,
};
use crate::camera::relay::{register_stream, remove_stream, stream_name};
use crate::camera::runtime::{CameraRuntime, CameraState};
use crate::ui::theme::{
    action_button, card_frame, confirm_modal, count_badge, font_regular, font_semibold,
    hairline_divider, modal_frame, notice_banner, paint_modal_backdrop, paint_status_dot,
    paint_vertical_gradient_pill, paint_viewfinder_corners, rt_bold, rt_regular, rt_semibold,
    section_accent_bar, segmented_item, status_pill, toggle_switch, ButtonVariant, StatusTone,
    AMBER_INK, AMBER_SOFT, BORDER, BOX_OUTSIDE, CHAMPAGNE_GOLD, DANGER, DANGER_BORDER, DANGER_DOT,
    DANGER_INK, DANGER_SOFT, DEEP_FOREST, GREEN_BORDER, GREEN_INK, GREEN_SOFT, INK, MUTED, STAGE,
    STAGE_BORDER, STAGE_IDLE_BOTTOM, STAGE_IDLE_TOP, SUBTLE, SURFACE, SURFACE_HOVER,
    SURFACE_SUBTLE, ZONE_COLOR,
};

const RELAY_URL: &str = "rtsp://127.0.0.1:8554/";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn mode_label(mode: &str) -> &'static str {
    match mode {
        "rtsp" | "rtsp_direct" => "RTSP",
        "demo" => "Video mẫu",
        "phone" => "Camera điện thoại (scrcpy)",
        _ => "Cần cập nhật nguồn",
    }
}

fn mode_short_label(mode: &str) -> &'static str {
    match mode {
        "rtsp" | "rtsp_direct" => "Luồng RTSP",
        "demo" => "Video mẫu",
        "phone" => "Điện thoại (scrcpy)",
        _ => "Chưa cấu hình",
    }
}

const fn state_tone(st: CameraState) -> StatusTone {
    match st {
        CameraState::Live => StatusTone::Success,
        CameraState::Connecting | CameraState::Stopping => StatusTone::Warning,
        CameraState::Error => StatusTone::Danger,
        CameraState::Idle => StatusTone::Neutral,
    }
}

enum BgMessage {
    RtspStarted {
        camera_id: String,
        result: Result<String, String>,
    },
    ProbeFinished {
        stream_value: String,
        message: String,
    },
    RelaySaved {
        camera_id: String,
        error: Option<String>,
    },
}

struct ProfileDialogState {
    editing_id: Option<String>,
    original_mode: Option<String>,
    original_stream: Option<String>,
    original_area: String,
    original_zones: Option<(Zone, Zone)>,
    original_region: Option<Zone>,
    name: String,
    mode_choice: String,
    stream: String,
    reveal: bool,
    probing: bool,
    saving: bool,
    confirm_delete: bool,
    notice: String,
    notice_tone: StatusTone,
}

enum ConfirmAction {
    ResetCounter,
    ChangeRegion(Option<Zone>),
}

pub struct CameraPanel {
    settings_path: PathBuf,
    outbox: Option<Arc<CameraOutbox>>,
    config_error: bool,
    profile_order: Vec<String>,
    profiles: HashMap<String, CameraProfile>,
    cameras: HashMap<String, CameraRuntime>,
    selected_id: Option<String>,
    pending_rtsp: HashSet<String>,
    relay_proc: Option<Child>,

    editing_region: bool,
    draft_region: Option<Zone>,
    drag_origin: Option<(i32, i32)>,
    drag_end: Option<(i32, i32)>,

    status_text: String,
    outbox_pending: Option<i64>,
    last_outbox_refresh: Instant,

    texture: Option<TextureHandle>,
    last_rendered_camera: Option<String>,
    last_rendered_frame: u64,

    dialog: Option<ProfileDialogState>,
    confirm_action: Option<ConfirmAction>,

    bg_tx: mpsc::Sender<BgMessage>,
    bg_rx: Receiver<BgMessage>,
}

impl CameraPanel {
    #[must_use]
    pub fn new(settings_path: PathBuf, outbox: Option<Arc<CameraOutbox>>) -> Self {
        let (bg_tx, bg_rx) = mpsc::channel();
        let mut config_error = false;
        let loaded = match load_profiles(&settings_path) {
            Ok(p) => p,
            Err(_) => {
                config_error = true;
                Vec::new()
            }
        };

        let mut profile_order = Vec::with_capacity(loaded.len());
        let mut profiles = HashMap::with_capacity(loaded.len());
        let mut cameras = HashMap::with_capacity(loaded.len());
        for p in loaded {
            let id = p.id.clone();
            profile_order.push(id.clone());
            cameras.insert(id.clone(), CameraRuntime::new(id.clone(), outbox.clone()));
            profiles.insert(id, p);
        }

        let first = profile_order.first().cloned();
        let mut panel = Self {
            settings_path,
            outbox,
            config_error,
            profile_order,
            profiles,
            cameras,
            selected_id: first,
            pending_rtsp: HashSet::new(),
            relay_proc: None,
            editing_region: false,
            draft_region: None,
            drag_origin: None,
            drag_end: None,
            status_text: String::new(),
            outbox_pending: None,
            last_outbox_refresh: Instant::now() - Duration::from_secs(10),
            texture: None,
            last_rendered_camera: None,
            last_rendered_frame: 0,
            dialog: None,
            confirm_action: None,
            bg_tx,
            bg_rx,
        };
        panel.refresh_status_text();
        panel.refresh_outbox_count();
        panel
    }

    #[must_use]
    pub fn live_camera_count(&self) -> usize {
        self.cameras
            .values()
            .filter(|c| c.state == CameraState::Live)
            .count()
    }

    #[must_use]
    pub fn total_camera_count(&self) -> usize {
        self.profile_order.len()
    }

    #[must_use]
    pub fn outbox_pending_count(&self) -> Option<i64> {
        self.outbox_pending
    }

    pub fn cancel_edit(&mut self) {
        if self.editing_region {
            self.finish_edit();
            self.refresh_status_text();
        }
    }

    fn finish_edit(&mut self) {
        self.editing_region = false;
        self.draft_region = None;
        self.drag_origin = None;
        self.drag_end = None;
    }

    fn camera_state(&self, id: &str) -> CameraState {
        if self.pending_rtsp.contains(id) {
            CameraState::Connecting
        } else {
            self.cameras
                .get(id)
                .map_or(CameraState::Idle, |c| c.state)
        }
    }

    fn refresh_outbox_count(&mut self) {
        self.last_outbox_refresh = Instant::now();
        self.outbox_pending = self.outbox.as_ref().and_then(|o| o.pending_count().ok());
    }

    fn refresh_status_text(&mut self) {
        if self.config_error {
            self.status_text =
                "Không đọc được cấu hình camera. Kiểm tra tệp camera_settings.json.".to_string();
            return;
        }
        let Some(ref id) = self.selected_id else {
            self.status_text = "Bấm Thêm để cấu hình camera mới.".to_string();
            return;
        };
        let Some(profile) = self.profiles.get(id) else {
            return;
        };
        let st = self.camera_state(id);
        match st {
            CameraState::Live => {
                self.status_text = match profile.mode.as_str() {
                    "demo" => "Video mẫu · ONNX CPU.".to_string(),
                    "phone" => {
                        "Giữ số người đồng thời lớn nhất, đặt đợt mới sau 60s trống.".to_string()
                    }
                    _ => "Đang đếm lượt (ONNX CPU tách tiến trình).".to_string(),
                };
            }
            CameraState::Idle => {
                self.status_text = match profile.mode.as_str() {
                    "ezviz" => "Mở Cấu hình và nhập URL RTSP để dùng camera này.".to_string(),
                    "rtsp" => "PC cần truy cập được mạng chứa camera.".to_string(),
                    "rtsp_direct" => {
                        "PC cần truy cập được địa chỉ RTSP của camera hoặc đầu ghi.".to_string()
                    }
                    "demo" => "Video mẫu để thử nhận diện ONNX và chỉnh vùng.".to_string(),
                    "phone" => {
                        "Bật Gỡ lỗi USB hoặc ghép đôi Gỡ lỗi không dây trên Android."
                            .to_string()
                    }
                    _ => String::new(),
                };
            }
            CameraState::Connecting | CameraState::Stopping | CameraState::Error => {
                if self.pending_rtsp.contains(id) {
                    self.status_text = "Đang khởi động go2rtc…".to_string();
                } else if let Some(cam) = self.cameras.get(id) {
                    self.status_text = cam.message.clone();
                }
            }
        }
    }

    fn ensure_relay(&mut self) -> Result<bool, String> {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1984));
        if TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok() {
            return Ok(true);
        }
        let go2rtc = app_root_dir().join("go2rtc").join("go2rtc.exe");
        let cfg = go2rtc.with_extension("yaml");
        if !(go2rtc.is_file() && cfg.is_file()) {
            return Err("Không khởi động được go2rtc.".to_string());
        }
        let need_spawn = match self.relay_proc.as_mut() {
            None => true,
            Some(child) => child.try_wait().ok().flatten().is_some(),
        };
        if need_spawn {
            let mut cmd = Command::new(&go2rtc);
            cmd.args(["-config", "go2rtc.yaml"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if let Some(dir) = go2rtc.parent() {
                cmd.current_dir(dir);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(CREATE_NO_WINDOW);
            }
            let child = cmd
                .spawn()
                .map_err(|_| "Không khởi động được go2rtc.".to_string())?;
            self.relay_proc = Some(child);
        }
        Ok(false)
    }

    fn persist_profiles(&self) -> Result<(), String> {
        let ordered: Vec<CameraProfile> = self
            .profile_order
            .iter()
            .filter_map(|id| self.profiles.get(id).cloned())
            .collect();
        save_profiles(&self.settings_path, &ordered)
    }

    fn toggle_selected(&mut self) {
        let Some(key) = self.selected_id.clone() else {
            return;
        };
        if self.pending_rtsp.contains(&key) {
            return;
        }
        let Some(profile) = self.profiles.get(&key).cloned() else {
            return;
        };
        let is_running = self
            .cameras
            .get(&key)
            .is_some_and(|c| c.session.is_some());
        if is_running {
            if let Some(cam) = self.cameras.get_mut(&key) {
                cam.stop();
            }
        } else if matches!(profile.mode.as_str(), "rtsp" | "rtsp_direct") {
            match self.ensure_relay() {
                Ok(ready) => {
                    self.pending_rtsp.insert(key.clone());
                    let tx = self.bg_tx.clone();
                    let cam_id = key;
                    let mode = profile.mode;
                    let stream = profile.stream;
                    thread::spawn(move || {
                        if !ready {
                            thread::sleep(Duration::from_millis(700));
                        }
                        let result = if mode == "rtsp_direct" {
                            stream_name(&cam_id).and_then(|n| register_stream(&n, &stream))
                        } else {
                            Ok(format!("{RELAY_URL}{stream}"))
                        };
                        let _ = tx.send(BgMessage::RtspStarted {
                            camera_id: cam_id,
                            result,
                        });
                    });
                }
                Err(err) => {
                    if let Some(cam) = self.cameras.get_mut(&key) {
                        cam.state = CameraState::Error;
                        cam.message = err;
                    }
                }
            }
        } else if matches!(profile.mode.as_str(), "demo" | "phone" | "ezviz")
            && let Some(cam) = self.cameras.get_mut(&key)
        {
            cam.start(&profile.mode, "");
        }
        self.refresh_status_text();
    }

    fn poll_background(&mut self) {
        loop {
            match self.bg_rx.try_recv() {
                Ok(BgMessage::RtspStarted { camera_id, result }) => {
                    self.pending_rtsp.remove(&camera_id);
                    if let Some(cam) = self.cameras.get_mut(&camera_id) {
                        match result {
                            Ok(endpoint) => cam.start("rtsp", &endpoint),
                            Err(err) => {
                                cam.state = CameraState::Error;
                                cam.message = err;
                            }
                        }
                    }
                    if self.selected_id.as_deref() == Some(camera_id.as_str()) {
                        self.refresh_status_text();
                    }
                }
                Ok(BgMessage::ProbeFinished {
                    stream_value,
                    message,
                }) => {
                    if let Some(ref mut dlg) = self.dialog {
                        dlg.probing = false;
                        if dlg.mode_choice == "rtsp" && dlg.stream.trim() == stream_value {
                            dlg.notice_tone = if message.contains("thành công")
                                || message.contains("OK")
                                || message.contains("Đọc được")
                            {
                                StatusTone::Success
                            } else {
                                StatusTone::Warning
                            };
                            dlg.notice = message;
                        }
                    }
                }
                Ok(BgMessage::RelaySaved { camera_id, error }) => {
                    self.dialog = None;
                    self.selected_id = Some(camera_id);
                    if let Some(err) = error {
                        self.status_text = format!("Đã lưu camera. {err} Bấm Bắt đầu để thử lại.");
                    } else {
                        self.status_text = "Đã lưu và đăng ký luồng với go2rtc.".to_string();
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        let mut count_changed = false;
        let keys = self.profile_order.clone();
        for key in keys {
            let selected = self.selected_id.as_deref() == Some(key.as_str());
            let region = self.profiles.get(&key).and_then(|p| p.region);
            let paused = selected && self.editing_region;
            let poll_out = self.cameras.get_mut(&key).map(|cam| {
                let prev_total = cam.counter.total();
                let prev_state = cam.state;
                let prev_msg = cam.message.clone();
                let changed = cam.poll(region, paused);
                let delta_total = cam.counter.total() != prev_total;
                let state_or_msg_changed = prev_state != cam.state || prev_msg != cam.message;
                let is_live = cam.state == CameraState::Live;
                (changed, delta_total, state_or_msg_changed, is_live)
            });
            if let Some((changed, delta_total, state_or_msg_changed, is_live)) = poll_out {
                if delta_total {
                    count_changed = true;
                }
                if selected && changed {
                    if self.editing_region && !is_live {
                        self.finish_edit();
                    }
                    if !self.editing_region && state_or_msg_changed {
                        self.refresh_status_text();
                    }
                }
            }
        }

        if count_changed || self.last_outbox_refresh.elapsed() >= Duration::from_secs(2) {
            self.refresh_outbox_count();
        }
    }

    #[must_use]
    pub fn has_active_streams(&self) -> bool {
        !self.pending_rtsp.is_empty()
            || self.cameras.values().any(|c| c.session.is_some())
            || self
                .dialog
                .as_ref()
                .is_some_and(|d| d.probing || d.saving)
    }

    pub fn show(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        self.poll_background();

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.confirm_action.is_some() {
                self.confirm_action = None;
            } else if self.dialog.as_ref().is_some_and(|d| !d.saving) {
                self.dialog = None;
            } else {
                self.cancel_edit();
            }
        }

        egui::SidePanel::left("camera_sidebar")
            .exact_width(232.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(card_frame(14.0))
            .show_inside(ui, |ui| {
                self.show_sidebar(ui);
            });

        egui::SidePanel::right("camera_counter_panel")
            .exact_width(222.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(card_frame(14.0))
            .show_inside(ui, |ui| {
                self.show_counter_panel(ui);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().inner_margin(Margin::symmetric(12.0, 0.0)))
            .show_inside(ui, |ui| {
                egui::TopBottomPanel::top("camera_toolbar_slot")
                    .show_separator_line(false)
                    .frame(egui::Frame::none().inner_margin(Margin {
                        left: 0.0,
                        right: 0.0,
                        top: 0.0,
                        bottom: 10.0,
                    }))
                    .show_inside(ui, |ui| {
                        self.show_toolbar(ui);
                    });

                if !self.status_text.is_empty() {
                    egui::TopBottomPanel::bottom("camera_footer_slot")
                        .show_separator_line(false)
                        .frame(egui::Frame::none().inner_margin(Margin {
                            left: 0.0,
                            right: 0.0,
                            top: 10.0,
                            bottom: 0.0,
                        }))
                        .show_inside(ui, |ui| {
                            self.show_status_footer(ui);
                        });
                }

                egui::CentralPanel::default()
                    .frame(egui::Frame::none())
                    .show_inside(ui, |ui| {
                        self.show_canvas(ctx, ui);
                    });
            });

        self.show_profile_dialog(ctx);
        self.show_confirm_dialog(ctx);
    }

    fn show_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            section_accent_bar(ui);
            ui.add_space(4.0);
            ui.label(rt_semibold("Camera", 14.5, INK));
            count_badge(ui, self.profile_order.len());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let can_add = !self.config_error && !self.editing_region;
                if action_button(
                    ui,
                    "+ Thêm",
                    ButtonVariant::Primary,
                    can_add,
                    Some(74.0),
                    30.0,
                )
                .clicked()
                {
                    self.open_profile_dialog(None);
                }
            });
        });

        ui.add_space(10.0);
        hairline_divider(ui);
        ui.add_space(8.0);

        if self.profile_order.is_empty() {
            ui.add_space(28.0);
            ui.vertical_centered(|ui| {
                ui.label(rt_semibold("Chưa có camera", 13.5, INK));
                ui.add_space(6.0);
                if !self.config_error
                    && action_button(
                        ui,
                        "Thêm camera đầu tiên",
                        ButtonVariant::Secondary,
                        !self.editing_region,
                        Some(176.0),
                        34.0,
                    )
                    .clicked()
                {
                    self.open_profile_dialog(None);
                }
            });
            return;
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let order = self.profile_order.clone();
                for id in order {
                    let Some(profile) = self.profiles.get(&id) else {
                        continue;
                    };
                    let selected = self.selected_id.as_deref() == Some(id.as_str());
                    let st = self.camera_state(&id);
                    let tone = state_tone(st);
                    let count = self.cameras.get(&id).map_or(0, |c| c.counter.total());

                    let row_w = ui.available_width();
                    let row_h = 54.0;
                    let (rect, response) = ui
                        .allocate_exact_size(Vec2::new(row_w, row_h), Sense::click())
                        .pipe_cursor();

                    let (fill, stroke) = if selected {
                        (GREEN_SOFT, Stroke::new(1.0_f32, GREEN_BORDER))
                    } else if response.hovered() {
                        (SURFACE_HOVER, Stroke::new(1.0_f32, BORDER))
                    } else {
                        (SURFACE, Stroke::new(1.0_f32, Color32::TRANSPARENT))
                    };

                    let painter = ui.painter();
                    painter.rect(rect, Rounding::same(8.0), fill, stroke);

                    // Top row: dot + camera name + state/count
                    let dot_center = Pos2::new(rect.left() + 14.0, rect.top() + 19.0);
                    paint_status_dot(painter, dot_center, tone, st == CameraState::Live);

                    let (_, _, _, state_color) = tone.colors();
                    let right_text = if st == CameraState::Live && count > 0 {
                        format!("{count} lượt")
                    } else {
                        st.label_vi().to_string()
                    };
                    let right_galley = painter.layout_no_wrap(
                        right_text,
                        font_semibold(12.0),
                        if st == CameraState::Live {
                            GREEN_INK
                        } else {
                            state_color
                        },
                    );
                    let right_x = rect.right() - 10.0 - right_galley.size().x;
                    painter.galley(
                        Pos2::new(right_x, rect.top() + 12.0),
                        right_galley,
                        state_color,
                    );

                    let max_name_w = (right_x - (rect.left() + 26.0) - 8.0).max(40.0);
                    let mut name_galley = painter.layout_no_wrap(
                        profile.name.clone(),
                        font_semibold(13.5),
                        INK,
                    );
                    if name_galley.size().x > max_name_w {
                        let clipped = truncate_chars(&profile.name, 16);
                        name_galley = painter.layout_no_wrap(clipped, font_semibold(13.5), INK);
                    }
                    painter.galley(
                        Pos2::new(rect.left() + 26.0, rect.top() + 10.0),
                        name_galley,
                        INK,
                    );

                    // Bottom row: source kind
                    painter.text(
                        Pos2::new(rect.left() + 26.0, rect.top() + 33.0),
                        Align2::LEFT_TOP,
                        mode_short_label(&profile.mode),
                        font_regular(12.0),
                        MUTED,
                    );

                    if response.clicked() && !selected {
                        if self.editing_region {
                            self.status_text =
                                "Lưu hoặc hủy vùng đang chỉnh trước khi đổi camera.".to_string();
                        } else {
                            self.selected_id = Some(id);
                            self.refresh_status_text();
                        }
                    }
                    ui.add_space(4.0);
                }
            });
    }

    fn show_toolbar(&mut self, ui: &mut egui::Ui) {
        let selected = self.selected_id.clone();
        let profile = selected
            .as_ref()
            .and_then(|id| self.profiles.get(id).cloned());
        let st = selected.as_ref().map(|id| self.camera_state(id));
        let busy = selected.as_ref().is_some_and(|id| {
            self.pending_rtsp.contains(id)
                || self.cameras.get(id).is_some_and(|c| c.session.is_some())
        });

        card_frame(12.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                if let Some(state) = st {
                    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                    paint_status_dot(
                        ui.painter(),
                        dot_rect.center(),
                        state_tone(state),
                        state == CameraState::Live,
                    );
                }
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    let name = profile
                        .as_ref()
                        .map_or("Chưa có camera", |p| p.name.as_str());
                    ui.label(rt_semibold(name, 15.0, INK));
                    if let Some(ref p) = profile {
                        ui.label(rt_regular(
                            format!("{} · ONNX CPU", mode_label(&p.mode)),
                            12.0,
                            MUTED,
                        ));
                    }
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let can_toggle = profile.is_some()
                        && st != Some(CameraState::Stopping)
                        && !selected
                            .as_ref()
                            .is_some_and(|id| self.pending_rtsp.contains(id))
                        && !(st == Some(CameraState::Error) && busy)
                        && !self.editing_region;
                    let (toggle_label, toggle_variant) = if busy {
                        ("Dừng", ButtonVariant::Danger)
                    } else {
                        ("Bắt đầu", ButtonVariant::Primary)
                    };
                    if action_button(
                        ui,
                        toggle_label,
                        toggle_variant,
                        can_toggle,
                        Some(92.0),
                        34.0,
                    )
                    .clicked()
                    {
                        self.toggle_selected();
                    }

                    ui.add_space(4.0);
                    let can_config =
                        profile.is_some() && !busy && !self.editing_region && !self.config_error;
                    let cfg_resp = action_button(
                        ui,
                        "Cấu hình",
                        ButtonVariant::Secondary,
                        can_config,
                        Some(92.0),
                        34.0,
                    );
                    if cfg_resp.clicked() {
                        self.open_profile_dialog(profile.as_ref());
                    } else if !can_config && busy {
                        cfg_resp.on_hover_text("Dừng camera để chỉnh cấu hình");
                    }
                });
            });
        });
    }

    fn show_status_footer(&self, ui: &mut egui::Ui) {
        let selected_state = self.selected_id.as_deref().map(|id| self.camera_state(id));
        let tone = if self.config_error || selected_state == Some(CameraState::Error) {
            StatusTone::Danger
        } else if self.editing_region || selected_state == Some(CameraState::Connecting) {
            StatusTone::Warning
        } else if selected_state == Some(CameraState::Live) {
            StatusTone::Success
        } else {
            StatusTone::Neutral
        };
        let text_color = if tone == StatusTone::Danger {
            DANGER_INK
        } else {
            MUTED
        };

        egui::Frame::none()
            .fill(SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(12.0))
            .inner_margin(Margin::symmetric(12.0, 8.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                    paint_status_dot(ui.painter(), dot_rect.center(), tone, false);
                    ui.label(rt_regular(&self.status_text, 12.5, text_color));
                });
            });
    }

    fn show_counter_panel(&mut self, ui: &mut egui::Ui) {
        let selected = self.selected_id.clone();
        let state_val = selected.as_ref().map(|id| self.camera_state(id));
        let total_val = selected
            .as_ref()
            .and_then(|id| self.cameras.get(id))
            .map(|c| c.counter.total());
        let region = selected
            .as_ref()
            .and_then(|id| self.profiles.get(id))
            .and_then(|p| p.region);

        // Header + live pill
        ui.horizontal(|ui| {
            section_accent_bar(ui);
            ui.add_space(4.0);
            ui.label(rt_semibold("Lượt ra/vào", 14.5, INK));
            if let Some(st) = state_val {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    status_pill(ui, state_tone(st), st.label_vi());
                });
            }
        });

        ui.add_space(10.0);

        // Recessed metric tile
        egui::Frame::none()
            .fill(SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(10.0))
            .inner_margin(Margin::same(12.0))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                let count_str = total_val.map_or_else(|| "—".to_string(), |v| v.to_string());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(rt_bold(count_str, 34.0, INK));
                    if total_val.is_some() {
                        ui.label(rt_regular("lượt", 13.0, MUTED));
                    }
                });

                ui.add_space(6.0);
                hairline_divider(ui);
                ui.add_space(8.0);

                let (outbox_val, outbox_color) = match (&self.outbox, self.outbox_pending) {
                    (None, _) => ("Tắt".to_string(), SUBTLE),
                    (Some(_), Some(0)) => ("0".to_string(), GREEN_INK),
                    (Some(_), Some(c)) => (c.to_string(), AMBER_INK),
                    (Some(_), None) => ("Lỗi đọc".to_string(), DANGER_INK),
                };
                ui.horizontal(|ui| {
                    ui.label(rt_regular("Hàng đợi gửi", 12.5, MUTED));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(rt_semibold(outbox_val, 12.5, outbox_color));
                    });
                });
            });

        ui.add_space(14.0);
        hairline_divider(ui);
        ui.add_space(12.0);

        // Counting scope selector (segmented, zero duplicate labels)
        ui.label(rt_semibold("Phạm vi đếm", 13.5, INK));
        ui.add_space(8.0);

        let is_region_mode = self.editing_region || region.is_some();
        let can_select_full =
            selected.is_some() && !self.editing_region && !self.config_error;
        let can_start_edit =
            state_val == Some(CameraState::Live) && !self.editing_region && !self.config_error;

        egui::Frame::none()
            .fill(SURFACE_SUBTLE)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(18.0))
            .inner_margin(Margin::same(3.0))
            .show(ui, |ui| {
                let inner_w = ui.available_width();
                let item_w = ((inner_w - 3.0) * 0.5).max(60.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 3.0;
                    if segmented_item(
                        ui,
                        "Toàn bộ",
                        !is_region_mode && selected.is_some(),
                        can_select_full,
                        item_w,
                        30.0,
                        None,
                    )
                    .clicked()
                        && region.is_some()
                    {
                        self.request_save_region(None);
                    }

                    let zone_resp = segmented_item(
                        ui,
                        "Khoanh vùng",
                        is_region_mode,
                        can_start_edit || is_region_mode,
                        item_w,
                        30.0,
                        None,
                    );
                    if zone_resp.clicked() && can_start_edit {
                        self.begin_region_edit(region);
                    } else if !can_start_edit && !self.editing_region {
                        zone_resp.on_hover_text("Bắt đầu camera để khoanh vùng");
                    }
                });
            });

        if region.is_some() && !self.editing_region {
            ui.add_space(8.0);
            let w = ui.available_width();
            let edit_resp = action_button(
                ui,
                "Vẽ lại vùng đếm",
                ButtonVariant::Secondary,
                can_start_edit,
                Some(w),
                32.0,
            );
            if edit_resp.clicked() {
                self.begin_region_edit(region);
            } else if !can_start_edit {
                edit_resp.on_hover_text("Bắt đầu camera để chỉnh vùng");
            }
        }

        if self.editing_region {
            ui.add_space(10.0);
            notice_banner(
                ui,
                StatusTone::Warning,
                "Kéo chuột trên hình để vẽ vùng đếm.",
                false,
            );
            ui.add_space(8.0);
            let avail_w = ui.available_width();
            let half_w = ((avail_w - 6.0) * 0.5).max(60.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                if action_button(
                    ui,
                    "Lưu vùng",
                    ButtonVariant::Primary,
                    self.draft_region.is_some(),
                    Some(half_w),
                    32.0,
                )
                .clicked()
                    && let Some(draft) = self.draft_region
                {
                    self.request_save_region(Some(draft));
                }
                if action_button(
                    ui,
                    "Hủy",
                    ButtonVariant::Secondary,
                    true,
                    Some(half_w),
                    32.0,
                )
                .clicked()
                {
                    self.cancel_edit();
                }
            });
        }

        // Bottom-pinned counter reset
        ui.with_layout(Layout::bottom_up(Align::Center), |ui| {
            let full_w = ui.available_width();
            let can_reset = total_val.unwrap_or(0) > 0 && !self.editing_region;
            if action_button(
                ui,
                "Đặt lại số đếm",
                ButtonVariant::DangerSoft,
                can_reset,
                Some(full_w),
                34.0,
            )
            .clicked()
            {
                self.confirm_action = Some(ConfirmAction::ResetCounter);
            }
            ui.add_space(10.0);
            hairline_divider(ui);
        });
    }

    fn begin_region_edit(&mut self, region: Option<Zone>) {
        self.editing_region = true;
        self.draft_region = region;
        self.status_text =
            "Kéo chuột trên hình để chọn vùng đếm. Camera tạm ngừng đếm khi chỉnh.".to_string();
    }

    fn show_canvas(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let available = ui.available_size();
        let (rect, mut response) = ui.allocate_exact_size(available, Sense::drag());
        if self.editing_region {
            response = response.on_hover_cursor(CursorIcon::Crosshair);
        }
        let painter = ui.painter_at(rect);

        let Some(selected_id) = self.selected_id.clone() else {
            paint_canvas_placeholder(
                &painter,
                rect,
                StatusTone::Neutral,
                "Chưa có camera nào",
                Some("Bấm + Thêm ở cột trái để cấu hình"),
            );
            return;
        };

        let frame_ready = self
            .cameras
            .get(&selected_id)
            .and_then(|c| c.frame_bytes.as_ref())
            .is_some_and(|b| b.len() == (WIDTH as usize) * (HEIGHT as usize) * 3);

        if !frame_ready {
            let st = self.camera_state(&selected_id);
            let (tone, title, hint) = match st {
                CameraState::Connecting => (StatusTone::Warning, "Đang kết nối camera…", None),
                CameraState::Stopping => (StatusTone::Warning, "Đang dừng luồng…", None),
                CameraState::Error => (
                    StatusTone::Danger,
                    "Không nhận được tín hiệu",
                    Some("Kiểm tra kết nối rồi bấm Bắt đầu"),
                ),
                _ => (
                    StatusTone::Neutral,
                    "Camera đang dừng",
                    Some("Bấm Bắt đầu để xem trực tiếp"),
                ),
            };
            paint_canvas_placeholder(&painter, rect, tone, title, hint);
            return;
        }

        painter.rect(
            rect,
            Rounding::same(12.0),
            STAGE,
            Stroke::new(1.0_f32, STAGE_BORDER),
        );

        if let Some(cam) = self.cameras.get(&selected_id) {
            let needs_upload = self.texture.is_none()
                || self.last_rendered_camera.as_deref() != Some(selected_id.as_str())
                || self.last_rendered_frame != cam.frame_number;
            if needs_upload && let Some(ref rgb) = cam.frame_bytes {
                let img = ColorImage::from_rgb([WIDTH as usize, HEIGHT as usize], rgb);
                match &mut self.texture {
                    Some(tex) => tex.set(img, TextureOptions::LINEAR),
                    None => {
                        self.texture =
                            Some(ctx.load_texture("camera_preview", img, TextureOptions::LINEAR));
                    }
                }
                self.last_rendered_camera = Some(selected_id.clone());
                self.last_rendered_frame = cam.frame_number;
            }
        }

        let ratio = (rect.width() / WIDTH as f32).min(rect.height() / HEIGHT as f32);
        let draw_w = (WIDTH as f32 * ratio).max(1.0);
        let draw_h = (HEIGHT as f32 * ratio).max(1.0);
        let vp_left = rect.left() + (rect.width() - draw_w) * 0.5;
        let vp_top = rect.top() + (rect.height() - draw_h) * 0.5;
        let vp = Rect::from_min_size(Pos2::new(vp_left, vp_top), Vec2::new(draw_w, draw_h));

        if let Some(ref tex) = self.texture {
            painter.image(
                tex.id(),
                vp,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
        }

        let to_screen = |x: i32, y: i32| -> Pos2 {
            Pos2::new(
                vp.left() + (x as f32) * vp.width() / (WIDTH as f32),
                vp.top() + (y as f32) * vp.height() / (HEIGHT as f32),
            )
        };
        let to_frame = |pos: Pos2, clamp: bool| -> Option<(i32, i32)> {
            let fx = ((pos.x - vp.left()) * (WIDTH as f32) / vp.width()).round() as i32;
            let fy = ((pos.y - vp.top()) * (HEIGHT as f32) / vp.height()).round() as i32;
            if !clamp && !((0..=WIDTH).contains(&fx) && (0..=HEIGHT).contains(&fy)) {
                return None;
            }
            Some((fx.clamp(0, WIDTH), fy.clamp(0, HEIGHT)))
        };

        if self.editing_region {
            if response.drag_started() {
                if let Some(pos) = response.interact_pointer_pos() {
                    let pt = to_frame(pos, false);
                    self.drag_origin = pt;
                    self.drag_end = pt;
                }
            } else if response.dragged() && self.drag_origin.is_some() {
                if let Some(pos) = response.interact_pointer_pos() {
                    self.drag_end = to_frame(pos, true);
                }
            } else if response.drag_stopped() && self.drag_origin.is_some() {
                if let (Some((x1, y1)), Some((x2, y2))) = (self.drag_origin, self.drag_end) {
                    let z = Zone {
                        left: x1.min(x2),
                        top: y1.min(y2),
                        right: x1.max(x2),
                        bottom: y1.max(y2),
                    };
                    if z.right - z.left < 24 || z.bottom - z.top < 24 {
                        self.status_text = "Vùng quá nhỏ. Hãy kéo để vẽ vùng lớn hơn.".to_string();
                    } else {
                        self.draft_region = Some(z);
                        self.status_text = "Bấm Lưu vùng để áp dụng.".to_string();
                    }
                }
                self.drag_origin = None;
                self.drag_end = None;
            }
        }

        let active_drag_rect = match (self.drag_origin, self.drag_end) {
            (Some((x1, y1)), Some((x2, y2))) => Some(Rect::from_min_max(
                to_screen(x1.min(x2), y1.min(y2)),
                to_screen(x1.max(x2), y1.max(y2)),
            )),
            _ => None,
        };

        let region = if self.editing_region {
            self.draft_region
        } else {
            self.profiles.get(&selected_id).and_then(|p| p.region)
        };
        let highlight_rect = active_drag_rect.or_else(|| {
            region.map(|r| Rect::from_min_max(to_screen(r.left, r.top), to_screen(r.right, r.bottom)))
        });

        if let Some(r_rect) = highlight_rect {
            if self.editing_region {
                paint_outside_scrim(&painter, vp, r_rect);
            }
            painter.rect_stroke(r_rect, Rounding::ZERO, Stroke::new(2.0_f32, ZONE_COLOR));
            paint_corner_brackets(&painter, r_rect, ZONE_COLOR);
        }

        if !self.editing_region
            && let Some(cam) = self.cameras.get(&selected_id)
        {
            for &b in cam.boxes.values() {
                let (fx, fy) = foot(b);
                let inside = region.is_none_or(|r| r.contains(fx, fy));
                let color = if inside { ZONE_COLOR } else { BOX_OUTSIDE };
                let b_rect = Rect::from_min_max(to_screen(b[0], b[1]), to_screen(b[2], b[3]));
                painter.rect_stroke(b_rect, Rounding::same(2.0), Stroke::new(2.0_f32, color));
                painter.circle_filled(to_screen(fx, fy), 4.0, color);
            }
        }

        // Subtle floating live / edit badge in top-left of viewport
        let (badge_tone, badge_label) = if self.editing_region {
            (StatusTone::Warning, "ĐANG KHOANH VÙNG")
        } else {
            (StatusTone::Success, "TRỰC TIẾP")
        };
        paint_canvas_badge(&painter, rect, badge_tone, badge_label);
    }

    fn request_save_region(&mut self, region: Option<Zone>) {
        let Some(ref id) = self.selected_id else {
            return;
        };
        let current_region = self.profiles.get(id).and_then(|p| p.region);
        if region == current_region {
            self.cancel_edit();
            return;
        }
        let has_count = self
            .cameras
            .get(id)
            .is_some_and(|c| c.counter.total() > 0);
        if has_count {
            self.confirm_action = Some(ConfirmAction::ChangeRegion(region));
        } else {
            self.apply_save_region(region);
        }
    }

    fn apply_save_region(&mut self, region: Option<Zone>) {
        let Some(id) = self.selected_id.clone() else {
            return;
        };
        let prev = self.profiles.get(&id).cloned();
        if let Some(p) = self.profiles.get_mut(&id) {
            p.region = region;
        }
        if self.persist_profiles().is_err() {
            if let Some(orig) = prev {
                self.profiles.insert(id, orig);
            }
            self.status_text = "Chưa lưu được phạm vi đếm. Kiểm tra quyền ghi.".to_string();
            return;
        }
        if let Some(cam) = self.cameras.get_mut(&id) {
            cam.reset();
        }
        self.finish_edit();
        self.status_text = if region.is_some() {
            "Đã lưu vùng đếm.".to_string()
        } else {
            "Đang dùng toàn bộ góc nhìn.".to_string()
        };
    }

    fn open_profile_dialog(&mut self, profile: Option<&CameraProfile>) {
        let mode_choice = match profile.map(|p| p.mode.as_str()) {
            Some("demo") => "demo",
            Some("phone") => "phone",
            _ => "rtsp",
        }
        .to_string();
        let notice = if mode_choice == "rtsp" {
            if profile.map(|p| p.mode.as_str()) == Some("rtsp") {
                "Luồng đã lưu. Dán URL RTSP nếu muốn đổi nguồn."
            } else {
                "PC cần truy cập được địa chỉ trong URL RTSP."
            }
        } else if mode_choice == "phone" {
            "Dùng camera sau Android qua USB hoặc Wi-Fi (scrcpy)."
        } else {
            ""
        }
        .to_string();

        self.dialog = Some(ProfileDialogState {
            editing_id: profile.map(|p| p.id.clone()),
            original_mode: profile.map(|p| p.mode.clone()),
            original_stream: profile.map(|p| p.stream.clone()),
            original_area: profile.map(|p| p.area.clone()).unwrap_or_default(),
            original_zones: profile.and_then(|p| p.zones),
            original_region: profile.and_then(|p| p.region),
            name: profile.map(|p| p.name.clone()).unwrap_or_default(),
            mode_choice,
            stream: profile.map(|p| p.stream.clone()).unwrap_or_default(),
            reveal: false,
            probing: false,
            saving: false,
            confirm_delete: false,
            notice,
            notice_tone: StatusTone::Neutral,
        });
    }

    fn show_profile_dialog(&mut self, ctx: &egui::Context) {
        let Some(is_edit) = self.dialog.as_ref().map(|d| d.editing_id.is_some()) else {
            return;
        };
        paint_modal_backdrop(ctx, "camera_profile_backdrop");

        let mut close_dialog = false;
        let mut trigger_probe: Option<(String, String)> = None;
        let mut trigger_save = false;
        let mut trigger_delete: Option<(String, Option<String>)> = None;

        let title = if is_edit {
            "Cấu hình camera"
        } else {
            "Thêm camera"
        };

        egui::Window::new("camera_profile_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame())
            .order(egui::Order::Foreground)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(480.0)
            .max_width(480.0)
            .show(ctx, |ui| {
                let Some(dlg) = self.dialog.as_mut() else {
                    return;
                };

                ui.horizontal(|ui| {
                    ui.label(rt_semibold(title, 16.5, INK));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !dlg.saving
                            && ui
                                .add(egui::Button::new(rt_semibold("×", 17.0, MUTED)).frame(false))
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .clicked()
                        {
                            close_dialog = true;
                        }
                    });
                });
                ui.add_space(12.0);
                hairline_divider(ui);
                ui.add_space(14.0);

                egui::Grid::new("camera_profile_grid")
                    .num_columns(2)
                    .spacing([14.0, 12.0])
                    .show(ui, |ui| {
                        ui.label(rt_semibold("Tên camera", 13.0, INK));
                        ui.add_enabled(
                            !dlg.saving,
                            egui::TextEdit::singleline(&mut dlg.name)
                                .desired_width(330.0)
                                .margin(Margin::symmetric(10.0, 7.0))
                                .hint_text("VD: Quầy lễ tân"),
                        );
                        ui.end_row();

                        ui.label(rt_semibold("Nguồn hình", 13.0, INK));
                        let prev_mode = dlg.mode_choice.clone();
                        ui.add_enabled_ui(!dlg.saving, |ui| {
                            egui::ComboBox::from_id_salt("camera_mode_combo")
                                .width(330.0)
                                .selected_text(mode_label(&dlg.mode_choice))
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut dlg.mode_choice, "rtsp".into(), "RTSP");
                                    ui.selectable_value(
                                        &mut dlg.mode_choice,
                                        "demo".into(),
                                        "Video mẫu",
                                    );
                                    ui.selectable_value(
                                        &mut dlg.mode_choice,
                                        "phone".into(),
                                        "Camera điện thoại (scrcpy)",
                                    );
                                });
                        });
                        if dlg.mode_choice != prev_mode {
                            dlg.reveal = false;
                            dlg.notice_tone = StatusTone::Neutral;
                            dlg.notice = match dlg.mode_choice.as_str() {
                                "rtsp" => "PC cần truy cập được địa chỉ trong URL RTSP.".into(),
                                "phone" => "Dùng camera sau Android qua USB hoặc Wi-Fi (scrcpy).".into(),
                                _ => String::new(),
                            };
                        }
                        ui.end_row();

                        if dlg.mode_choice == "rtsp" {
                            ui.label(rt_semibold("URL RTSP", 13.0, INK));
                            ui.add_enabled(
                                !dlg.saving,
                                egui::TextEdit::singleline(&mut dlg.stream)
                                    .password(!dlg.reveal)
                                    .desired_width(330.0)
                                    .margin(Margin::symmetric(10.0, 7.0))
                                    .hint_text("rtsp://user:pass@192.168.1.x:554/..."),
                            );
                            ui.end_row();

                            ui.label("");
                            ui.horizontal(|ui| {
                                if action_button(
                                    ui,
                                    if dlg.probing {
                                        "Đang thử…"
                                    } else {
                                        "Thử kết nối"
                                    },
                                    ButtonVariant::Secondary,
                                    !dlg.probing && !dlg.saving,
                                    Some(114.0),
                                    32.0,
                                )
                                .clicked()
                                {
                                    let val = dlg.stream.trim().to_string();
                                    let source = if validate_rtsp_url(&val) {
                                        Some(("rtsp_direct".to_string(), val))
                                    } else if dlg.original_mode.as_deref() == Some("rtsp")
                                        && dlg.original_stream.as_deref() == Some(val.as_str())
                                    {
                                        Some(("rtsp".to_string(), val))
                                    } else {
                                        dlg.notice_tone = StatusTone::Danger;
                                        dlg.notice =
                                            "Dán URL bắt đầu bằng rtsp:// hoặc rtsps://."
                                                .to_string();
                                        None
                                    };
                                    if let Some(s) = source {
                                        dlg.probing = true;
                                        dlg.notice_tone = StatusTone::Warning;
                                        dlg.notice = "Đang thử đọc hình qua go2rtc…".to_string();
                                        trigger_probe = Some(s);
                                    }
                                }
                                ui.add_space(10.0);
                                if toggle_switch(ui, dlg.reveal, !dlg.saving).clicked() {
                                    dlg.reveal = !dlg.reveal;
                                }
                                ui.label(rt_regular("Hiện địa chỉ", 12.5, MUTED));
                            });
                            ui.end_row();
                        }
                    });

                if !dlg.notice.is_empty() {
                    ui.add_space(14.0);
                    notice_banner(ui, dlg.notice_tone, &dlg.notice, false);
                }

                ui.add_space(16.0);
                hairline_divider(ui);
                ui.add_space(12.0);

                if dlg.confirm_delete {
                    ui.horizontal(|ui| {
                        ui.label(rt_semibold("Xóa cấu hình camera này?", 13.5, DANGER_INK));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button(
                                ui,
                                "Xác nhận xóa",
                                ButtonVariant::Danger,
                                true,
                                Some(118.0),
                                34.0,
                            )
                            .clicked()
                                && let Some(edit_id) = dlg.editing_id.clone()
                            {
                                trigger_delete = Some((edit_id, dlg.original_mode.clone()));
                            }
                            ui.add_space(4.0);
                            if action_button(
                                ui,
                                "Hủy",
                                ButtonVariant::Secondary,
                                true,
                                Some(76.0),
                                34.0,
                            )
                            .clicked()
                            {
                                dlg.confirm_delete = false;
                            }
                        });
                    });
                } else {
                    ui.horizontal(|ui| {
                        if dlg.editing_id.is_some()
                            && action_button(
                                ui,
                                "Xóa camera",
                                ButtonVariant::DangerSoft,
                                !dlg.saving,
                                Some(106.0),
                                34.0,
                            )
                            .clicked()
                        {
                            dlg.confirm_delete = true;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button(
                                ui,
                                if dlg.saving {
                                    "Đang lưu…"
                                } else {
                                    "Lưu camera"
                                },
                                ButtonVariant::Primary,
                                !dlg.saving,
                                Some(112.0),
                                34.0,
                            )
                            .clicked()
                            {
                                trigger_save = true;
                            }
                            ui.add_space(4.0);
                            if action_button(
                                ui,
                                "Hủy",
                                ButtonVariant::Secondary,
                                !dlg.saving,
                                Some(78.0),
                                34.0,
                            )
                            .clicked()
                            {
                                close_dialog = true;
                            }
                        });
                    });
                }
            });

        if let Some((kind, value)) = trigger_probe {
            match self.ensure_relay() {
                Ok(ready) => {
                    let tx = self.bg_tx.clone();
                    thread::spawn(move || {
                        if !ready {
                            thread::sleep(Duration::from_millis(700));
                        }
                        let msg = if kind == "rtsp" {
                            probe_rtsp(&format!("{RELAY_URL}{value}")).1
                        } else {
                            let tmp_res = stream_name(&Uuid::new_v4().simple().to_string());
                            match tmp_res {
                                Ok(tmp) => match register_stream(&tmp, &value) {
                                    Ok(endpoint) => {
                                        let res = probe_rtsp(&endpoint).1;
                                        let _ = remove_stream(&tmp);
                                        res
                                    }
                                    Err(e) => e,
                                },
                                Err(e) => e,
                            }
                        };
                        let _ = tx.send(BgMessage::ProbeFinished {
                            stream_value: value,
                            message: msg,
                        });
                    });
                }
                Err(err) => {
                    if let Some(ref mut dlg) = self.dialog {
                        dlg.probing = false;
                        dlg.notice_tone = StatusTone::Danger;
                        dlg.notice = err;
                    }
                }
            }
        }

        if let Some((del_id, orig_mode)) = trigger_delete {
            let prev_profile = self.profiles.remove(&del_id);
            self.profile_order.retain(|x| x != &del_id);
            if self.persist_profiles().is_err() {
                if let Some(p) = prev_profile {
                    self.profile_order.push(del_id.clone());
                    self.profiles.insert(del_id, p);
                }
                if let Some(ref mut dlg) = self.dialog {
                    dlg.notice_tone = StatusTone::Danger;
                    dlg.notice = "Không lưu được thay đổi.".to_string();
                    dlg.confirm_delete = false;
                }
            } else {
                self.cameras.remove(&del_id);
                if orig_mode.as_deref() == Some("rtsp_direct") {
                    thread::spawn(move || {
                        if let Ok(n) = stream_name(&del_id) {
                            let _ = remove_stream(&n);
                        }
                    });
                }
                self.dialog = None;
                self.selected_id = self.profile_order.first().cloned();
                self.refresh_status_text();
            }
        }

        if trigger_save {
            self.commit_profile_dialog();
        } else if close_dialog {
            self.dialog = None;
        }
    }

    fn commit_profile_dialog(&mut self) {
        let Some(dlg) = self.dialog.as_mut() else {
            return;
        };
        let cam_name = dlg.name.trim().to_string();
        if cam_name.is_empty() || cam_name.chars().count() > 60 {
            dlg.notice_tone = StatusTone::Danger;
            dlg.notice = "Nhập tên camera tối đa 60 ký tự.".to_string();
            return;
        }
        let (kind, stream_value) = if dlg.mode_choice != "rtsp" {
            (dlg.mode_choice.clone(), String::new())
        } else {
            let val = dlg.stream.trim().to_string();
            if validate_rtsp_url(&val) {
                ("rtsp_direct".to_string(), val)
            } else if dlg.original_mode.as_deref() == Some("rtsp")
                && dlg.original_stream.as_deref() == Some(val.as_str())
            {
                ("rtsp".to_string(), val)
            } else {
                dlg.notice_tone = StatusTone::Danger;
                dlg.notice = "Dán URL bắt đầu bằng rtsp:// hoặc rtsps://.".to_string();
                return;
            }
        };

        let editing_id = dlg.editing_id.clone();
        let duplicate = self.profiles.values().any(|item| {
            editing_id.as_deref() != Some(item.id.as_str())
                && item.mode == kind
                && item.stream == stream_value
        });
        if duplicate {
            dlg.notice_tone = StatusTone::Danger;
            dlg.notice = "Nguồn hình này đã được gán cho một camera.".to_string();
            return;
        }

        let same_source = editing_id.is_some()
            && dlg.original_mode.as_deref() == Some(kind.as_str())
            && dlg.original_stream.as_deref() == Some(stream_value.as_str());
        let key = editing_id.unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        let orig_mode = dlg.original_mode.clone();

        let new_profile = CameraProfile {
            id: key.clone(),
            name: cam_name,
            area: dlg.original_area.clone(),
            mode: kind.clone(),
            stream: stream_value.clone(),
            zones: if same_source { dlg.original_zones } else { None },
            region: if same_source { dlg.original_region } else { None },
        };

        let is_new = !self.profiles.contains_key(&key);
        let prev = self.profiles.insert(key.clone(), new_profile);
        if is_new {
            self.profile_order.push(key.clone());
        }
        if self.persist_profiles().is_err() {
            if let Some(p) = prev {
                self.profiles.insert(key, p);
            } else {
                self.profiles.remove(&key);
                self.profile_order.retain(|x| x != &key);
            }
            if let Some(ref mut dlg2) = self.dialog {
                dlg2.notice_tone = StatusTone::Danger;
                dlg2.notice = "Không lưu được cấu hình camera.".to_string();
            }
            return;
        }

        if !same_source {
            self.cameras
                .insert(key.clone(), CameraRuntime::new(key.clone(), self.outbox.clone()));
        }

        if kind == "rtsp_direct" {
            if let Some(ref mut dlg2) = self.dialog {
                dlg2.saving = true;
                dlg2.notice_tone = StatusTone::Warning;
                dlg2.notice = "Đang đăng ký camera với go2rtc…".to_string();
            }
            match self.ensure_relay() {
                Ok(ready) => {
                    let tx = self.bg_tx.clone();
                    let cam_id = key;
                    thread::spawn(move || {
                        if !ready {
                            thread::sleep(Duration::from_millis(700));
                        }
                        let err = stream_name(&cam_id)
                            .and_then(|n| register_stream(&n, &stream_value))
                            .err();
                        let _ = tx.send(BgMessage::RelaySaved {
                            camera_id: cam_id,
                            error: err,
                        });
                    });
                }
                Err(err) => {
                    self.dialog = None;
                    self.selected_id = Some(key);
                    self.status_text = format!("Đã lưu camera. {err} Bấm Bắt đầu để thử lại.");
                }
            }
        } else {
            if orig_mode.as_deref() == Some("rtsp_direct") {
                let id_clean = key.clone();
                thread::spawn(move || {
                    if let Ok(n) = stream_name(&id_clean) {
                        let _ = remove_stream(&n);
                    }
                });
            }
            self.dialog = None;
            self.selected_id = Some(key);
            self.refresh_status_text();
        }
    }

    fn show_confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(ref action) = self.confirm_action else {
            return;
        };
        let (title, body, confirm_label, variant) = match action {
            ConfirmAction::ResetCounter => (
                "Đặt lại số đếm",
                "Đưa số lượt hiển thị của camera này về 0?",
                "Đặt lại về 0",
                ButtonVariant::Danger,
            ),
            ConfirmAction::ChangeRegion(_) => (
                "Đổi phạm vi đếm",
                "Đổi phạm vi sẽ đặt số lượt hiện tại về 0.",
                "Áp dụng",
                ButtonVariant::Primary,
            ),
        };
        match confirm_modal(
            ctx,
            "camera_confirm",
            title,
            body,
            confirm_label,
            variant,
            112.0,
        ) {
            Some(true) => {
                if let Some(act) = self.confirm_action.take() {
                    match act {
                        ConfirmAction::ResetCounter => {
                            if let Some(ref id) = self.selected_id
                                && let Some(cam) = self.cameras.get_mut(id)
                            {
                                cam.reset();
                            }
                        }
                        ConfirmAction::ChangeRegion(r) => {
                            self.apply_save_region(r);
                        }
                    }
                }
            }
            Some(false) => {
                self.confirm_action = None;
            }
            None => {}
        }
    }

    pub fn shutdown(&mut self) {
        for cam in self.cameras.values_mut() {
            cam.stop();
        }
        if let Some(mut relay) = self.relay_proc.take() {
            let _ = relay.kill();
            let _ = relay.wait();
        }
    }
}

trait ResponseExt {
    fn pipe_cursor(self) -> (Rect, egui::Response);
}

impl ResponseExt for (Rect, egui::Response) {
    fn pipe_cursor(self) -> (Rect, egui::Response) {
        (self.0, self.1.on_hover_cursor(CursorIcon::PointingHand))
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn paint_canvas_placeholder(
    painter: &egui::Painter,
    rect: Rect,
    tone: StatusTone,
    title: &str,
    hint: Option<&str>,
) {
    let (bg_top, bg_bottom, card_border, corner_color, medallion_tint, icon_color, title_color) =
        match tone {
            StatusTone::Danger => (
                Color32::from_rgb(0xFD, 0xF5, 0xF5),
                Color32::from_rgb(0xF8, 0xEA, 0xEA),
                DANGER_BORDER,
                DANGER_DOT,
                DANGER_SOFT,
                DANGER,
                DANGER_INK,
            ),
            StatusTone::Warning => (
                STAGE_IDLE_TOP,
                Color32::from_rgb(0xF7, 0xEF, 0xDA),
                BORDER,
                CHAMPAGNE_GOLD,
                AMBER_SOFT,
                AMBER_INK,
                INK,
            ),
            StatusTone::Neutral | StatusTone::Success => (
                STAGE_IDLE_TOP,
                STAGE_IDLE_BOTTOM,
                BORDER,
                CHAMPAGNE_GOLD,
                GREEN_SOFT,
                DEEP_FOREST,
                INK,
            ),
        };

    // Soft botanical Ivory-Sage backdrop blending with cards and borders
    paint_vertical_gradient_pill(
        painter,
        rect,
        12.0,
        bg_top,
        bg_bottom,
        Stroke::new(1.0_f32, card_border),
    );

    // Subtle outer viewport corner marks inside the stage
    if rect.width() > 140.0 && rect.height() > 110.0 {
        paint_viewfinder_corners(
            painter,
            rect.shrink(16.0),
            14.0,
            Stroke::new(
                1.4_f32,
                Color32::from_rgba_unmultiplied(
                    corner_color.r(),
                    corner_color.g(),
                    corner_color.b(),
                    95,
                ),
            ),
        );
    }

    let center = rect.center();
    let icon_center = Pos2::new(center.x, center.y - 26.0);

    // Center viewfinder brackets + Warm White camera medallion
    paint_viewfinder_corners(
        painter,
        Rect::from_center_size(icon_center, Vec2::new(72.0, 52.0)),
        8.0,
        Stroke::new(2.0_f32, corner_color),
    );
    painter.circle_filled(icon_center, 22.0, SURFACE);
    painter.circle_filled(icon_center, 18.0, medallion_tint);
    painter.circle_stroke(icon_center, 22.0, Stroke::new(1.1_f32, card_border));

    // Geometric camera icon inside medallion
    let cam_body = Rect::from_center_size(
        Pos2::new(icon_center.x, icon_center.y + 1.5),
        Vec2::new(22.0, 14.5),
    );
    let cam_stroke = Stroke::new(1.6_f32, icon_color);
    painter.rect(cam_body, Rounding::same(3.5), SURFACE, cam_stroke);
    let cam_hump = Rect::from_center_size(
        Pos2::new(icon_center.x, cam_body.top() - 1.5),
        Vec2::new(8.5, 3.0),
    );
    painter.rect_filled(cam_hump, Rounding::same(1.5), icon_color);
    painter.circle_stroke(cam_body.center(), 4.2, cam_stroke);
    painter.circle_filled(
        Pos2::new(cam_body.right() - 4.0, cam_body.top() + 3.8),
        1.5,
        corner_color,
    );

    painter.text(
        Pos2::new(center.x, center.y + 18.0),
        Align2::CENTER_CENTER,
        title,
        font_semibold(15.0),
        title_color,
    );
    if let Some(sub) = hint {
        painter.text(
            Pos2::new(center.x, center.y + 40.0),
            Align2::CENTER_CENTER,
            sub,
            font_regular(12.5),
            MUTED,
        );
    }
}

fn paint_canvas_badge(
    painter: &egui::Painter,
    canvas_rect: Rect,
    tone: StatusTone,
    label: &str,
) {
    let galley = painter.layout_no_wrap(label.to_owned(), font_semibold(12.0), Color32::WHITE);
    let badge_w = galley.size().x + 26.0;
    let badge_h = 26.0;
    let badge_rect = Rect::from_min_size(
        Pos2::new(canvas_rect.left() + 12.0, canvas_rect.top() + 12.0),
        Vec2::new(badge_w, badge_h),
    );
    painter.rect(
        badge_rect,
        Rounding::same(99.0),
        Color32::from_rgba_unmultiplied(14, 27, 22, 205),
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0xE8, 0xD5, 0xA8, 60)),
    );
    paint_status_dot(
        painter,
        Pos2::new(badge_rect.left() + 11.0, badge_rect.center().y),
        tone,
        tone == StatusTone::Success,
    );
    painter.galley(
        Pos2::new(
            badge_rect.left() + 20.0,
            badge_rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        Color32::WHITE,
    );
}

fn paint_outside_scrim(painter: &egui::Painter, vp: Rect, inner: Rect) {
    let scrim = Color32::from_black_alpha(115);
    let top = Rect::from_min_max(vp.min, Pos2::new(vp.right(), inner.top()));
    let bottom = Rect::from_min_max(Pos2::new(vp.left(), inner.bottom()), vp.max);
    let left = Rect::from_min_max(
        Pos2::new(vp.left(), inner.top()),
        Pos2::new(inner.left(), inner.bottom()),
    );
    let right = Rect::from_min_max(
        Pos2::new(inner.right(), inner.top()),
        Pos2::new(vp.right(), inner.bottom()),
    );
    for r in [top, bottom, left, right] {
        if r.width() > 0.5 && r.height() > 0.5 {
            painter.rect_filled(r, Rounding::ZERO, scrim);
        }
    }
}

fn paint_corner_brackets(painter: &egui::Painter, r: Rect, color: Color32) {
    let len = 10.0_f32.min(r.width() * 0.25).min(r.height() * 0.25);
    let stroke = Stroke::new(3.0_f32, color);
    // Top-left
    painter.line_segment([r.left_top(), Pos2::new(r.left() + len, r.top())], stroke);
    painter.line_segment([r.left_top(), Pos2::new(r.left(), r.top() + len)], stroke);
    // Top-right
    painter.line_segment([r.right_top(), Pos2::new(r.right() - len, r.top())], stroke);
    painter.line_segment([r.right_top(), Pos2::new(r.right(), r.top() + len)], stroke);
    // Bottom-left
    painter.line_segment(
        [r.left_bottom(), Pos2::new(r.left() + len, r.bottom())],
        stroke,
    );
    painter.line_segment(
        [r.left_bottom(), Pos2::new(r.left(), r.bottom() - len)],
        stroke,
    );
    // Bottom-right
    painter.line_segment(
        [r.right_bottom(), Pos2::new(r.right() - len, r.bottom())],
        stroke,
    );
    painter.line_segment(
        [r.right_bottom(), Pos2::new(r.right(), r.bottom() - len)],
        stroke,
    );
}
