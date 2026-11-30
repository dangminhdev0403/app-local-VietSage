//! In-place egui Camera workspace embedded inside StationWindow.

use std::collections::HashMap;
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
use crate::camera::geometry::{app_root_dir, foot, CountingLine, Zone, HEIGHT, WIDTH};
use crate::camera::inventory::{
    CameraInventoryItem, CameraInventorySnapshot, CameraInventoryStatus, CameraInventoryTracker,
};
use crate::camera::outbox::CameraOutbox;
use crate::camera::photo_vault::{
    launch_uac_vault_action, pick_local_folder_dialog, PhotoVaultManager,
};
use crate::camera::photos::{PhotoContextStore, PhotoStore, PhotoWriter};
use crate::camera::profiles::{
    load_profiles, save_profiles, validate_rtsp_url, CameraProfile, CountingMode,
};
use crate::camera::relay::{
    register_push_stream, register_stream, remove_stream, stream_name, wait_for_relay_ready,
};
use crate::camera::runtime::{CameraRuntime, CameraState};
use chrono::Utc;
use crate::ui::theme::{
    action_button, action_button_with_icon, card_frame, confirm_modal, count_badge, font_regular,
    font_semibold, hairline_divider, modal_frame, notice_banner, paint_modal_backdrop,
    paint_status_dot, paint_vertical_gradient_pill, paint_viewfinder_corners, rt_bold, rt_regular,
    rt_semibold, section_accent_bar, segmented_item, status_pill, toggle_switch, ButtonIcon,
    ButtonVariant, StatusTone, AMBER_INK, AMBER_SOFT, BORDER, BOX_OUTSIDE, CHAMPAGNE_GOLD, DANGER,
    DANGER_BORDER, DANGER_DOT, DANGER_INK, DANGER_SOFT, DEEP_FOREST, GREEN_BORDER, GREEN_INK,
    GREEN_SOFT, INK, MUTED, STAGE, STAGE_BORDER, STAGE_IDLE_BOTTOM, STAGE_IDLE_TOP, SUBTLE,
    SURFACE, SURFACE_HOVER, SURFACE_SUBTLE, ZONE_COLOR,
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
    PushStarted {
        camera_id: String,
        mode: String,
    },
    ProbeFinished {
        stream_value: String,
        message: String,
    },
    RelaySaved {
        camera_id: String,
        error: Option<String>,
    },
    FolderPicked {
        path: Option<PathBuf>,
        error: Option<String>,
        for_export: bool,
    },
    VaultActionDone {
        tone: StatusTone,
        message: String,
    },
}

struct VaultDialogState {
    root_input: String,
    password_input: String,
    new_password_input: String,
    reveal_password: bool,
    busy: bool,
    pending_uac_lock: Option<bool>,
    notice: String,
    notice_tone: StatusTone,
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
    photo_capture_enabled: bool,
    counting_mode: CountingMode,
    counting_line: Option<CountingLine>,
}

pub const CAMERA_RETRY_DELAYS_SECONDS: &[u64] = &[1, 2, 4, 8, 16, 30];

#[derive(Debug, Clone)]
struct CameraRetryState {
    attempts: u32,
    next_attempt_at: Instant,
}

enum ConfirmAction {
    ResetCounter,
    ChangeRegion(Option<Zone>),
}

pub struct CameraPanel {
    settings_path: PathBuf,
    outbox: Option<Arc<CameraOutbox>>,
    inventory_tracker: Option<Arc<CameraInventoryTracker>>,
    config_error: bool,
    profile_order: Vec<String>,
    profiles: HashMap<String, CameraProfile>,
    cameras: HashMap<String, CameraRuntime>,
    retries: HashMap<String, CameraRetryState>,
    auto_started: bool,
    monitor_enabled: bool,
    hotel_id: Option<String>,
    workstation_id: Option<String>,
    photo_context_store: Option<Arc<PhotoContextStore>>,
    photo_writer: Option<Arc<PhotoWriter>>,
    photo_vault: Option<Arc<PhotoVaultManager>>,
    photo_store: Option<Arc<PhotoStore>>,
    selected_id: Option<String>,
    pending_rtsp: HashMap<String, bool>,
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
    vault_dialog: Option<VaultDialogState>,
    confirm_action: Option<ConfirmAction>,

    bg_tx: mpsc::Sender<BgMessage>,
    bg_rx: Receiver<BgMessage>,
}

impl CameraPanel {
    #[must_use]
    pub fn new(
        settings_path: PathBuf,
        outbox: Option<Arc<CameraOutbox>>,
        inventory_tracker: Option<Arc<CameraInventoryTracker>>,
    ) -> Self {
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
            let mut cam = CameraRuntime::new(id.clone(), outbox.clone());
            cam.counting_mode = p.counting_mode;
            cam.counting_line = p.counting_line;
            cam.photo_capture_enabled = p.photo_capture_enabled;
            cam.camera_name = p.name.clone();
            cameras.insert(id.clone(), cam);
            profiles.insert(id, p);
        }

        let first = profile_order.first().cloned();
        let mut panel = Self {
            settings_path,
            outbox,
            inventory_tracker,
            config_error,
            profile_order,
            profiles,
            cameras,
            retries: HashMap::new(),
            auto_started: false,
            monitor_enabled: false,
            hotel_id: None,
            workstation_id: None,
            photo_context_store: None,
            photo_writer: None,
            photo_vault: None,
            photo_store: None,
            selected_id: first,
            pending_rtsp: HashMap::new(),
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
            vault_dialog: None,
            confirm_action: None,
            bg_tx,
            bg_rx,
        };
        panel.refresh_status_text();
        panel.refresh_outbox_count();
        panel.update_inventory_snapshot();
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

    #[must_use]
    pub fn is_camera_enabled(&self, id: &str) -> Option<bool> {
        self.profiles.get(id).map(|p| p.enabled)
    }

    #[must_use]
    pub fn has_retry_pending(&self, id: &str) -> bool {
        self.retries.contains_key(id)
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
        if self.has_pending_rtsp(id) {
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
                    _ => "Ghi nhận 1 lần/ngày theo phòng hoặc camera (tự bỏ qua trùng lặp).".to_string(),
                };
            }
            CameraState::Idle => {
                self.status_text = match profile.mode.as_str() {
                    "rtsp_direct" if profile.needs_rtsp_url() => {
                        "Mở Cấu hình và nhập URL RTSP để dùng camera này.".to_string()
                    }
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
                if self.has_pending_rtsp(id) {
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

    #[must_use]
    pub fn with_photo_support(
        mut self,
        store: Option<Arc<PhotoContextStore>>,
        writer: Option<Arc<PhotoWriter>>,
    ) -> Self {
        for camera in self.cameras.values_mut() {
            camera.photo_context_store = store.clone();
            camera.photo_writer = writer.clone();
        }
        self.photo_context_store = store;
        self.photo_writer = writer;
        self
    }

    #[must_use]
    pub fn with_photo_vault(
        mut self,
        vault: Option<Arc<PhotoVaultManager>>,
        photo_store: Option<Arc<PhotoStore>>,
    ) -> Self {
        self.photo_vault = vault;
        self.photo_store = photo_store;
        self
    }

    fn set_workstation_context(&mut self, hotel_id: Option<&str>, workstation_id: Option<&str>) {
        let hotel_changed = self.hotel_id.as_deref() != hotel_id;
        let ws_changed = self.workstation_id.as_deref() != workstation_id;
        if !hotel_changed && !ws_changed {
            return;
        }
        self.hotel_id = hotel_id.map(str::to_owned);
        self.workstation_id = workstation_id.map(str::to_owned);
        for camera in self.cameras.values_mut() {
            if hotel_changed {
                camera.hotel_id = None;
                camera.poll(None, true);
                camera.counter.clear_tracks();
                camera.hotel_id.clone_from(&self.hotel_id);
            }
            camera.workstation_id.clone_from(&self.workstation_id);
            camera.photo_context_store.clone_from(&self.photo_context_store);
            camera.photo_writer.clone_from(&self.photo_writer);
            camera.sync_daily_capture_state();
        }
    }

    pub fn background_tick(&mut self, enabled: bool, hotel_id: Option<&str>) {
        self.background_tick_full(enabled, hotel_id, None);
    }

    pub fn background_tick_full(
        &mut self,
        enabled: bool,
        hotel_id: Option<&str>,
        workstation_id: Option<&str>,
    ) {
        if self.monitor_enabled && !enabled {
            self.shutdown();
        }
        self.monitor_enabled = enabled;
        self.set_workstation_context(
            enabled.then_some(hotel_id).flatten(),
            enabled.then_some(workstation_id).flatten(),
        );
        if enabled {
            self.auto_start_enabled_cameras();
        }
        self.poll_background();
    }

    fn has_pending_rtsp(&self, camera_id: &str) -> bool {
        self.pending_rtsp.get(camera_id) == Some(&false)
    }

    fn auto_start_enabled_cameras(&mut self) {
        if self.auto_started {
            return;
        }
        self.auto_started = true;
        let keys = self.profile_order.clone();
        for key in keys {
            if let Some(profile) = self.profiles.get(&key) {
                if profile.enabled {
                    self.start_camera_by_id(&key);
                }
            }
        }
    }

    fn start_camera_by_id(&mut self, key: &str) {
        if !self.monitor_enabled || self.pending_rtsp.contains_key(key) {
            return;
        }
        let Some(profile) = self.profiles.get(key).cloned() else {
            return;
        };
        if profile.needs_rtsp_url() {
            return;
        }
        if let Some(cam) = self.cameras.get_mut(key) {
            if cam.session.is_some() {
                return;
            }
            cam.hotel_id = self.hotel_id.clone();
            cam.workstation_id = self.workstation_id.clone();
            cam.photo_context_store = self.photo_context_store.clone();
            cam.photo_writer = self.photo_writer.clone();
        }

        if matches!(profile.mode.as_str(), "rtsp" | "rtsp_direct") {
            match self.ensure_relay() {
                Ok(ready) => {
                    self.pending_rtsp.insert(key.to_string(), false);
                    let tx = self.bg_tx.clone();
                    let cam_id = key.to_string();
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
                    if let Some(cam) = self.cameras.get_mut(key) {
                        cam.state = CameraState::Error;
                        cam.message = err;
                    }
                }
            }
        } else if matches!(profile.mode.as_str(), "demo" | "phone")
            && self.cameras.contains_key(key)
        {
            match self.ensure_relay() {
                Ok(ready) => {
                    self.pending_rtsp.insert(key.to_string(), false);
                    let tx = self.bg_tx.clone();
                    let cam_id = key.to_string();
                    let mode = profile.mode;
                    thread::spawn(move || {
                        if ready || wait_for_relay_ready(Duration::from_millis(2500)) {
                            if let Ok(sn) = stream_name(&cam_id) {
                                let _ = register_push_stream(&sn);
                            }
                        }
                        let _ = tx.send(BgMessage::PushStarted {
                            camera_id: cam_id,
                            mode,
                        });
                    });
                }
                Err(_) => {
                    // Local counting and photo capture should still run even if go2rtc is unavailable.
                    if let Some(cam) = self.cameras.get_mut(key) {
                        cam.start(&profile.mode, key);
                    }
                }
            }
        }
        self.update_inventory_snapshot();
        self.refresh_status_text();
    }

    pub fn stop_camera_by_id(&mut self, key: &str, manual: bool) {
        if let Some(cancelled) = self.pending_rtsp.get_mut(key) {
            *cancelled = true;
        }
        if manual {
            self.retries.remove(key);
            if let Some(p) = self.profiles.get_mut(key) {
                p.enabled = false;
            }
            let _ = self.persist_profiles();
        }
        if let Some(cam) = self.cameras.get_mut(key) {
            cam.stop();
            if manual && cam.session.is_none() {
                cam.state = CameraState::Idle;
                cam.message.clear();
            }
        }
        if let Ok(sn) = stream_name(key) {
            thread::spawn(move || {
                let _ = remove_stream(&sn);
            });
        }
        self.update_inventory_snapshot();
        self.refresh_status_text();
    }

    pub fn update_inventory_snapshot(&self) {
        let Some(ref tracker) = self.inventory_tracker else {
            return;
        };
        if self.config_error {
            tracker.update_snapshot(CameraInventorySnapshot::ReadError);
            return;
        }
        let mut items = Vec::with_capacity(self.profile_order.len());
        for key in &self.profile_order {
            let Some(p) = self.profiles.get(key) else {
                continue;
            };
            let status = if !p.enabled || !self.monitor_enabled {
                CameraInventoryStatus::Stopped
            } else if self.has_pending_rtsp(key) {
                CameraInventoryStatus::Connecting
            } else if let Some(cam) = self.cameras.get(key) {
                match cam.state {
                    CameraState::Live => CameraInventoryStatus::Running,
                    CameraState::Connecting | CameraState::Stopping => {
                        CameraInventoryStatus::Connecting
                    }
                    CameraState::Error => CameraInventoryStatus::Error,
                    CameraState::Idle => CameraInventoryStatus::Stopped,
                }
            } else {
                CameraInventoryStatus::Stopped
            };
            items.push(CameraInventoryItem {
                camera_id: p.id.clone(),
                name: p.name.clone(),
                status,
            });
        }
        tracker.update_snapshot(CameraInventorySnapshot::Valid(items));
    }

    fn toggle_selected(&mut self) {
        let Some(key) = self.selected_id.clone() else {
            return;
        };
        let is_running = self.has_pending_rtsp(&key)
            || self.cameras.get(&key).is_some_and(|c| c.session.is_some())
            || self.retries.contains_key(&key);
        if is_running {
            self.stop_camera_by_id(&key, true);
        } else {
            if let Some(p) = self.profiles.get_mut(&key) {
                if p.needs_rtsp_url() {
                    return;
                }
                p.enabled = true;
            }
            let _ = self.persist_profiles();
            self.start_camera_by_id(&key);
        }
    }

    fn reconnect_camera(&mut self, key: &str) {
        if let Some(cancelled) = self.pending_rtsp.get_mut(key) {
            *cancelled = true;
        }
        self.pending_rtsp.remove(key);
        self.retries.remove(key);
        if let Some(cam) = self.cameras.get_mut(key) {
            cam.force_stop();
        }
        if let Some(p) = self.profiles.get_mut(key) {
            if p.needs_rtsp_url() {
                self.update_inventory_snapshot();
                self.refresh_status_text();
                return;
            }
            p.enabled = true;
        }
        let _ = self.persist_profiles();
        self.start_camera_by_id(key);
        self.update_inventory_snapshot();
        self.refresh_status_text();
    }

    fn poll_background(&mut self) {
        loop {
            match self.bg_rx.try_recv() {
                Ok(BgMessage::RtspStarted { camera_id, result }) => {
                    let current = self.pending_rtsp.remove(&camera_id) == Some(false);
                    if !current || !self.monitor_enabled
                        || !self.profiles.get(&camera_id).is_some_and(|profile| profile.enabled)
                    {
                        continue;
                    }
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
                    self.update_inventory_snapshot();
                }
                Ok(BgMessage::PushStarted { camera_id, mode }) => {
                    let current = self.pending_rtsp.remove(&camera_id) == Some(false);
                    if !current
                        || !self.monitor_enabled
                        || !self
                            .profiles
                            .get(&camera_id)
                            .is_some_and(|profile| profile.enabled)
                    {
                        continue;
                    }
                    if let Some(cam) = self.cameras.get_mut(&camera_id) {
                        cam.start(&mode, &camera_id);
                    }
                    if self.selected_id.as_deref() == Some(camera_id.as_str()) {
                        self.refresh_status_text();
                    }
                    self.update_inventory_snapshot();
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
                    self.update_inventory_snapshot();
                }
                Ok(BgMessage::FolderPicked {
                    path,
                    error,
                    for_export,
                }) => {
                    let export_pw = self.vault_dialog.as_ref().map(|v| v.password_input.clone());
                    if let Some(ref mut vd) = self.vault_dialog {
                        vd.busy = false;
                        if let Some(err) = error {
                            vd.notice_tone = StatusTone::Danger;
                            vd.notice = err;
                        } else if let Some(chosen) = path {
                            if !for_export {
                                vd.root_input = chosen.to_string_lossy().to_string();
                                vd.notice.clear();
                            } else if let (Some(store), Some(hid)) =
                                (self.photo_store.as_ref(), self.hotel_id.as_deref())
                            {
                                let store_clone = Arc::clone(store);
                                let hotel = hid.to_string();
                                let pw = export_pw.unwrap_or_default();
                                let tx = self.bg_tx.clone();
                                vd.busy = true;
                                thread::spawn(move || {
                                    let pw_opt = (!pw.trim().is_empty()).then_some(pw.as_str());
                                    let msg = match store_clone.export_photos_to_dir(
                                        &hotel,
                                        pw_opt,
                                        &chosen,
                                    ) {
                                        Ok(count) => BgMessage::VaultActionDone {
                                            tone: StatusTone::Success,
                                            message: format!(
                                                "Đã giải mã và xuất {count} ảnh (.jpg) ra {}",
                                                chosen.display()
                                            ),
                                        },
                                        Err(e) => BgMessage::VaultActionDone {
                                            tone: StatusTone::Danger,
                                            message: e,
                                        },
                                    };
                                    let _ = tx.send(msg);
                                });
                            }
                        }
                    }
                }
                Ok(BgMessage::VaultActionDone { tone, message }) => {
                    if let Some(ref mut vd) = self.vault_dialog {
                        vd.busy = false;
                        vd.pending_uac_lock = None;
                        vd.notice_tone = tone;
                        vd.notice = message;
                        if tone == StatusTone::Success {
                            vd.password_input.clear();
                            vd.new_password_input.clear();
                            if let Some(ref vault) = self.photo_vault {
                                vd.root_input = vault.active_root().to_string_lossy().to_string();
                            }
                        }
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }

        let mut count_changed = false;
        let mut status_changed = false;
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
                if state_or_msg_changed {
                    status_changed = true;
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

        // Bounded backoff retry for dropped / no-frame workers (preserving manual Stop)
        let now = Instant::now();
        let retry_keys = self.profile_order.clone();
        for key in retry_keys {
            let Some(profile) = self.profiles.get(&key).cloned() else {
                continue;
            };
            let is_live = self
                .cameras
                .get(&key)
                .is_some_and(|c| c.state == CameraState::Live);
            if is_live {
                self.retries.remove(&key);
                continue;
            }
            let is_busy = self.pending_rtsp.contains_key(&key)
                || self
                    .cameras
                    .get(&key)
                    .is_some_and(|c| c.session.is_some() || c.state == CameraState::Stopping);
            if self.monitor_enabled && profile.enabled && !is_busy {
                let is_error = self
                    .cameras
                    .get(&key)
                    .is_some_and(|c| c.state == CameraState::Error);
                let session_dead = self
                    .cameras
                    .get(&key)
                    .is_some_and(|c| c.session.is_none());
                if is_error || session_dead {
                    let retry = self.retries.entry(key.clone()).or_insert_with(|| {
                        let delay = Duration::from_secs(CAMERA_RETRY_DELAYS_SECONDS[0]);
                        CameraRetryState {
                            attempts: 1,
                            next_attempt_at: now + delay,
                        }
                    });
                    if now >= retry.next_attempt_at {
                        let idx = (retry.attempts as usize).min(CAMERA_RETRY_DELAYS_SECONDS.len() - 1);
                        let next_delay = Duration::from_secs(CAMERA_RETRY_DELAYS_SECONDS[idx]);
                        retry.attempts = retry.attempts.saturating_add(1);
                        retry.next_attempt_at = now + next_delay;
                        status_changed = true;
                        self.start_camera_by_id(&key);
                    }
                }
            }
        }

        if status_changed {
            self.update_inventory_snapshot();
        }

        if count_changed || self.last_outbox_refresh.elapsed() >= Duration::from_secs(2) {
            self.refresh_outbox_count();
        }
    }

    #[must_use]
    pub fn has_active_streams(&self) -> bool {
        !self.pending_rtsp.is_empty()
            || !self.retries.is_empty()
            || self.cameras.values().any(|c| c.session.is_some())
            || self
                .dialog
                .as_ref()
                .is_some_and(|d| d.probing || d.saving)
    }

    pub fn show(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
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
            .exact_width(252.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(card_frame(14.0))
            .show_inside(ui, |ui| {
                self.show_sidebar(ui);
            });

        egui::SidePanel::right("camera_counter_panel")
            .exact_width(244.0)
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
        self.show_vault_dialog(ctx);
        self.show_confirm_dialog(ctx);
    }

    fn show_sidebar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            section_accent_bar(ui);
            ui.add_space(4.0);
            ui.label(rt_semibold("Camera", 16.5, INK));
            count_badge(ui, self.profile_order.len());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let can_add =
                    !self.config_error && !self.editing_region && self.profile_order.len() < 500;
                if action_button(
                    ui,
                    "+ Thêm",
                    ButtonVariant::Primary,
                    can_add,
                    Some(84.0),
                    32.0,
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
                ui.label(rt_semibold("Chưa có camera", 15.5, INK));
                ui.add_space(6.0);
                if !self.config_error
                    && action_button(
                        ui,
                        "Thêm camera đầu tiên",
                        ButtonVariant::Secondary,
                        !self.editing_region,
                        Some(204.0),
                        36.0,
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
                    let row_h = 58.0;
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
                    let dot_center = Pos2::new(rect.left() + 14.0, rect.top() + 19.5);
                    paint_status_dot(painter, dot_center, tone, st == CameraState::Live);

                    let (_, _, _, state_color) = tone.colors();
                    let right_text = if st == CameraState::Live && count > 0 {
                        format!("{count} lượt")
                    } else {
                        st.label_vi().to_string()
                    };
                    let right_galley = painter.layout_no_wrap(
                        right_text,
                        font_semibold(13.5),
                        if st == CameraState::Live {
                            GREEN_INK
                        } else {
                            state_color
                        },
                    );
                    let right_x = rect.right() - 10.0 - right_galley.size().x;
                    painter.galley(
                        Pos2::new(right_x, rect.top() + 11.0),
                        right_galley,
                        state_color,
                    );

                    let max_name_w = (right_x - (rect.left() + 26.0) - 8.0).max(40.0);
                    let mut name_galley = painter.layout_no_wrap(
                        profile.name.clone(),
                        font_semibold(15.5),
                        INK,
                    );
                    if name_galley.size().x > max_name_w {
                        let clipped = truncate_chars(&profile.name, 16);
                        name_galley = painter.layout_no_wrap(clipped, font_semibold(15.5), INK);
                    }
                    painter.galley(
                        Pos2::new(rect.left() + 26.0, rect.top() + 9.0),
                        name_galley,
                        INK,
                    );

                    // Bottom row: source kind
                    painter.text(
                        Pos2::new(rect.left() + 26.0, rect.top() + 34.0),
                        Align2::LEFT_TOP,
                        mode_short_label(&profile.mode),
                        font_regular(13.5),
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
            self.has_pending_rtsp(id)
                || self.retries.contains_key(id)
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
                    let is_stopping = st == Some(CameraState::Stopping);
                    let can_start_profile = profile.as_ref().is_some_and(|p| !p.needs_rtsp_url());
                    let can_toggle = can_start_profile && !is_stopping && !self.editing_region;
                    let (toggle_label, toggle_variant) = if busy {
                        ("Dừng", ButtonVariant::Danger)
                    } else {
                        ("Bắt đầu", ButtonVariant::Primary)
                    };

                    let show_toolbar_reconnect = !self.editing_region
                        && can_start_profile
                        && (is_stopping || (st == Some(CameraState::Error) && busy));
                    if show_toolbar_reconnect
                        && let Some(ref id) = selected
                    {
                        let reconnect_id = id.clone();
                        if action_button_with_icon(
                            ui,
                            "Kết nối lại",
                            ButtonVariant::Primary,
                            true,
                            Some(126.0),
                            34.0,
                            Some(ButtonIcon::Refresh),
                        )
                        .clicked()
                        {
                            self.reconnect_camera(&reconnect_id);
                        }
                        ui.add_space(4.0);
                    }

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
                    let can_config = profile.is_some() && !self.editing_region && !self.config_error;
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
                    }

                    if self.photo_vault.is_some() {
                        ui.add_space(4.0);
                        if action_button(
                            ui,
                            "Kho ảnh",
                            ButtonVariant::Secondary,
                            !self.editing_region,
                            Some(86.0),
                            34.0,
                        )
                        .clicked()
                        {
                            self.open_vault_dialog();
                        }
                    }
                });
            });
        });
    }

    fn show_status_footer(&self, ui: &mut egui::Ui) {
        let selected_state = self.selected_id.as_deref().map(|id| self.camera_state(id));
        let is_stopping = selected_state == Some(CameraState::Stopping);
        let tone = if self.config_error || selected_state == Some(CameraState::Error) {
            StatusTone::Danger
        } else if self.editing_region
            || selected_state == Some(CameraState::Connecting)
            || is_stopping
        {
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
            ui.label(rt_semibold("Lượt xuất hiện", 14.5, INK));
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
            let can_reconnect = self
                .profiles
                .get(&selected_id)
                .is_some_and(|p| !p.needs_rtsp_url());
            let show_reconnect = can_reconnect
                && matches!(st, CameraState::Stopping | CameraState::Error)
                && !self.editing_region
                && self.dialog.is_none()
                && self.confirm_action.is_none();
            let (tone, title, hint) = match st {
                CameraState::Connecting => (StatusTone::Warning, "Đang kết nối camera…", None),
                CameraState::Stopping => (
                    StatusTone::Warning,
                    "Đang dừng luồng…",
                    Some("Bấm Kết nối lại nếu camera chưa dừng hẳn"),
                ),
                CameraState::Error => (
                    StatusTone::Danger,
                    "Không nhận được tín hiệu",
                    Some("Bấm Kết nối lại để thử lại"),
                ),
                _ => (
                    StatusTone::Neutral,
                    "Camera đang dừng",
                    Some("Bấm Bắt đầu để xem trực tiếp"),
                ),
            };
            paint_canvas_placeholder(&painter, rect, tone, title, hint);

            if show_reconnect {
                let btn_w = 136.0_f32;
                let btn_h = 34.0_f32;
                let btn_top_left = Pos2::new(
                    rect.center().x - btn_w * 0.5,
                    rect.center().y + 76.0 - btn_h * 0.5,
                );
                let reconnect_clicked = egui::Area::new(egui::Id::new("canvas_reconnect_btn"))
                    .order(egui::Order::Middle)
                    .fixed_pos(btn_top_left)
                    .show(ctx, |ui| {
                        action_button_with_icon(
                            ui,
                            "Kết nối lại",
                            ButtonVariant::Primary,
                            true,
                            Some(btn_w),
                            btn_h,
                            Some(ButtonIcon::Refresh),
                        )
                        .clicked()
                    })
                    .inner;
                if reconnect_clicked {
                    self.reconnect_camera(&selected_id);
                }
            }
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

        let counting_mode = profile.map(|p| p.counting_mode).unwrap_or(CountingMode::Appearance);
        let counting_line = profile.and_then(|p| p.counting_line);
        let photo_capture_enabled = profile.map(|p| p.photo_capture_enabled).unwrap_or(false);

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
            photo_capture_enabled,
            counting_mode,
            counting_line,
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
        let mut trigger_open_vault = false;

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
            .default_width(500.0)
            .max_width(500.0)
            .show(ctx, |ui| {
                let Some(dlg) = self.dialog.as_mut() else {
                    return;
                };

                ui.horizontal(|ui| {
                    ui.label(rt_semibold(title, 18.5, INK));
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
                        ui.label(rt_semibold("Tên camera", 15.0, INK));
                        ui.add_enabled(
                            !dlg.saving,
                            egui::TextEdit::singleline(&mut dlg.name)
                                .desired_width(340.0)
                                .margin(Margin::symmetric(10.0, 7.0))
                                .hint_text("VD: Quầy lễ tân"),
                        );
                        ui.end_row();

                        ui.label(rt_semibold("Nguồn hình", 15.0, INK));
                        let prev_mode = dlg.mode_choice.clone();
                        ui.add_enabled_ui(!dlg.saving, |ui| {
                            egui::ComboBox::from_id_salt("camera_mode_combo")
                                .width(340.0)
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
                            ui.label(rt_semibold("URL RTSP", 15.0, INK));
                            ui.add_enabled(
                                !dlg.saving,
                                egui::TextEdit::singleline(&mut dlg.stream)
                                    .password(!dlg.reveal)
                                    .desired_width(340.0)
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
                                    Some(118.0),
                                    34.0,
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
                                ui.label(rt_regular("Hiện địa chỉ", 14.5, MUTED));
                            });
                            ui.end_row();
                        }

                        ui.label(rt_semibold("Chế độ đếm", 15.0, INK));
                        ui.add_enabled_ui(!dlg.saving, |ui| {
                            let mut mode_idx = match dlg.counting_mode {
                                CountingMode::Appearance => 0,
                                CountingMode::Crossing => 1,
                            };
                            egui::ComboBox::from_id_salt("camera_counting_mode_combo")
                                .width(340.0)
                                .selected_text(match dlg.counting_mode {
                                    CountingMode::Appearance => "Lượt xuất hiện",
                                    CountingMode::Crossing => "Hai chiều cửa ra vào",
                                })
                                .show_ui(ui, |ui| {
                                    if ui
                                        .selectable_value(&mut mode_idx, 0, "Lượt xuất hiện")
                                        .clicked()
                                    {
                                        dlg.counting_mode = CountingMode::Appearance;
                                    }
                                    if ui
                                        .selectable_value(&mut mode_idx, 1, "Hai chiều cửa ra vào")
                                        .clicked()
                                    {
                                        dlg.counting_mode = CountingMode::Crossing;
                                        if dlg.counting_line.is_none() {
                                            dlg.counting_line = Some(CountingLine {
                                                start: [WIDTH / 4, HEIGHT / 2],
                                                end: [3 * WIDTH / 4, HEIGHT / 2],
                                                inside_side: 1,
                                            });
                                        }
                                    }
                                });
                        });
                        ui.end_row();

                        let is_confirmed = self.photo_context_store.as_ref().is_some_and(|store| {
                            if let (Some(h_id), Some(w_id)) = (&self.hotel_id, &self.workstation_id) {
                                if let Some(edit_id) = &dlg.editing_id {
                                    store.get_confirmed_context(h_id, w_id, edit_id, Utc::now()).is_some()
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        });

                        let telegram_enabled = self.photo_context_store.as_ref().is_some_and(|store| {
                            if let (Some(h_id), Some(w_id)) = (&self.hotel_id, &self.workstation_id) {
                                store.is_telegram_photo_enabled(h_id, w_id)
                            } else {
                                false
                            }
                        });

                        let photo_label = if telegram_enabled {
                            "Lưu bản sao trên máy"
                        } else {
                            "Chụp ảnh lượt đếm"
                        };
                        ui.label(rt_semibold(photo_label, 15.0, INK));
                        ui.horizontal(|ui| {
                            let can_toggle = is_confirmed && dlg.mode_choice != "demo" && !dlg.saving;
                            if toggle_switch(ui, dlg.photo_capture_enabled, can_toggle).clicked() && can_toggle {
                                dlg.photo_capture_enabled = !dlg.photo_capture_enabled;
                            }
                            ui.add_space(8.0);
                            let hint_text = if dlg.mode_choice == "demo" {
                                "Video mẫu không hỗ trợ chụp ảnh"
                            } else if telegram_enabled {
                                if dlg.photo_capture_enabled {
                                    "Telegram: Tự gửi ảnh · Đang lưu thêm trên máy"
                                } else {
                                    "Telegram: Tự gửi ảnh (không lưu trên máy)"
                                }
                            } else if !is_confirmed {
                                "Cần liên kết trạm và camera trên hệ thống quản lý để bật lưu ảnh"
                            } else if dlg.photo_capture_enabled {
                                "Đang bật lưu ảnh cục bộ"
                            } else {
                                "Đang tắt lưu ảnh"
                            };
                            ui.label(rt_regular(hint_text, 14.0, MUTED));
                        });
                        ui.end_row();

                        if dlg.photo_capture_enabled
                            && let Some(ref vault) = self.photo_vault
                        {
                            let snap = vault.snapshot();
                            let lock_tag = if snap.ntfs_locked && snap.encryption_enabled {
                                "Đã mã hóa + Khóa Admin"
                            } else if snap.encryption_enabled {
                                "Đã mã hóa (.vsimg)"
                            } else if snap.ntfs_locked {
                                "Đã khóa quyền Admin"
                            } else {
                                "Chưa đặt mật khẩu bảo vệ"
                            };
                            ui.label(rt_semibold("Kho lưu ảnh", 15.0, INK));
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 4.0;
                                ui.label(rt_regular(
                                    snap.active_root.to_string_lossy().as_ref(),
                                    13.0,
                                    MUTED,
                                ));
                                ui.horizontal(|ui| {
                                    ui.label(rt_regular(lock_tag, 12.5, SUBTLE));
                                    ui.add_space(8.0);
                                    if action_button(
                                        ui,
                                        "Cấu hình đường dẫn & Khóa…",
                                        ButtonVariant::Secondary,
                                        !dlg.saving,
                                        Some(204.0),
                                        30.0,
                                    )
                                    .clicked()
                                    {
                                        trigger_open_vault = true;
                                    }
                                });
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
                        ui.label(rt_semibold("Xóa cấu hình camera này?", 15.0, DANGER_INK));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button(
                                ui,
                                "Xác nhận xóa",
                                ButtonVariant::Danger,
                                true,
                                Some(124.0),
                                36.0,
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
                                Some(80.0),
                                36.0,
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
                                Some(112.0),
                                36.0,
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
                                Some(120.0),
                                36.0,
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
                                Some(80.0),
                                36.0,
                            )
                            .clicked()
                            {
                                close_dialog = true;
                            }
                        });
                    });
                }
            });

        if trigger_open_vault {
            self.open_vault_dialog();
        }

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
                let _ = orig_mode;
                self.stop_camera_by_id(&del_id, false);
                self.cameras.remove(&del_id);
                self.update_inventory_snapshot();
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
        if cam_name.is_empty() || cam_name.chars().count() > 120 {
            dlg.notice_tone = StatusTone::Danger;
            dlg.notice = "Nhập tên camera từ 1 đến 120 ký tự.".to_string();
            return;
        }
        if dlg.editing_id.is_none() && self.profile_order.len() >= 500 {
            dlg.notice_tone = StatusTone::Danger;
            dlg.notice = "Đã đạt giới hạn tối đa 500 camera trên hệ thống.".to_string();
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

        let prev_enabled = self.profiles.get(&key).map(|p| p.enabled).unwrap_or(true);
        let is_confirmed = self.photo_context_store.as_ref().is_some_and(|store| {
            if let (Some(h_id), Some(w_id)) = (&self.hotel_id, &self.workstation_id) {
                store.get_confirmed_context(h_id, w_id, &key, Utc::now()).is_some()
            } else {
                false
            }
        });
        let photo_capture_enabled = if is_confirmed && kind != "demo" {
            dlg.photo_capture_enabled
        } else {
            false
        };
        let counting_mode = dlg.counting_mode;
        let counting_line = dlg.counting_line;
        let new_profile = CameraProfile {
            id: key.clone(),
            name: cam_name.clone(),
            area: dlg.original_area.clone(),
            mode: kind.clone(),
            stream: stream_value.clone(),
            zones: if same_source { dlg.original_zones } else { None },
            region: if same_source { dlg.original_region } else { None },
            enabled: prev_enabled,
            photo_capture_enabled,
            counting_mode,
            counting_line,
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

        if is_new {
            let mut cam = CameraRuntime::new(key.clone(), self.outbox.clone());
            cam.counting_mode = counting_mode;
            cam.counting_line = counting_line;
            cam.photo_capture_enabled = photo_capture_enabled;
            cam.camera_name = cam_name;
            cam.photo_context_store = self.photo_context_store.clone();
            cam.photo_writer = self.photo_writer.clone();
            cam.workstation_id = self.workstation_id.clone();
            cam.hotel_id = self.hotel_id.clone();
            self.cameras.insert(key.clone(), cam);
        } else {
            if !same_source {
                self.stop_camera_by_id(&key, false);
            }
            if let Some(cam) = self.cameras.get_mut(&key) {
                cam.apply_counting_config(counting_mode, counting_line);
                cam.photo_capture_enabled = photo_capture_enabled;
                cam.camera_name = cam_name;
                cam.photo_context_store = self.photo_context_store.clone();
                cam.photo_writer = self.photo_writer.clone();
                cam.workstation_id = self.workstation_id.clone();
                cam.hotel_id = self.hotel_id.clone();
                if !same_source {
                    cam.reset();
                }
            }
        }
        self.update_inventory_snapshot();

        if kind == "rtsp_direct" && !same_source && !prev_enabled && !self.pending_rtsp.contains_key(&key) {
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
            if orig_mode.as_deref() == Some("rtsp_direct") && kind != "rtsp_direct" {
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

    fn open_vault_dialog(&mut self) {
        let Some(ref vault) = self.photo_vault else {
            return;
        };
        let snap = vault.snapshot();
        self.vault_dialog = Some(VaultDialogState {
            root_input: snap.active_root.to_string_lossy().to_string(),
            password_input: String::new(),
            new_password_input: String::new(),
            reveal_password: false,
            busy: false,
            pending_uac_lock: None,
            notice: String::new(),
            notice_tone: StatusTone::Neutral,
        });
    }

    fn show_vault_dialog(&mut self, ctx: &egui::Context) {
        let Some(ref vault_arc) = self.photo_vault else {
            return;
        };
        if self.vault_dialog.is_none() {
            return;
        }
        let vault = Arc::clone(vault_arc);
        let snap = vault.snapshot();
        paint_modal_backdrop(ctx, "camera_vault_backdrop");

        let mut close_dialog = false;
        let mut pick_folder_for: Option<bool> = None; // false = root, true = export
        let mut save_root_opt: Option<Option<PathBuf>> = None;
        let mut trigger_set_pw = false;
        let mut trigger_disable_enc = false;
        let mut trigger_uac: Option<bool> = None;

        egui::Window::new("camera_vault_modal")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame())
            .order(egui::Order::Tooltip)
            .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(540.0)
            .show(ctx, |ui| {
                let Some(ref mut vd) = self.vault_dialog else {
                    return;
                };
                ui.set_width(520.0);
                ui.horizontal(|ui| {
                    section_accent_bar(ui);
                    ui.add_space(6.0);
                    ui.label(rt_bold("Kho ảnh & Bảo mật thư mục", 18.0, INK));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(ui, "×", ButtonVariant::Secondary, !vd.busy, Some(30.0), 30.0)
                            .clicked()
                        {
                            close_dialog = true;
                        }
                    });
                });
                ui.add_space(8.0);
                hairline_divider(ui);
                ui.add_space(10.0);

                // UAC elevation consent prompt inside app before triggering Windows UAC
                if let Some(lock_mode) = vd.pending_uac_lock {
                    let title_uac = if lock_mode {
                        "Yêu cầu quyền Quản trị viên để khóa thư mục"
                    } else {
                        "Yêu cầu quyền Quản trị viên để mở khóa thư mục"
                    };
                    let detail_uac = if lock_mode {
                        "Ứng dụng cần bạn chấp nhận hộp thoại UAC (Run as Administrator) để:\n• Cài đặt dịch vụ nền VietSagePhotoVault (chạy quyền SYSTEM) phục vụ ghi/đọc ảnh cho Web.\n• Khóa quyền NTFS trên thư mục lưu ảnh: chặn người dùng thường xem, xóa, đổi tên hoặc di chuyển.\n\nNhấn 'Cấp quyền (UAC)' rồi chọn Yes (hoặc nhập mật khẩu Admin) trên cửa sổ Windows."
                    } else {
                        "Ứng dụng cần bạn chấp nhận hộp thoại UAC (Run as Administrator) để khôi phục quyền truy cập NTFS cho thư mục ảnh.\n\nNhấn 'Cấp quyền (UAC)' rồi chọn Yes trên cửa sổ Windows."
                    };
                    ui.label(rt_semibold(title_uac, 15.5, INK));
                    ui.add_space(6.0);
                    ui.label(rt_regular(detail_uac, 13.5, MUTED));
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if action_button(
                            ui,
                            "Quay lại",
                            ButtonVariant::Secondary,
                            !vd.busy,
                            Some(96.0),
                            34.0,
                        )
                        .clicked()
                        {
                            vd.pending_uac_lock = None;
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if action_button(
                                ui,
                                if vd.busy {
                                    "Đang xử lý UAC…"
                                } else {
                                    "Cấp quyền (UAC)"
                                },
                                ButtonVariant::Primary,
                                !vd.busy,
                                Some(156.0),
                                34.0,
                            )
                            .clicked()
                            {
                                trigger_uac = Some(lock_mode);
                            }
                        });
                    });
                    return;
                }

                // 1. Storage path
                ui.label(rt_semibold("Thư mục lưu ảnh", 14.5, INK));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_enabled(
                        !vd.busy && !snap.ntfs_locked,
                        egui::TextEdit::singleline(&mut vd.root_input)
                            .desired_width(305.0)
                            .margin(Margin::symmetric(8.0, 6.0)),
                    );
                    if action_button(
                        ui,
                        "Chọn…",
                        ButtonVariant::Secondary,
                        !vd.busy && !snap.ntfs_locked,
                        Some(76.0),
                        32.0,
                    )
                    .clicked()
                    {
                        pick_folder_for = Some(false);
                    }
                    if action_button(
                        ui,
                        "Áp dụng",
                        ButtonVariant::Primary,
                        !vd.busy && !snap.ntfs_locked && !vd.root_input.trim().is_empty(),
                        Some(82.0),
                        32.0,
                    )
                    .clicked()
                    {
                        save_root_opt = Some(Some(PathBuf::from(vd.root_input.trim())));
                    }
                    if action_button(
                        ui,
                        "Mặc định",
                        ButtonVariant::Secondary,
                        !vd.busy && !snap.ntfs_locked && snap.is_custom_root,
                        Some(74.0),
                        32.0,
                    )
                    .clicked()
                    {
                        save_root_opt = Some(None);
                    }
                });
                if snap.ntfs_locked {
                    ui.label(rt_regular(
                        "Đang khóa quyền Windows. Mở khóa (Admin) nếu cần đổi đường dẫn.",
                        12.5,
                        AMBER_INK,
                    ));
                }

                ui.add_space(10.0);
                hairline_divider(ui);
                ui.add_space(10.0);

                // 2. Password & AES-256-GCM encryption
                let enc_status = if snap.encryption_enabled {
                    "Đang bật mã hóa AES-256-GCM (.vsimg) — không thể mở ảnh trực tiếp từ Explorer"
                } else {
                    "Chưa bật mã hóa tệp ảnh"
                };
                ui.label(rt_semibold("Mật khẩu kho ảnh & Mã hóa tệp", 14.5, INK));
                ui.label(rt_regular(enc_status, 12.5, if snap.encryption_enabled { GREEN_INK } else { MUTED }));
                ui.add_space(6.0);

                if snap.has_password {
                    ui.horizontal(|ui| {
                        ui.label(rt_regular("Mật khẩu hiện tại:", 13.5, MUTED));
                        ui.add_enabled(
                            !vd.busy,
                            egui::TextEdit::singleline(&mut vd.password_input)
                                .password(!vd.reveal_password)
                                .desired_width(250.0)
                                .margin(Margin::symmetric(8.0, 5.0))
                                .hint_text("Nhập mật khẩu hiện tại để xác thực"),
                        );
                        if action_button(
                            ui,
                            if vd.reveal_password { "Ẩn" } else { "Hiện" },
                            ButtonVariant::Secondary,
                            !vd.busy,
                            Some(56.0),
                            28.0,
                        )
                        .clicked()
                        {
                            vd.reveal_password = !vd.reveal_password;
                        }
                    });
                    ui.add_space(4.0);
                }

                ui.horizontal(|ui| {
                    let pw_label = if snap.has_password {
                        "Mật khẩu mới:"
                    } else {
                        "Đặt mật khẩu (>=6):"
                    };
                    ui.label(rt_regular(pw_label, 13.5, MUTED));
                    ui.add_enabled(
                        !vd.busy,
                        egui::TextEdit::singleline(&mut vd.new_password_input)
                            .password(!vd.reveal_password)
                            .desired_width(205.0)
                            .margin(Margin::symmetric(8.0, 5.0))
                            .hint_text("Tối thiểu 6 ký tự"),
                    );
                    if action_button(
                        ui,
                        if snap.has_password { "Đổi & Bật" } else { "Đặt & Bật mã hóa" },
                        ButtonVariant::Primary,
                        !vd.busy && !vd.new_password_input.trim().is_empty(),
                        Some(134.0),
                        30.0,
                    )
                    .clicked()
                    {
                        trigger_set_pw = true;
                    }
                    if snap.encryption_enabled
                        && action_button(
                            ui,
                            "Tắt",
                            ButtonVariant::Secondary,
                            !vd.busy,
                            Some(52.0),
                            30.0,
                        )
                        .clicked()
                    {
                        trigger_disable_enc = true;
                    }
                });

                ui.add_space(10.0);
                hairline_divider(ui);
                ui.add_space(10.0);

                // 3. Windows NTFS Lock (Service + UAC Run as Admin) & Decrypted Export
                let ntfs_status = if snap.ntfs_locked {
                    if snap.service_running {
                        "Đã khóa NTFS (chỉ SYSTEM) · Dịch vụ VietSagePhotoVault đang chạy"
                    } else {
                        "Đã khóa NTFS · Dịch vụ nền chưa phản hồi (cần cấp lại UAC hoặc khởi động dịch vụ)"
                    }
                } else {
                    "Chưa khóa quyền NTFS ở mức Windows"
                };
                ui.label(rt_semibold("Khóa thư mục Windows (Run as Admin) & Xuất ảnh", 14.5, INK));
                ui.label(rt_regular(
                    ntfs_status,
                    12.5,
                    if snap.ntfs_locked && snap.service_running {
                        GREEN_INK
                    } else if snap.ntfs_locked {
                        AMBER_INK
                    } else {
                        MUTED
                    },
                ));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if snap.ntfs_locked {
                        if action_button(
                            ui,
                            "Mở khóa thư mục (Admin)",
                            ButtonVariant::DangerSoft,
                            !vd.busy,
                            Some(195.0),
                            32.0,
                        )
                        .clicked()
                        {
                            if snap.has_password && vd.password_input.trim().is_empty() {
                                vd.notice_tone = StatusTone::Warning;
                                vd.notice = "Nhập mật khẩu kho ảnh hiện tại trước khi mở khóa.".to_string();
                            } else if snap.has_password
                                && let Err(e) = vault.verify_password(vd.password_input.trim())
                            {
                                vd.notice_tone = StatusTone::Danger;
                                vd.notice = e;
                            } else {
                                vd.pending_uac_lock = Some(false);
                                vd.notice.clear();
                            }
                        }
                    } else if action_button(
                        ui,
                        "Khóa thư mục (Admin)",
                        ButtonVariant::Secondary,
                        !vd.busy,
                        Some(175.0),
                        32.0,
                    )
                    .clicked()
                    {
                        vd.pending_uac_lock = Some(true);
                        vd.notice.clear();
                    }

                    ui.add_space(8.0);
                    if self.photo_store.is_some()
                        && action_button(
                            ui,
                            "Xuất ảnh (.jpg)…",
                            ButtonVariant::Secondary,
                            !vd.busy,
                            Some(138.0),
                            32.0,
                        )
                        .clicked()
                    {
                        if snap.has_password && vd.password_input.trim().is_empty() {
                            vd.notice_tone = StatusTone::Warning;
                            vd.notice = "Nhập mật khẩu kho ảnh hiện tại trước khi xuất ảnh.".to_string();
                        } else {
                            pick_folder_for = Some(true);
                        }
                    }
                });

                if !vd.notice.is_empty() {
                    ui.add_space(10.0);
                    notice_banner(ui, vd.notice_tone, &vd.notice, false);
                }

                ui.add_space(12.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if action_button(ui, "Đóng", ButtonVariant::Secondary, !vd.busy, Some(80.0), 32.0)
                        .clicked()
                    {
                        close_dialog = true;
                    }
                });
            });

        if close_dialog {
            self.vault_dialog = None;
            return;
        }

        if let Some(for_export) = pick_folder_for {
            if let Some(ref mut vd) = self.vault_dialog {
                vd.busy = true;
                vd.notice.clear();
            }
            let init_dir = if for_export { None } else { Some(snap.active_root) };
            let tx = self.bg_tx.clone();
            thread::spawn(move || {
                let res = pick_local_folder_dialog(init_dir.as_deref());
                let msg = match res {
                    Ok(path) => BgMessage::FolderPicked {
                        path,
                        error: None,
                        for_export,
                    },
                    Err(e) => BgMessage::FolderPicked {
                        path: None,
                        error: Some(e),
                        for_export,
                    },
                };
                let _ = tx.send(msg);
            });
            return;
        }

        if let Some(root_choice) = save_root_opt {
            let pw = self
                .vault_dialog
                .as_ref()
                .map(|v| v.password_input.clone())
                .unwrap_or_default();
            let pw_opt = (!pw.trim().is_empty()).then_some(pw.as_str());
            match vault.set_custom_root(root_choice.as_deref(), pw_opt) {
                Ok(new_path) => {
                    if let Some(ref mut vd) = self.vault_dialog {
                        vd.root_input = new_path.to_string_lossy().to_string();
                        vd.password_input.clear();
                        vd.notice_tone = StatusTone::Success;
                        vd.notice = format!("Đã đổi thư mục lưu ảnh sang: {}", new_path.display());
                    }
                }
                Err(err) => {
                    if let Some(ref mut vd) = self.vault_dialog {
                        vd.notice_tone = StatusTone::Danger;
                        vd.notice = err;
                    }
                }
            }
        }

        if trigger_set_pw
            && let Some(ref mut vd) = self.vault_dialog
        {
            let cur = (!vd.password_input.trim().is_empty()).then_some(vd.password_input.trim());
            match vault.set_password(vd.new_password_input.trim(), cur) {
                Ok(()) => {
                    vd.password_input.clear();
                    vd.new_password_input.clear();
                    vd.notice_tone = StatusTone::Success;
                    vd.notice = "Đã lưu mật khẩu và bật mã hóa AES-256-GCM (.vsimg).".to_string();
                }
                Err(err) => {
                    vd.notice_tone = StatusTone::Danger;
                    vd.notice = err;
                }
            }
        }

        if trigger_disable_enc
            && let Some(ref mut vd) = self.vault_dialog
        {
            let cur = (!vd.password_input.trim().is_empty()).then_some(vd.password_input.trim());
            match vault.set_encryption_enabled(false, cur) {
                Ok(()) => {
                    vd.password_input.clear();
                    vd.notice_tone = StatusTone::Success;
                    vd.notice = "Đã tắt mã hóa ảnh mới (ảnh .vsimg cũ vẫn xem được bình thường).".to_string();
                }
                Err(err) => {
                    vd.notice_tone = StatusTone::Danger;
                    vd.notice = err;
                }
            }
        }

        if let Some(lock_mode) = trigger_uac {
            if let Some(ref mut vd) = self.vault_dialog {
                vd.busy = true;
                vd.notice.clear();
            }
            let root = vault.active_root();
            let allowed_roots = vault.allowed_roots();
            let tx = self.bg_tx.clone();
            thread::spawn(move || {
                let msg = match launch_uac_vault_action(lock_mode, &root, &allowed_roots) {
                    Ok(()) => {
                        let _ = vault.set_ntfs_locked_state(lock_mode);
                        BgMessage::VaultActionDone {
                            tone: StatusTone::Success,
                            message: if lock_mode {
                                "Đã bật dịch vụ SYSTEM và khóa quyền NTFS trên thư mục ảnh."
                                    .to_string()
                            } else {
                                "Đã mở khóa quyền NTFS trên thư mục ảnh.".to_string()
                            },
                        }
                    }
                    Err(e) => BgMessage::VaultActionDone {
                        tone: StatusTone::Warning,
                        message: e,
                    },
                };
                let _ = tx.send(msg);
            });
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
        self.monitor_enabled = false;
        self.auto_started = false;
        for cancelled in self.pending_rtsp.values_mut() {
            *cancelled = true;
        }
        self.retries.clear();
        for cam in self.cameras.values_mut() {
            cam.stop();
        }
        if let Some(mut relay) = self.relay_proc.take() {
            let _ = relay.kill();
            let _ = relay.wait();
        }
        self.update_inventory_snapshot();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancelled_rtsp_registration_cannot_restart_the_camera() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut panel = CameraPanel::new(tmp.path().join("camera_settings.json"), None, None);
        panel.monitor_enabled = true;
        panel.cameras.insert(
            "test".to_owned(),
            CameraRuntime::new("test".to_owned(), None),
        );
        panel.pending_rtsp.insert("test".to_owned(), false);
        panel.stop_camera_by_id("test", false);
        panel.bg_tx.send(BgMessage::RtspStarted {
            camera_id: "test".to_owned(),
            result: Err("stale response".to_owned()),
        }).unwrap();

        panel.poll_background();
        assert_eq!(panel.camera_state("test"), CameraState::Idle);
        assert!(panel.pending_rtsp.is_empty());
    }
}
