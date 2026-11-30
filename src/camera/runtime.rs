//! Runtime state for one camera, counting appearances / phone presence, backed by SQLite outbox.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, Utc};
use uuid::Uuid;

use crate::camera::capture::CaptureSession;
use crate::camera::geometry::{foot, CountingLine, Zone, HEIGHT, WIDTH};
use crate::camera::outbox::CameraOutbox;
use crate::camera::photos::{
    daily_scope_key, hotel_local_date, PhotoContextStore, PhotoWriter, SavePhotoJob,
    TelegramPhotoJob,
};
use crate::camera::profiles::CountingMode;

pub type TrackObservation = (bool, Option<Vec<f32>>, (i32, i32));
pub type ObservationMap = HashMap<i64, TrackObservation>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountEvent {
    pub event_id: String,
    pub occurred_at: DateTime<Utc>,
    pub frame_number: u64,
    pub delta: i64,
    pub direction: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraState {
    Idle,
    Connecting,
    Live,
    Stopping,
    Error,
}

impl CameraState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Connecting => "connecting",
            Self::Live => "live",
            Self::Stopping => "stopping",
            Self::Error => "error",
        }
    }

    #[must_use]
    pub const fn label_vi(self) -> &'static str {
        match self {
            Self::Idle => "Đã dừng",
            Self::Connecting => "Đang kết nối",
            Self::Live => "Đang chạy",
            Self::Stopping => "Đang dừng",
            Self::Error => "Mất kết nối",
        }
    }
}

#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

pub const DEFAULT_APPEARANCE_RETENTION_SECONDS: f64 = 86_400.0; // 24 hours (1 day)

#[derive(Debug, Clone)]
pub struct SeenPerson {
    pub last_seen: f64,
    pub position: (i32, i32),
    pub signatures: Vec<Vec<f32>>,
}

#[derive(Debug, Clone)]
pub struct AppearanceCounter {
    pub total: i64,
    pub retention_seconds: f64,
    pub people: HashMap<i64, SeenPerson>,
    pub waiting: HashMap<i64, usize>,
    pub active_date: Option<NaiveDate>,
}

impl Default for AppearanceCounter {
    fn default() -> Self {
        Self::new(DEFAULT_APPEARANCE_RETENTION_SECONDS)
    }
}

impl AppearanceCounter {
    #[must_use]
    pub fn new(retention_seconds: f64) -> Self {
        Self {
            total: 0,
            retention_seconds,
            people: HashMap::new(),
            waiting: HashMap::new(),
            active_date: None,
        }
    }

    /// Checks if local date of the hotel machine has rolled over to a new calendar day.
    /// When date changes (midnight 00:00), refreshes tracked people for the new day.
    pub fn check_date_rollover(&mut self, today: NaiveDate) -> bool {
        match self.active_date {
            Some(active) if active != today => {
                self.people.clear();
                self.waiting.clear();
                self.active_date = Some(today);
                true
            }
            None => {
                self.active_date = Some(today);
                false
            }
            _ => false,
        }
    }

    pub fn update(&mut self, frame_number: u64, now: f64, observations: &ObservationMap) -> Vec<CountEvent> {
        self.check_date_rollover(chrono::Local::now().date_naive());
        self.people
            .retain(|_, p| now - p.last_seen <= self.retention_seconds);
        self.waiting.retain(|tid, _| {
            observations
                .get(tid)
                .is_some_and(|(in_region, sig, _)| *in_region && sig.is_some())
        });

        for (&tid, (_, sig, pos)) in observations {
            if let Some(person) = self.people.get_mut(&tid) {
                Self::observe(person, now, sig.as_deref(), *pos);
            }
        }

        let mut tids: Vec<i64> = observations.keys().copied().collect();
        tids.sort_unstable();
        let active_ids: HashSet<i64> = observations.keys().copied().collect();
        let mut events = Vec::new();

        for tid in tids {
            let (in_region, ref sig_opt, pos) = observations[&tid];
            let Some(sig) = sig_opt.as_deref() else {
                continue;
            };
            if !in_region || self.people.contains_key(&tid) {
                continue;
            }
            let frames = self.waiting.get(&tid).copied().unwrap_or(0) + 1;
            self.waiting.insert(tid, frames);
            if frames < 6 {
                continue;
            }
            let matched_prev = self.match_person(now, sig, pos, &active_ids);
            let mut person = match matched_prev.and_then(|prev_id| self.people.remove(&prev_id)) {
                Some(existing) => existing,
                None => {
                    self.total += 1;
                    events.push(CountEvent {
                        event_id: Uuid::new_v4().to_string(),
                        occurred_at: Utc::now(),
                        frame_number,
                        delta: 1,
                        direction: None,
                    });
                    SeenPerson {
                        last_seen: now,
                        position: pos,
                        signatures: Vec::with_capacity(5),
                    }
                }
            };
            Self::observe(&mut person, now, Some(sig), pos);
            self.people.insert(tid, person);
            self.waiting.remove(&tid);
        }
        events
    }

    fn match_person(
        &self,
        now: f64,
        signature: &[f32],
        position: (i32, i32),
        active: &HashSet<i64>,
    ) -> Option<i64> {
        let mut candidates: Vec<(f32, i64)> = self
            .people
            .iter()
            .filter(|(tid, p)| !active.contains(tid) && !p.signatures.is_empty())
            .map(|(&tid, p)| {
                let best = p
                    .signatures
                    .iter()
                    .map(|s| dot(signature, s))
                    .fold(0.0_f32, f32::max);
                (best, tid)
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }
        candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
        let (best_score, best_tid) = candidates[0];
        if best_score >= 0.82 && (candidates.len() == 1 || best_score - candidates[1].0 >= 0.04) {
            return Some(best_tid);
        }

        let nearby: Vec<i64> = candidates
            .into_iter()
            .filter(|&(sim, tid)| {
                let prev = &self.people[&tid];
                let max_dt = if sim >= 0.50 { 12.0 } else { 3.0 };
                (now - prev.last_seen) <= max_dt
                    && ((position.0 - prev.position.0).abs() as f32) <= (WIDTH as f32) * 0.25
                    && ((position.1 - prev.position.1).abs() as f32) <= (HEIGHT as f32) * 0.30
            })
            .map(|(_, tid)| tid)
            .collect();
        if nearby.len() == 1 {
            Some(nearby[0])
        } else {
            None
        }
    }

    fn observe(person: &mut SeenPerson, now: f64, signature: Option<&[f32]>, position: (i32, i32)) {
        person.last_seen = now;
        let Some(sig) = signature else {
            return;
        };
        person.position = position;
        let max_sim = person
            .signatures
            .iter()
            .map(|s| dot(sig, s))
            .fold(0.0_f32, f32::max);
        if person.signatures.is_empty() || (person.signatures.len() < 5 && max_sim < 0.96) {
            person.signatures.push(sig.to_vec());
        }
    }

    pub fn clear_tracks(&mut self) {
        self.people.clear();
        self.waiting.clear();
    }
}

#[must_use]
pub fn box_area(b: [i32; 4]) -> i64 {
    let w = i64::from((b[2] - b[0]).max(0));
    let h = i64::from((b[3] - b[1]).max(0));
    w * h
}

#[must_use]
pub fn overlapping_person(first: [i32; 4], second: [i32; 4]) -> bool {
    let inter = box_area([
        first[0].max(second[0]),
        first[1].max(second[1]),
        first[2].min(second[2]),
        first[3].min(second[3]),
    ]);
    let min_area = box_area(first).min(box_area(second)) as f64;
    (inter as f64) >= 0.50 * min_area
}

#[derive(Debug, Clone)]
pub struct PhonePresenceCounter {
    pub total: i64,
    pub retention_seconds: f64,
    pub peak: usize,
    pub last_seen: Option<f64>,
    pub streak: usize,
}

impl Default for PhonePresenceCounter {
    fn default() -> Self {
        Self::new(60.0)
    }
}

impl PhonePresenceCounter {
    #[must_use]
    pub const fn new(retention_seconds: f64) -> Self {
        Self {
            total: 0,
            retention_seconds,
            peak: 0,
            last_seen: None,
            streak: 0,
        }
    }

    pub fn clear_tracks(&mut self) {
        self.peak = 0;
        self.last_seen = None;
        self.streak = 0;
    }

    pub fn update(&mut self, frame_number: u64, now: f64, mut boxes: Vec<[i32; 4]>) -> Vec<CountEvent> {
        if let Some(last) = self.last_seen
            && now - last >= self.retention_seconds
        {
            self.clear_tracks();
        }
        boxes.sort_by_key(|b| Reverse(box_area(*b)));
        let mut separate: Vec<[i32; 4]> = Vec::with_capacity(boxes.len());
        for b in boxes {
            if !separate.iter().any(|saved| overlapping_person(b, *saved)) {
                separate.push(b);
            }
        }
        let count = separate.len();
        if count > 0 {
            self.last_seen = Some(now);
        }
        if count <= self.peak {
            self.streak = 0;
            return Vec::new();
        }
        self.streak += 1;
        let mut events = Vec::new();
        if self.streak >= 8 {
            self.total += 1;
            self.peak += 1;
            self.streak = 0;
            events.push(CountEvent {
                event_id: Uuid::new_v4().to_string(),
                occurred_at: Utc::now(),
                frame_number,
                delta: 1,
                direction: None,
            });
        }
        events
    }
}

#[derive(Debug, Clone)]
pub struct CrossingTrack {
    pub confirmed_side: i8,
    pub last_seen: f64,
    pub last_pos: (i32, i32),
    pub crossed_in: bool,
    pub crossed_out: bool,
}

#[derive(Debug, Clone)]
pub struct CrossingCounter {
    pub total: i64,
    pub in_count: i64,
    pub out_count: i64,
    pub retention_seconds: f64,
    pub line: CountingLine,
    pub tracks: HashMap<i64, CrossingTrack>,
}

impl CrossingCounter {
    #[must_use]
    pub fn new(line: CountingLine, retention_seconds: f64) -> Self {
        Self {
            total: 0,
            in_count: 0,
            out_count: 0,
            retention_seconds,
            line,
            tracks: HashMap::new(),
        }
    }

    pub fn clear_tracks(&mut self) {
        self.tracks.clear();
    }

    pub fn update(
        &mut self,
        frame_number: u64,
        now: f64,
        observations: &ObservationMap,
    ) -> Vec<CountEvent> {
        self.tracks
            .retain(|_, t| now - t.last_seen <= self.retention_seconds);

        let mut events = Vec::new();

        for (&tid, (in_region, _, pos)) in observations {
            if !*in_region {
                continue;
            }
            let side = self.line.side_of(*pos);
            let track = self.tracks.entry(tid).or_insert_with(|| CrossingTrack {
                confirmed_side: side,
                last_seen: now,
                last_pos: *pos,
                crossed_in: false,
                crossed_out: false,
            });

            track.last_seen = now;
            track.last_pos = *pos;

            if side == 0 {
                continue;
            }

            if track.confirmed_side == 0 {
                track.confirmed_side = side;
                continue;
            }

            if side == track.confirmed_side {
                continue;
            }

            if track.confirmed_side == -1 && side == 1 {
                if !track.crossed_in {
                    track.crossed_in = true;
                    track.crossed_out = false;
                    track.confirmed_side = 1;
                    self.total += 1;
                    self.in_count += 1;
                    events.push(CountEvent {
                        event_id: Uuid::new_v4().to_string(),
                        occurred_at: Utc::now(),
                        frame_number,
                        delta: 1,
                        direction: Some("IN".to_string()),
                    });
                } else {
                    track.confirmed_side = 1;
                }
            } else if track.confirmed_side == 1 && side == -1 {
                if !track.crossed_out {
                    track.crossed_out = true;
                    track.crossed_in = false;
                    track.confirmed_side = -1;
                    self.total += 1;
                    self.out_count += 1;
                    events.push(CountEvent {
                        event_id: Uuid::new_v4().to_string(),
                        occurred_at: Utc::now(),
                        frame_number,
                        delta: 1,
                        direction: Some("OUT".to_string()),
                    });
                } else {
                    track.confirmed_side = -1;
                }
            }
        }

        events
    }
}

pub enum CounterMode {
    Appearance(AppearanceCounter),
    Phone(PhonePresenceCounter),
    Crossing(CrossingCounter),
}

impl CounterMode {
    #[must_use]
    pub const fn total(&self) -> i64 {
        match self {
            Self::Appearance(c) => c.total,
            Self::Phone(c) => c.total,
            Self::Crossing(c) => c.total,
        }
    }

    pub fn set_total(&mut self, v: i64) {
        match self {
            Self::Appearance(c) => c.total = v,
            Self::Phone(c) => c.total = v,
            Self::Crossing(c) => c.total = v,
        }
    }

    pub fn clear_tracks(&mut self) {
        match self {
            Self::Appearance(c) => c.clear_tracks(),
            Self::Phone(c) => c.clear_tracks(),
            Self::Crossing(c) => c.clear_tracks(),
        }
    }
}

const CAMERA_FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const CAMERA_LIVE_FRAME_TIMEOUT: Duration = Duration::from_secs(12);
const CAMERA_STOP_FORCE_TIMEOUT: Duration = Duration::from_secs(5);

pub struct CameraRuntime {
    pub camera_id: String,
    pub camera_name: String,
    pub mode: String,
    pub outbox: Option<Arc<CameraOutbox>>,
    pub hotel_id: Option<String>,
    pub workstation_id: Option<String>,
    pub photo_writer: Option<Arc<PhotoWriter>>,
    pub photo_context_store: Option<Arc<PhotoContextStore>>,
    pub counting_mode: CountingMode,
    pub counting_line: Option<CountingLine>,
    pub photo_capture_enabled: bool,
    pub session: Option<CaptureSession>,
    pub state: CameraState,
    pub message: String,
    pub frame_bytes: Option<Arc<[u8]>>,
    pub frame_number: u64,
    pub boxes: HashMap<i64, [i32; 4]>,
    pub counter: CounterMode,
    pub phone_mode: bool,
    counting_state: Option<(Option<Zone>, bool)>,
    frame_deadline: Option<Instant>,
    stopping_since: Option<Instant>,
    daily_active_date: Option<String>,
    daily_captured_scopes: HashMap<String, String>,
}

impl CameraRuntime {
    #[must_use]
    pub fn new(camera_id: String, outbox: Option<Arc<CameraOutbox>>) -> Self {
        Self {
            camera_id,
            camera_name: String::new(),
            mode: String::new(),
            outbox,
            hotel_id: None,
            workstation_id: None,
            photo_writer: None,
            photo_context_store: None,
            counting_mode: CountingMode::Appearance,
            counting_line: None,
            photo_capture_enabled: false,
            session: None,
            state: CameraState::Idle,
            message: String::new(),
            frame_bytes: None,
            frame_number: 0,
            boxes: HashMap::new(),
            counter: CounterMode::Appearance(AppearanceCounter::default()),
            phone_mode: false,
            counting_state: None,
            frame_deadline: None,
            stopping_since: None,
            daily_active_date: None,
            daily_captured_scopes: HashMap::new(),
        }
    }

    pub fn sync_daily_capture_state(&mut self) {
        let now = Utc::now();
        let confirmed_ctx = self
            .photo_context_store
            .as_ref()
            .zip(self.hotel_id.as_deref())
            .zip(self.workstation_id.as_deref())
            .and_then(|((store, hid), wid)| {
                store.get_confirmed_context(hid, wid, &self.camera_id, now)
            });
        let local_date = confirmed_ctx
            .as_ref()
            .and_then(|ctx| ctx.local_date.as_deref())
            .filter(|d| !d.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| hotel_local_date(now));
        let scope_key = daily_scope_key(
            confirmed_ctx
                .as_ref()
                .and_then(|ctx| ctx.room.as_ref().map(|r| r.id.as_str())),
            &self.camera_id,
        );

        if self.daily_active_date.as_deref() != Some(local_date.as_str()) {
            self.daily_captured_scopes.clear();
            self.daily_active_date = Some(local_date.clone());
            self.counter.set_total(0);
        }

        let already_captured = confirmed_ctx
            .as_ref()
            .is_some_and(|ctx| ctx.recorded_today)
            || self
                .daily_captured_scopes
                .get(&scope_key)
                .map(String::as_str)
                == Some(local_date.as_str())
            || (!self.camera_id.is_empty()
                && self
                    .outbox
                    .as_ref()
                    .zip(self.hotel_id.as_deref())
                    .is_some_and(|(outbox, hid)| {
                        outbox
                            .has_daily_capture(hid, &scope_key, &self.camera_id, &local_date)
                            .unwrap_or(false)
                    }));

        if already_captured {
            self.daily_captured_scopes.insert(scope_key, local_date);
            self.counter.set_total(1);
        }
    }

    pub fn apply_counting_config(&mut self, mode: CountingMode, line: Option<CountingLine>) {
        if self.counting_mode == mode && self.counting_line == line {
            return;
        }
        let prev_total = self.counter.total();
        self.counting_mode = mode;
        self.counting_line = line;
        if self.counting_mode == CountingMode::Crossing
            && let Some(line) = self.counting_line
        {
            let mut crossing = CrossingCounter::new(line, 60.0);
            crossing.total = prev_total;
            self.counter = CounterMode::Crossing(crossing);
        } else {
            let appearance = AppearanceCounter {
                total: prev_total,
                ..Default::default()
            };
            self.counter = CounterMode::Appearance(appearance);
        }
        self.sync_daily_capture_state();
    }

    pub fn start(&mut self, mode: &str, address: &str) {
        if self.session.is_some() {
            return;
        }
        self.mode = mode.to_string();
        self.phone_mode = mode == "phone";
        if self.counting_mode == CountingMode::Crossing && self.counting_line.is_some() {
            self.counter = CounterMode::Crossing(CrossingCounter::new(
                self.counting_line.unwrap_or(CountingLine::new([0, 270], [960, 270], 1)),
                60.0,
            ));
        } else {
            self.counter = CounterMode::Appearance(AppearanceCounter::default());
        }
        self.clear_preview();
        self.sync_daily_capture_state();
        self.counting_state = None;

        let mut session = CaptureSession::new(mode.to_string(), address.to_string(), None);
        if let Err(err) = session.start() {
            self.state = CameraState::Error;
            self.message = err;
            return;
        }
        self.session = Some(session);
        self.frame_deadline = Some(Instant::now() + CAMERA_FIRST_FRAME_TIMEOUT);
        self.stopping_since = None;
        self.state = CameraState::Connecting;
        self.message = "Đang khởi động tiến trình nhận diện ONNX…".to_string();
    }

    pub fn stop(&mut self) {
        if self.session.is_none() || self.state == CameraState::Stopping {
            return;
        }
        if let Some(ref s) = self.session {
            s.stop();
        }
        self.clear_preview();
        self.frame_deadline = None;
        self.stopping_since = Some(Instant::now());
        self.state = CameraState::Stopping;
        self.message = "Đang dừng camera…".to_string();
    }

    pub fn force_stop(&mut self) {
        if let Some(session) = self.session.take() {
            session.force_kill();
        }
        self.clear_preview();
        self.frame_deadline = None;
        self.stopping_since = None;
        self.state = CameraState::Idle;
        self.message.clear();
    }

    pub fn reset(&mut self) {
        self.counter.set_total(0);
        self.drain_observations(None, true);
    }

    pub fn poll(&mut self, region: Option<Zone>, paused: bool) -> bool {
        if self.session.is_none() {
            if self.state == CameraState::Stopping {
                self.stopping_since = None;
                self.state = CameraState::Idle;
                self.message = "Đã dừng.".to_string();
                return true;
            }
            return false;
        }
        if self.state == CameraState::Stopping
            && self
                .stopping_since
                .is_some_and(|started| started.elapsed() >= CAMERA_STOP_FORCE_TIMEOUT)
        {
            self.force_stop();
            self.message = "Đã dừng.".to_string();
            return true;
        }
        let finished = self.session.as_ref().is_none_or(CaptureSession::is_finished);
        let state_before = self.state;
        let message_before = self.message.clone();
        let total_before = self.counter.total();

        self.read_events();
        let changed = self.update_counting_state(region, paused);
        if self.state != CameraState::Stopping {
            self.drain_observations(region, paused || changed);
        }

        let mut new_frame = false;
        if finished {
            self.session = None;
            self.frame_deadline = None;
            self.stopping_since = None;
            if self.state == CameraState::Stopping {
                self.state = CameraState::Idle;
                self.message = "Đã dừng.".to_string();
            } else if self.state != CameraState::Error {
                self.state = CameraState::Error;
                self.message = "Luồng camera đã dừng.".to_string();
            }
        } else if matches!(self.state, CameraState::Connecting | CameraState::Live) {
            if let Some(frame) = self.session.as_ref().and_then(CaptureSession::take_latest_preview) {
                self.frame_number = frame.frame_number;
                self.frame_bytes = Some(frame.rgb_bytes);
                self.boxes = frame.boxes;
                self.frame_deadline = Some(Instant::now() + CAMERA_LIVE_FRAME_TIMEOUT);
                new_frame = true;
                self.state = CameraState::Live;
                self.message.clear();
            } else if self.frame_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                self.state = CameraState::Error;
                self.message = "Không nhận được hình từ camera.".to_string();
            }
        }
        if matches!(self.state, CameraState::Error | CameraState::Stopping) || finished {
            self.clear_preview();
        }
        if self.state == CameraState::Error
            && state_before != CameraState::Error
            && let Some(session) = self.session.as_ref()
        {
            session.stop();
        }

        new_frame
            || self.state != state_before
            || self.message != message_before
            || self.counter.total() != total_before
    }

    fn update_counting_state(&mut self, region: Option<Zone>, paused: bool) -> bool {
        let current = (region, paused);
        let changed = match self.counting_state {
            Some(prev) => {
                if prev.0 != region {
                    self.counter.clear_tracks();
                }
                prev != current
            }
            None => false,
        };
        self.counting_state = Some(current);
        changed
    }

    fn read_events(&mut self) {
        let mut events = Vec::new();
        if let Some(ref s) = self.session {
            while let Some(ev) = s.try_recv_event() {
                events.push(ev);
            }
        }
        for ev in events {
            if self.state == CameraState::Stopping {
                continue;
            }
            if ev.kind == "error" {
                self.state = CameraState::Error;
                self.message = ev.message;
            } else if ev.kind == "status" && self.state == CameraState::Connecting {
                self.message = ev.message;
            }
        }
    }

    fn drain_observations(&mut self, region: Option<Zone>, paused: bool) {
        let mut obs_list = Vec::new();
        if let Some(ref s) = self.session {
            for _ in 0..300 {
                if let Some(o) = s.try_recv_observation() {
                    obs_list.push(o);
                } else {
                    break;
                }
            }
        }
        if paused {
            return;
        }
        for frame in obs_list {
            let obs = frame.observation;
            let sig_map: HashMap<i64, Vec<f32>> = obs.signatures.into_iter().collect();
            let events = match &mut self.counter {
                CounterMode::Phone(counter) => {
                    let filtered: Vec<[i32; 4]> = obs
                        .boxes
                        .into_iter()
                        .filter(|(tid, b)| {
                            sig_map.contains_key(tid)
                                && region.is_none_or(|r| {
                                    let (fx, fy) = foot(*b);
                                    r.contains(fx, fy)
                                })
                        })
                        .map(|(_, b)| b)
                        .collect();
                    counter.update(obs.frame_number, obs.seen_at, filtered)
                }
                CounterMode::Appearance(counter) => {
                    let mut mapped = ObservationMap::with_capacity(obs.boxes.len());
                    for (tid, b) in obs.boxes {
                        let pos = foot(b);
                        let in_region = region.is_none_or(|r| r.contains(pos.0, pos.1));
                        mapped.insert(tid, (in_region, sig_map.get(&tid).cloned(), pos));
                    }
                    counter.update(obs.frame_number, obs.seen_at, &mapped)
                }
                CounterMode::Crossing(counter) => {
                    let mut mapped = ObservationMap::with_capacity(obs.boxes.len());
                    for (tid, b) in obs.boxes {
                        let pos = foot(b);
                        let in_region = region.is_none_or(|r| r.contains(pos.0, pos.1));
                        mapped.insert(tid, (in_region, sig_map.get(&tid).cloned(), pos));
                    }
                    counter.update(obs.frame_number, obs.seen_at, &mapped)
                }
            };

            self.handle_count_events(events, obs.frame_number, &frame.rgb_bytes);
        }
    }

    /// Process detected count events with strict daily deduplication (max 1 capture & upload per room/camera per day).
    /// Returns the number of newly recorded events (0 when deduplicated).
    pub fn handle_count_events(
        &mut self,
        events: Vec<CountEvent>,
        frame_number: u64,
        rgb_bytes: &Arc<[u8]>,
    ) -> usize {
        let mut recorded = 0_usize;
        for ev in events {
            let confirmed_ctx = self
                .photo_context_store
                .as_ref()
                .zip(self.hotel_id.as_deref())
                .zip(self.workstation_id.as_deref())
                .and_then(|((pc_store, hid), wid)| {
                    pc_store.get_confirmed_context(hid, wid, &self.camera_id, Utc::now())
                });

            let local_date = confirmed_ctx
                .as_ref()
                .and_then(|ctx| ctx.local_date.as_deref())
                .filter(|d| !d.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| hotel_local_date(ev.occurred_at));

            let scope_key = daily_scope_key(
                confirmed_ctx
                    .as_ref()
                    .and_then(|ctx| ctx.room.as_ref().map(|r| r.id.as_str())),
                &self.camera_id,
            );

            if self.daily_active_date.as_deref() != Some(local_date.as_str()) {
                self.daily_captured_scopes.clear();
                self.daily_active_date = Some(local_date.clone());
                self.counter.set_total(0);
            }

            if confirmed_ctx.as_ref().is_some_and(|ctx| ctx.recorded_today) {
                self.daily_captured_scopes
                    .insert(scope_key.clone(), local_date.clone());
                if !self.camera_id.is_empty()
                    && let Some(ref outbox) = self.outbox
                    && let Some(hotel_id) = self.hotel_id.as_deref()
                {
                    let _ = outbox.mark_daily_capture_recorded(
                        hotel_id,
                        &scope_key,
                        &local_date,
                        &self.camera_id,
                        &ev.event_id,
                        ev.occurred_at,
                    );
                }
                self.counter.set_total(1);
                continue;
            }

            if self
                .daily_captured_scopes
                .get(&scope_key)
                .map(String::as_str)
                == Some(local_date.as_str())
            {
                self.counter.set_total(1);
                continue;
            }

            if !self.camera_id.is_empty()
                && let Some(ref outbox) = self.outbox
                && let Some(hotel_id) = self.hotel_id.as_deref()
            {
                match outbox.enqueue_daily_unique_for_hotel(
                    hotel_id,
                    &self.camera_id,
                    &scope_key,
                    &local_date,
                    ev.delta,
                    ev.occurred_at,
                    Some(&ev.event_id),
                    None,
                    ev.direction.as_deref(),
                ) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        self.daily_captured_scopes.insert(scope_key, local_date);
                        self.counter.set_total(1);
                        continue;
                    }
                    Err(_) => continue,
                }
            }

            self.daily_captured_scopes.insert(scope_key, local_date);
            self.counter.set_total(1);
            recorded += 1;

            let telegram_enabled = self
                .photo_context_store
                .as_ref()
                .zip(self.hotel_id.as_deref())
                .zip(self.workstation_id.as_deref())
                .is_some_and(|((pc_store, hid), wid)| {
                    pc_store.is_telegram_photo_enabled(hid, wid)
                });

            if self.mode != "demo"
                && ev.frame_number == frame_number
                && let Some(ref writer) = self.photo_writer
                && let Some(hid) = self.hotel_id.as_deref()
            {
                if telegram_enabled && !self.camera_id.is_empty() {
                    writer.submit_telegram(TelegramPhotoJob {
                        event_id: ev.event_id.clone(),
                        hotel_id: hid.to_string(),
                        camera_id: self.camera_id.clone(),
                        captured_at: ev.occurred_at,
                        direction: ev.direction.clone(),
                        rgb_bytes: Arc::clone(rgb_bytes),
                        width: WIDTH as u32,
                        height: HEIGHT as u32,
                    });
                }
                if self.photo_capture_enabled
                    && let Some(confirmed_ctx) = confirmed_ctx
                {
                    writer.submit(SavePhotoJob {
                        event_id: ev.event_id,
                        hotel_id: hid.to_string(),
                        camera_id: self.camera_id.clone(),
                        room: confirmed_ctx.room,
                        camera_name: confirmed_ctx.camera_name,
                        captured_at: ev.occurred_at,
                        rgb_bytes: Arc::clone(rgb_bytes),
                        width: WIDTH as u32,
                        height: HEIGHT as u32,
                    });
                }
            }
        }
        recorded
    }

    fn clear_preview(&mut self) {
        self.frame_bytes = None;
        self.boxes.clear();
        self.counter.clear_tracks();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_live_camera_reports_error_without_repainting_the_window() {
        let mut camera = CameraRuntime::new("test".to_string(), None);
        camera.session = Some(CaptureSession::new("rtsp".to_string(), String::new(), None));
        camera.state = CameraState::Live;
        camera.frame_deadline = Some(Instant::now());

        assert!(camera.poll(None, false));
        assert_eq!(camera.state, CameraState::Error);
    }

    #[test]
    fn force_stop_detaches_session_and_resets_stopping_state() {
        let mut camera = CameraRuntime::new("test".to_string(), None);
        camera.session = Some(CaptureSession::new("phone".to_string(), String::new(), None));
        camera.stop();
        assert_eq!(camera.state, CameraState::Stopping);
        assert!(camera.session.is_some());

        camera.force_stop();
        assert_eq!(camera.state, CameraState::Idle);
        assert!(camera.session.is_none());
        assert!(camera.message.is_empty());
    }

    #[test]
    fn stopping_timeout_recovers_to_idle_automatically() {
        let mut camera = CameraRuntime::new("test".to_string(), None);
        camera.session = Some(CaptureSession::new("phone".to_string(), String::new(), None));
        camera.state = CameraState::Stopping;
        camera.stopping_since = Some(Instant::now() - CAMERA_STOP_FORCE_TIMEOUT);

        assert!(camera.poll(None, false));
        assert_eq!(camera.state, CameraState::Idle);
        assert!(camera.session.is_none());
    }
}
