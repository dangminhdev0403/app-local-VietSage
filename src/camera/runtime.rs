//! Runtime state for one camera, counting appearances / phone presence, backed by SQLite outbox.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::Utc;

use crate::camera::capture::CaptureSession;
use crate::camera::geometry::{foot, Zone, HEIGHT, WIDTH};
use crate::camera::outbox::CameraOutbox;

pub type TrackObservation = (bool, Option<Vec<f32>>, (i32, i32));
pub type ObservationMap = HashMap<i64, TrackObservation>;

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
}

impl Default for AppearanceCounter {
    fn default() -> Self {
        Self::new(60.0)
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
        }
    }

    pub fn update(&mut self, now: f64, observations: &ObservationMap) {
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
                    SeenPerson {
                        last_seen: now,
                        position: pos,
                        signatures: Vec::with_capacity(3),
                    }
                }
            };
            Self::observe(&mut person, now, Some(sig), pos);
            self.people.insert(tid, person);
            self.waiting.remove(&tid);
        }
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
        if best_score >= 0.89 && (candidates.len() == 1 || best_score - candidates[1].0 >= 0.04) {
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
        if person.signatures.is_empty() || (person.signatures.len() < 3 && max_sim < 0.97) {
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

    pub fn update(&mut self, now: f64, mut boxes: Vec<[i32; 4]>) {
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
            return;
        }
        self.streak += 1;
        if self.streak >= 8 {
            self.total += 1;
            self.peak += 1;
            self.streak = 0;
        }
    }
}

pub enum CounterMode {
    Appearance(AppearanceCounter),
    Phone(PhonePresenceCounter),
}

impl CounterMode {
    #[must_use]
    pub const fn total(&self) -> i64 {
        match self {
            Self::Appearance(c) => c.total,
            Self::Phone(c) => c.total,
        }
    }

    pub fn set_total(&mut self, v: i64) {
        match self {
            Self::Appearance(c) => c.total = v,
            Self::Phone(c) => c.total = v,
        }
    }

    pub fn clear_tracks(&mut self) {
        match self {
            Self::Appearance(c) => c.clear_tracks(),
            Self::Phone(c) => c.clear_tracks(),
        }
    }
}

pub struct CameraRuntime {
    pub camera_id: String,
    pub outbox: Option<Arc<CameraOutbox>>,
    pub session: Option<CaptureSession>,
    pub state: CameraState,
    pub message: String,
    pub frame_bytes: Option<Vec<u8>>,
    pub frame_number: u64,
    pub boxes: HashMap<i64, [i32; 4]>,
    pub counter: CounterMode,
    pub phone_mode: bool,
    counting_state: Option<(Option<Zone>, bool)>,
}

impl CameraRuntime {
    #[must_use]
    pub fn new(camera_id: String, outbox: Option<Arc<CameraOutbox>>) -> Self {
        Self {
            camera_id,
            outbox,
            session: None,
            state: CameraState::Idle,
            message: String::new(),
            frame_bytes: None,
            frame_number: 0,
            boxes: HashMap::new(),
            counter: CounterMode::Appearance(AppearanceCounter::default()),
            phone_mode: false,
            counting_state: None,
        }
    }

    pub fn start(&mut self, mode: &str, address: &str) {
        if self.session.is_some() {
            return;
        }
        let is_phone = mode == "phone";
        if is_phone != self.phone_mode {
            self.counter = if is_phone {
                CounterMode::Phone(PhonePresenceCounter::default())
            } else {
                CounterMode::Appearance(AppearanceCounter::default())
            };
            self.phone_mode = is_phone;
        }
        self.clear_preview();
        self.counting_state = None;

        let mut session = CaptureSession::new(mode.to_string(), address.to_string(), None);
        if let Err(err) = session.start() {
            self.state = CameraState::Error;
            self.message = err;
            return;
        }
        self.session = Some(session);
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
        self.state = CameraState::Stopping;
        self.message = "Đang dừng camera…".to_string();
    }

    pub fn reset(&mut self) {
        self.counter.set_total(0);
        self.drain_observations(None, true);
    }

    pub fn poll(&mut self, region: Option<Zone>, paused: bool) -> bool {
        if self.session.is_none() {
            return false;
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

        let delta = self.counter.total() - total_before;
        if delta > 0
            && !self.camera_id.is_empty()
            && let Some(ref outbox) = self.outbox
        {
            // INTENTIONAL: never interrupt live counting or CCCD scanner on transient local SQLite lock
            let _ = outbox.enqueue(&self.camera_id, delta, Utc::now(), None, None);
        }

        let mut new_frame = false;
        if matches!(self.state, CameraState::Error | CameraState::Stopping) || finished {
            self.clear_preview();
            if finished {
                self.session = None;
                if self.state != CameraState::Error {
                    self.state = CameraState::Idle;
                    self.message = "Đã dừng. Bấm Bắt đầu để kết nối lại.".to_string();
                }
            }
        } else if let Some(frame) = self
            .session
            .as_ref()
            .and_then(CaptureSession::take_latest_preview)
        {
            self.frame_number = frame.frame_number;
            self.frame_bytes = Some(frame.rgb_bytes);
            self.boxes = frame.boxes;
            new_frame = true;
            if self.state != CameraState::Live {
                self.state = CameraState::Live;
                self.message.clear();
            }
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
        for obs in obs_list {
            let sig_map: HashMap<i64, Vec<f32>> = obs.signatures.into_iter().collect();
            match &mut self.counter {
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
                    counter.update(obs.seen_at, filtered);
                }
                CounterMode::Appearance(counter) => {
                    let mut mapped = ObservationMap::with_capacity(obs.boxes.len());
                    for (tid, b) in obs.boxes {
                        let pos = foot(b);
                        let in_region = region.is_none_or(|r| r.contains(pos.0, pos.1));
                        mapped.insert(tid, (in_region, sig_map.get(&tid).cloned(), pos));
                    }
                    counter.update(obs.seen_at, &mapped);
                }
            }
        }
    }

    fn clear_preview(&mut self) {
        self.frame_bytes = None;
        self.boxes.clear();
        self.counter.clear_tracks();
    }
}
