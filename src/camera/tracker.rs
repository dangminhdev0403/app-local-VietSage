//! Lightweight pure-Rust two-stage ByteTrack-style multi-object tracker.

use std::collections::{HashMap, HashSet};

fn iou_box(a: [f32; 4], b: [f32; 4]) -> f32 {
    let xx1 = a[0].max(b[0]);
    let yy1 = a[1].max(b[1]);
    let xx2 = a[2].min(b[2]);
    let yy2 = a[3].min(b[3]);

    let inter_w = (xx2 - xx1).max(0.0);
    let inter_h = (yy2 - yy1).max(0.0);
    let inter = inter_w * inter_h;

    let area_a = (a[2] - a[0]).max(0.0) * (a[3] - a[1]).max(0.0);
    let area_b = (b[2] - b[0]).max(0.0) * (b[3] - b[1]).max(0.0);
    let union = area_a + area_b - inter;
    if union > 1e-7 {
        inter / union
    } else {
        0.0
    }
}

fn match_iou(
    track_boxes: &[[f32; 4]],
    det_boxes: &[[f32; 4]],
    iou_threshold: f32,
) -> (Vec<(usize, usize)>, Vec<usize>, Vec<usize>) {
    let num_tracks = track_boxes.len();
    let num_dets = det_boxes.len();
    if num_tracks == 0 || num_dets == 0 {
        return (
            Vec::new(),
            (0..num_tracks).collect(),
            (0..num_dets).collect(),
        );
    }

    let mut candidates: Vec<(f32, usize, usize)> = Vec::new();
    for (ti, tb) in track_boxes.iter().enumerate() {
        for (di, db) in det_boxes.iter().enumerate() {
            let score = iou_box(*tb, *db);
            if score >= iou_threshold {
                candidates.push((score, ti, di));
            }
        }
    }
    if candidates.is_empty() {
        return (
            Vec::new(),
            (0..num_tracks).collect(),
            (0..num_dets).collect(),
        );
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0));

    let mut matched_tracks = HashSet::new();
    let mut matched_dets = HashSet::new();
    let mut matches = Vec::new();
    for (_, ti, di) in candidates {
        if matched_tracks.contains(&ti) || matched_dets.contains(&di) {
            continue;
        }
        matched_tracks.insert(ti);
        matched_dets.insert(di);
        matches.push((ti, di));
    }
    let unmatched_tracks = (0..num_tracks)
        .filter(|i| !matched_tracks.contains(i))
        .collect();
    let unmatched_dets = (0..num_dets)
        .filter(|i| !matched_dets.contains(i))
        .collect();
    (matches, unmatched_tracks, unmatched_dets)
}

#[derive(Debug, Clone)]
struct TrackState {
    track_id: i64,
    bbox: [f32; 4],
    score: f32,
    velocity: [f32; 4],
    lost_frames: usize,
    hits: usize,
}

impl TrackState {
    fn new(track_id: i64, bbox: [f32; 4], score: f32) -> Self {
        Self {
            track_id,
            bbox,
            score,
            velocity: [0.0; 4],
            lost_frames: 0,
            hits: 1,
        }
    }

    fn predict(&self) -> [f32; 4] {
        let damping = 0.85f32.powi(self.lost_frames as i32);
        let predicted = [
            self.bbox[0] + self.velocity[0] * damping,
            self.bbox[1] + self.velocity[1] * damping,
            self.bbox[2] + self.velocity[2] * damping,
            self.bbox[3] + self.velocity[3] * damping,
        ];
        if predicted[2] <= predicted[0] + 1.0 || predicted[3] <= predicted[1] + 1.0 {
            self.bbox
        } else {
            predicted
        }
    }

    fn update(&mut self, bbox: [f32; 4], score: f32) {
        for i in 0..4 {
            let delta = bbox[i] - self.bbox[i];
            self.velocity[i] = 0.5 * self.velocity[i] + 0.5 * delta;
        }
        self.bbox = bbox;
        self.score = score;
        self.lost_frames = 0;
        self.hits += 1;
    }
}

pub struct PersonTracker {
    pub high_thresh: f32,
    pub low_thresh: f32,
    pub match_iou: f32,
    pub second_iou: f32,
    pub max_lost_frames: usize,
    next_id: i64,
    tracks: Vec<TrackState>,
}

impl Default for PersonTracker {
    fn default() -> Self {
        Self::new(0.45, 0.20, 0.25, 0.45, 24)
    }
}

impl PersonTracker {
    pub fn new(
        high_thresh: f32,
        low_thresh: f32,
        match_iou: f32,
        second_iou: f32,
        max_lost_frames: usize,
    ) -> Self {
        Self {
            high_thresh,
            low_thresh,
            match_iou,
            second_iou,
            max_lost_frames,
            next_id: 1,
            tracks: Vec::new(),
        }
    }

    pub fn reset(&mut self) {
        self.next_id = 1;
        self.tracks.clear();
    }

    pub fn update(
        &mut self,
        boxes: &[[f32; 4]],
        scores: &[f32],
    ) -> (HashMap<i64, [i32; 4]>, HashMap<i64, f32>) {
        let mut high_boxes = Vec::new();
        let mut high_scores = Vec::new();
        let mut low_boxes = Vec::new();
        let mut low_scores = Vec::new();

        for (b, &s) in boxes.iter().zip(scores.iter()) {
            if s >= self.high_thresh {
                high_boxes.push(*b);
                high_scores.push(s);
            } else if s >= self.low_thresh {
                low_boxes.push(*b);
                low_scores.push(s);
            }
        }

        let predicted: Vec<[f32; 4]> = self.tracks.iter().map(|t| t.predict()).collect();

        // Stage 1: match high-confidence detections to all tracks
        let (matches_1, unmatched_t_idx, unmatched_high_idx) =
            match_iou(&predicted, &high_boxes, self.match_iou);
        let mut updated_ids = HashSet::new();
        for (ti, di) in matches_1 {
            let track = &mut self.tracks[ti];
            track.update(high_boxes[di], high_scores[di]);
            updated_ids.insert(track.track_id);
        }

        // Stage 2: match low-confidence detections only to currently active unmatched tracks
        let active_unmatched: Vec<usize> = unmatched_t_idx
            .into_iter()
            .filter(|&i| self.tracks[i].lost_frames == 0)
            .collect();
        if !active_unmatched.is_empty() && !low_boxes.is_empty() {
            let sub_pred: Vec<[f32; 4]> = active_unmatched.iter().map(|&i| predicted[i]).collect();
            let (matches_2, _, _) = match_iou(&sub_pred, &low_boxes, self.second_iou);
            for (sub_i, di) in matches_2 {
                let track = &mut self.tracks[active_unmatched[sub_i]];
                track.update(low_boxes[di], low_scores[di]);
                updated_ids.insert(track.track_id);
            }
        }

        // Age unmatched tracks and prune stale ones
        let mut surviving = Vec::with_capacity(self.tracks.len() + unmatched_high_idx.len());
        for mut track in self.tracks.drain(..) {
            if !updated_ids.contains(&track.track_id) {
                track.lost_frames += 1;
            }
            if track.lost_frames <= self.max_lost_frames {
                surviving.push(track);
            }
        }

        // Spawn new tracks for unmatched high-confidence detections
        for di in unmatched_high_idx {
            let new_track = TrackState::new(self.next_id, high_boxes[di], high_scores[di]);
            self.next_id += 1;
            surviving.push(new_track);
        }
        self.tracks = surviving;

        let mut active_boxes = HashMap::new();
        let mut active_scores = HashMap::new();
        for track in &self.tracks {
            if track.lost_frames == 0 {
                active_boxes.insert(
                    track.track_id,
                    [
                        track.bbox[0] as i32,
                        track.bbox[1] as i32,
                        track.bbox[2] as i32,
                        track.bbox[3] as i32,
                    ],
                );
                active_scores.insert(track.track_id, track.score);
            }
        }
        (active_boxes, active_scores)
    }
}
