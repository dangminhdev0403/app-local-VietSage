"""Lightweight pure-NumPy ByteTrack-style multi-object tracker.

Avoids PyTorch, Ultralytics, SciPy, and lap dependencies while maintaining
two-stage high/low confidence IoU association and velocity prediction.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

import numpy as np


def _iou_matrix(a: np.ndarray, b: np.ndarray) -> np.ndarray:
    """Compute pairwise IoU between (M, 4) and (N, 4) xyxy boxes."""
    if len(a) == 0 or len(b) == 0:
        return np.empty((len(a), len(b)), dtype=np.float32)

    xx1 = np.maximum(a[:, None, 0], b[None, :, 0])
    yy1 = np.maximum(a[:, None, 1], b[None, :, 1])
    xx2 = np.minimum(a[:, None, 2], b[None, :, 2])
    yy2 = np.minimum(a[:, None, 3], b[None, :, 3])

    inter_w = np.maximum(0.0, xx2 - xx1)
    inter_h = np.maximum(0.0, yy2 - yy1)
    inter = inter_w * inter_h

    area_a = np.maximum(0.0, a[:, 2] - a[:, 0]) * np.maximum(0.0, a[:, 3] - a[:, 1])
    area_b = np.maximum(0.0, b[:, 2] - b[:, 0]) * np.maximum(0.0, b[:, 3] - b[:, 1])
    union = area_a[:, None] + area_b[None, :] - inter
    return np.where(union > 1e-7, inter / union, 0.0).astype(np.float32)


def _match_iou(
    track_boxes: np.ndarray,
    det_boxes: np.ndarray,
    iou_threshold: float,
) -> Tuple[List[Tuple[int, int]], List[int], List[int]]:
    """Greedy highest-IoU one-to-one assignment."""
    num_tracks = len(track_boxes)
    num_dets = len(det_boxes)
    if num_tracks == 0 or num_dets == 0:
        return [], list(range(num_tracks)), list(range(num_dets))

    ious = _iou_matrix(track_boxes, det_boxes)
    candidates = np.argwhere(ious >= iou_threshold)
    if len(candidates) == 0:
        return [], list(range(num_tracks)), list(range(num_dets))

    order = np.argsort(ious[candidates[:, 0], candidates[:, 1]])[::-1]
    matched_tracks = set()
    matched_dets = set()
    matches: List[Tuple[int, int]] = []
    for idx in order:
        t_idx, d_idx = int(candidates[idx, 0]), int(candidates[idx, 1])
        if t_idx in matched_tracks or d_idx in matched_dets:
            continue
        matched_tracks.add(t_idx)
        matched_dets.add(d_idx)
        matches.append((t_idx, d_idx))

    unmatched_tracks = [i for i in range(num_tracks) if i not in matched_tracks]
    unmatched_dets = [i for i in range(num_dets) if i not in matched_dets]
    return matches, unmatched_tracks, unmatched_dets


@dataclass
class _TrackState:
    track_id: int
    box: np.ndarray          # float32 [x1, y1, x2, y2]
    score: float
    velocity: np.ndarray = field(default_factory=lambda: np.zeros(4, dtype=np.float32))
    lost_frames: int = 0
    hits: int = 1

    def predict(self) -> np.ndarray:
        damping = 0.85 ** self.lost_frames
        predicted = self.box + self.velocity * damping
        # Ensure valid non-inverted box
        if predicted[2] <= predicted[0] + 1.0 or predicted[3] <= predicted[1] + 1.0:
            return self.box
        return predicted

    def update(self, box: np.ndarray, score: float) -> None:
        delta = box - self.box
        self.velocity = 0.5 * self.velocity + 0.5 * delta
        self.box = box.astype(np.float32, copy=True)
        self.score = float(score)
        self.lost_frames = 0
        self.hits += 1


class PersonTracker:
    """Two-stage ByteTrack-style tracker outputting stable integer IDs."""

    def __init__(
        self,
        high_thresh: float = 0.45,
        low_thresh: float = 0.20,
        match_iou: float = 0.25,
        second_iou: float = 0.45,
        max_lost_frames: int = 24,
    ):
        self.high_thresh = float(high_thresh)
        self.low_thresh = float(low_thresh)
        self.match_iou = float(match_iou)
        self.second_iou = float(second_iou)
        self.max_lost_frames = int(max_lost_frames)
        self._next_id = 1
        self._tracks: List[_TrackState] = []

    def reset(self) -> None:
        self._next_id = 1
        self._tracks.clear()

    def update(
        self,
        boxes: np.ndarray,
        scores: np.ndarray,
    ) -> Tuple[Dict[int, Tuple[int, int, int, int]], Dict[int, float]]:
        """Update tracks with frame detections and return active (boxes, scores)."""
        boxes = np.asarray(boxes, dtype=np.float32).reshape(-1, 4) if len(boxes) else np.empty((0, 4), dtype=np.float32)
        scores = np.asarray(scores, dtype=np.float32).reshape(-1) if len(scores) else np.empty((0,), dtype=np.float32)

        high_mask = scores >= self.high_thresh
        low_mask = (scores >= self.low_thresh) & (~high_mask)

        high_boxes, high_scores = boxes[high_mask], scores[high_mask]
        low_boxes, low_scores = boxes[low_mask], scores[low_mask]

        predicted = (
            np.vstack([t.predict() for t in self._tracks])
            if self._tracks
            else np.empty((0, 4), dtype=np.float32)
        )

        # Stage 1: match high-confidence detections to all tracks (active + recently lost)
        matches_1, unmatched_t_idx, unmatched_high_idx = _match_iou(
            predicted, high_boxes, self.match_iou
        )
        updated_ids = set()
        for t_idx, d_idx in matches_1:
            track = self._tracks[t_idx]
            track.update(high_boxes[d_idx], float(high_scores[d_idx]))
            updated_ids.add(track.track_id)

        # Stage 2: match low-confidence detections only to currently active (not lost) unmatched tracks
        active_unmatched = [i for i in unmatched_t_idx if self._tracks[i].lost_frames == 0]
        if active_unmatched and len(low_boxes):
            sub_pred = predicted[active_unmatched]
            matches_2, _, _ = _match_iou(sub_pred, low_boxes, self.second_iou)
            for sub_i, d_idx in matches_2:
                track = self._tracks[active_unmatched[sub_i]]
                track.update(low_boxes[d_idx], float(low_scores[d_idx]))
                updated_ids.add(track.track_id)

        # Age unmatched tracks and prune stale ones
        surviving: List[_TrackState] = []
        for track in self._tracks:
            if track.track_id not in updated_ids:
                track.lost_frames += 1
            if track.lost_frames <= self.max_lost_frames:
                surviving.append(track)

        # Spawn new tracks for unmatched high-confidence detections
        for d_idx in unmatched_high_idx:
            new_track = _TrackState(
                track_id=self._next_id,
                box=high_boxes[d_idx].astype(np.float32, copy=True),
                score=float(high_scores[d_idx]),
            )
            self._next_id += 1
            surviving.append(new_track)
            updated_ids.add(new_track.track_id)

        self._tracks = surviving

        active_boxes: Dict[int, Tuple[int, int, int, int]] = {}
        active_scores: Dict[int, float] = {}
        for track in self._tracks:
            if track.lost_frames == 0:
                x1, y1, x2, y2 = track.box.astype(np.int32).tolist()
                active_boxes[track.track_id] = (x1, y1, x2, y2)
                active_scores[track.track_id] = track.score
        return active_boxes, active_scores
