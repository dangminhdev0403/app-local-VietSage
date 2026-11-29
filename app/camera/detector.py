"""Standalone ONNX Runtime CPU Detector for VietSage Camera (YOLO26n).

Zero PyTorch or Ultralytics runtime dependency.
Requires only: numpy, onnxruntime, opencv-python-headless.
"""

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Iterable, List, Optional, Tuple, Union

import cv2
import numpy as np
import onnxruntime as ort

from app.camera.geometry import ROOT


DEFAULT_MODEL_PATH = ROOT / "models" / "yolo26n.onnx"


def resolve_model_path(model_path: Union[str, Path, None] = None) -> Path:
    if model_path is not None:
        return Path(model_path)
    env_override = os.environ.get("VIETSAGE_ONNX_MODEL")
    if env_override:
        return Path(env_override)
    return DEFAULT_MODEL_PATH


@dataclass
class DetectionResult:
    boxes: np.ndarray       # Shape (N, 4), [x1, y1, x2, y2]
    scores: np.ndarray      # Shape (N,), confidence scores
    class_ids: np.ndarray   # Shape (N,), integer class IDs


class ONNXDetectorCPU:
    """Windows x64 ONNX Runtime CPU detector for YOLO26n."""

    def __init__(
        self,
        model_path: Union[str, Path, None] = None,
        conf_threshold: float = 0.25,
        iou_threshold: float = 0.45,
        target_classes: Optional[Iterable[int]] = (0,),
        input_size: Tuple[int, int] = (640, 640),
        num_threads: Optional[int] = None,
    ):
        resolved = resolve_model_path(model_path)
        if not resolved.is_file():
            raise FileNotFoundError(f"Không tìm thấy mô hình ONNX: {resolved}")
        self.model_path = str(resolved)
        self.conf_threshold = float(conf_threshold)
        self.iou_threshold = float(iou_threshold)
        self.target_classes = set(target_classes) if target_classes is not None else None
        self.input_size = input_size  # (width, height)
        if num_threads is None:
            cores = os.cpu_count() or 4
            num_threads = max(1, min(4, cores // 2))

        so = ort.SessionOptions()
        so.intra_op_num_threads = int(num_threads)
        so.inter_op_num_threads = 1
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL

        self.session = ort.InferenceSession(
            self.model_path,
            sess_options=so,
            providers=["CPUExecutionProvider"],
        )

        self.input_name = self.session.get_inputs()[0].name
        self.output_names = [o.name for o in self.session.get_outputs()]
        self.output_shape = self.session.get_outputs()[0].shape

        # Distinguish NMS-free end-to-end head [1, 300, 6] vs Raw head [1, 84, 8400]
        self.is_nms_free = len(self.output_shape) == 3 and self.output_shape[2] == 6

    def preprocess(self, img: np.ndarray) -> Tuple[np.ndarray, float, Tuple[int, int]]:
        """Letterbox resize with constant aspect ratio and normalization."""
        h, w = img.shape[:2]
        tw, th = self.input_size
        scale = min(tw / w, th / h)
        nw, nh = int(round(w * scale)), int(round(h * scale))
        pad_x, pad_y = (tw - nw) // 2, (th - nh) // 2

        if (nw, nh) != (w, h):
            resized = cv2.resize(img, (nw, nh), interpolation=cv2.INTER_LINEAR)
        else:
            resized = img

        canvas = np.full((th, tw, 3), 114, dtype=np.uint8)
        canvas[pad_y : pad_y + nh, pad_x : pad_x + nw] = resized

        # BGR -> RGB, HWC -> CHW, / 255.0
        blob = canvas[:, :, ::-1].transpose(2, 0, 1).astype(np.float32) / 255.0
        blob = np.expand_dims(blob, axis=0)
        return np.ascontiguousarray(blob), scale, (pad_x, pad_y)

    def _nms(self, boxes: np.ndarray, scores: np.ndarray) -> List[int]:
        """Pure NumPy Non-Maximum Suppression."""
        x1 = boxes[:, 0]
        y1 = boxes[:, 1]
        x2 = boxes[:, 2]
        y2 = boxes[:, 3]
        areas = (x2 - x1) * (y2 - y1)
        order = scores.argsort()[::-1]

        keep: List[int] = []
        while order.size > 0:
            i = int(order[0])
            keep.append(i)
            if order.size == 1:
                break
            xx1 = np.maximum(x1[i], x1[order[1:]])
            yy1 = np.maximum(y1[i], y1[order[1:]])
            xx2 = np.minimum(x2[i], x2[order[1:]])
            yy2 = np.minimum(y2[i], y2[order[1:]])

            w = np.maximum(0.0, xx2 - xx1)
            h = np.maximum(0.0, yy2 - yy1)
            inter = w * h
            iou = inter / (areas[i] + areas[order[1:]] - inter + 1e-7)

            inds = np.where(iou <= self.iou_threshold)[0]
            order = order[inds + 1]

        return keep

    def postprocess(
        self,
        output: np.ndarray,
        orig_shape: Tuple[int, int],
        scale: float,
        pad: Tuple[int, int],
    ) -> DetectionResult:
        """Decode bounding boxes and scale back to original image space."""
        orig_h, orig_w = orig_shape
        pad_x, pad_y = pad

        if self.is_nms_free:
            preds = output[0]  # Shape (300, 6): [x1, y1, x2, y2, score, class_id]
            mask = preds[:, 4] >= self.conf_threshold
            filtered = preds[mask]

            if len(filtered) == 0:
                return DetectionResult(
                    boxes=np.empty((0, 4), dtype=np.float32),
                    scores=np.empty((0,), dtype=np.float32),
                    class_ids=np.empty((0,), dtype=np.int32),
                )

            boxes = filtered[:, :4].copy()
            scores = filtered[:, 4].copy()
            class_ids = filtered[:, 5].astype(np.int32)

            if self.target_classes is not None:
                cls_mask = np.isin(class_ids, list(self.target_classes))
                boxes = boxes[cls_mask]
                scores = scores[cls_mask]
                class_ids = class_ids[cls_mask]

            if len(boxes) == 0:
                return DetectionResult(
                    boxes=np.empty((0, 4), dtype=np.float32),
                    scores=np.empty((0,), dtype=np.float32),
                    class_ids=np.empty((0,), dtype=np.int32),
                )

            boxes[:, [0, 2]] = np.clip((boxes[:, [0, 2]] - pad_x) / scale, 0, orig_w)
            boxes[:, [1, 3]] = np.clip((boxes[:, [1, 3]] - pad_y) / scale, 0, orig_h)
            return DetectionResult(boxes=boxes, scores=scores, class_ids=class_ids)

        preds = output[0].T  # Shape (8400, 84)
        boxes_raw = preds[:, :4]
        cls_scores = preds[:, 4:]

        max_scores = np.max(cls_scores, axis=1)
        max_classes = np.argmax(cls_scores, axis=1)

        mask = max_scores >= self.conf_threshold
        if self.target_classes is not None:
            mask = mask & np.isin(max_classes, list(self.target_classes))

        if not np.any(mask):
            return DetectionResult(
                boxes=np.empty((0, 4), dtype=np.float32),
                scores=np.empty((0,), dtype=np.float32),
                class_ids=np.empty((0,), dtype=np.int32),
            )

        valid_boxes = boxes_raw[mask]
        valid_scores = max_scores[mask]
        valid_classes = max_classes[mask]

        x1 = valid_boxes[:, 0] - valid_boxes[:, 2] / 2
        y1 = valid_boxes[:, 1] - valid_boxes[:, 3] / 2
        x2 = valid_boxes[:, 0] + valid_boxes[:, 2] / 2
        y2 = valid_boxes[:, 1] + valid_boxes[:, 3] / 2
        boxes_xyxy = np.column_stack([x1, y1, x2, y2])

        final_boxes, final_scores, final_classes = [], [], []
        for cls_id in np.unique(valid_classes):
            c_mask = valid_classes == cls_id
            c_boxes = boxes_xyxy[c_mask]
            c_scores = valid_scores[c_mask]
            keep = self._nms(c_boxes, c_scores)
            final_boxes.append(c_boxes[keep])
            final_scores.append(c_scores[keep])
            final_classes.append(np.full(len(keep), cls_id, dtype=np.int32))

        boxes = np.vstack(final_boxes)
        scores = np.concatenate(final_scores)
        class_ids = np.concatenate(final_classes)

        boxes[:, [0, 2]] = np.clip((boxes[:, [0, 2]] - pad_x) / scale, 0, orig_w)
        boxes[:, [1, 3]] = np.clip((boxes[:, [1, 3]] - pad_y) / scale, 0, orig_h)
        return DetectionResult(boxes=boxes, scores=scores, class_ids=class_ids)

    def detect(self, img: np.ndarray) -> DetectionResult:
        """Run end-to-end person detection on a single BGR frame."""
        blob, scale, pad = self.preprocess(img)
        outputs = self.session.run(self.output_names, {self.input_name: blob})
        return self.postprocess(outputs[0], img.shape[:2], scale, pad)
