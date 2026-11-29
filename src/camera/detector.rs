//! Standalone ONNX Runtime CPU Detector for VietSage Camera (YOLO26n NMS-free + Raw head).
//!
//! Pure Rust preprocessing (bilinear letterbox resize + RGB HWC->CHW float32 / 255.0)
//! with reusable NCHW tensor buffer and zero-copy output postprocessing.

use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ort::environment::Environment;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::{TensorRef, ValueType};

use crate::camera::geometry::app_root_dir;

static ORT_ENV: OnceLock<Result<Environment, String>> = OnceLock::new();

fn ort_environment() -> Result<Environment, String> {
    ORT_ENV
        .get_or_init(|| {
            ort::init()
                .with_name("vietsage_camera")
                .build()
                .map_err(|e| format!("Không khởi tạo được ONNX Runtime: {e}"))
        })
        .clone()
}

#[must_use]
pub fn resolve_model_path(model_path: Option<&Path>) -> PathBuf {
    if let Some(p) = model_path {
        return p.to_path_buf();
    }
    if let Ok(env_override) = env::var("VIETSAGE_ONNX_MODEL")
        && !env_override.trim().is_empty()
    {
        return PathBuf::from(env_override);
    }
    app_root_dir().join("models").join("yolo26n.onnx")
}

#[derive(Debug, Clone)]
pub struct DetectionResult {
    pub boxes: Vec<[f32; 4]>,
    pub scores: Vec<f32>,
    pub class_ids: Vec<i32>,
}

struct PostprocessConfig<'a> {
    conf_threshold: f32,
    iou_threshold: f32,
    is_nms_free: bool,
    target_classes: Option<&'a HashSet<i32>>,
}

pub struct ONNXDetectorCPU {
    pub model_path: PathBuf,
    pub conf_threshold: f32,
    pub iou_threshold: f32,
    pub target_classes: Option<HashSet<i32>>,
    pub input_size: (usize, usize),
    pub is_nms_free: bool,
    input_name: String,
    session: Session,
    /// Reusable NCHW f32 tensor buffer (`3 * tw * th`) to avoid ~5 MB allocation per frame.
    blob_buf: Vec<f32>,
}

impl ONNXDetectorCPU {
    pub fn new(
        model_path: Option<&Path>,
        conf_threshold: f32,
        iou_threshold: f32,
        target_classes: Option<&[i32]>,
        input_size: (usize, usize),
        num_threads: Option<usize>,
    ) -> Result<Self, String> {
        let resolved = resolve_model_path(model_path);
        if !resolved.is_file() {
            return Err(format!("Không tìm thấy mô hình ONNX: {}", resolved.display()));
        }

        let threads = num_threads.unwrap_or_else(|| {
            let cores = std::thread::available_parallelism()
                .map(std::num::NonZero::get)
                .unwrap_or(4);
            (cores / 2).clamp(1, 4)
        });

        let env = ort_environment()?;
        let session = Session::builder(&env)
            .map_err(|e| format!("Session builder error: {e}"))?
            .with_intra_threads(threads)
            .map_err(|e| format!("Intra threads error: {e}"))?
            .with_inter_threads(1)
            .map_err(|e| format!("Inter threads error: {e}"))?
            .with_parallel_execution(false)
            .map_err(|e| format!("Execution mode error: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("Opt level error: {e}"))?
            .commit_from_file(&resolved)
            .map_err(|e| format!("Không nạp được mô hình ONNX: {e}"))?;

        let input_name = session
            .inputs()
            .first()
            .map(|i| i.name().to_string())
            .ok_or_else(|| "Mô hình ONNX không có đầu vào".to_string())?;

        let is_nms_free = session
            .outputs()
            .first()
            .map(|o| match o.dtype() {
                ValueType::Tensor { shape, .. } => shape.len() == 3 && shape[2] == 6,
                _ => false,
            })
            .unwrap_or(false);

        let (tw, th) = input_size;
        let blob_buf = vec![114.0_f32 / 255.0_f32; 3 * tw * th];

        Ok(Self {
            model_path: resolved,
            conf_threshold,
            iou_threshold,
            target_classes: target_classes.map(|s| s.iter().copied().collect()),
            input_size,
            is_nms_free,
            input_name,
            session,
            blob_buf,
        })
    }

    /// Letterbox bilinear resize + RGB HWC->CHW / 255.0 into reusable NCHW buffer.
    fn preprocess_rgb_into(
        &mut self,
        rgb: &[u8],
        orig_w: usize,
        orig_h: usize,
    ) -> (f32, (usize, usize)) {
        let (tw, th) = self.input_size;
        let scale = (tw as f32 / orig_w as f32).min(th as f32 / orig_h as f32);
        let nw = ((orig_w as f32 * scale).round() as usize).clamp(1, tw);
        let nh = ((orig_h as f32 * scale).round() as usize).clamp(1, th);
        let pad_x = (tw - nw) / 2;
        let pad_y = (th - nh) / 2;

        let plane = tw * th;
        let pad_val = 114.0_f32 / 255.0_f32;
        if self.blob_buf.len() != 3 * plane {
            self.blob_buf.resize(3 * plane, pad_val);
        } else if pad_x > 0 || pad_y > 0 {
            self.blob_buf.fill(pad_val);
        }

        let scale_x = orig_w as f32 / nw as f32;
        let scale_y = orig_h as f32 / nh as f32;
        let inv255 = 1.0_f32 / 255.0_f32;

        let (plane_r, rest) = self.blob_buf.split_at_mut(plane);
        let (plane_g, plane_b) = rest.split_at_mut(plane);

        for dy in 0..nh {
            let src_y_f = ((dy as f32 + 0.5) * scale_y - 0.5).clamp(0.0, (orig_h - 1) as f32);
            let y0 = src_y_f.floor() as usize;
            let y1 = (y0 + 1).min(orig_h - 1);
            let wy = src_y_f - y0 as f32;
            let wy0 = 1.0 - wy;
            let out_row = (pad_y + dy) * tw + pad_x;
            let row0 = y0 * orig_w * 3;
            let row1 = y1 * orig_w * 3;

            for dx in 0..nw {
                let src_x_f = ((dx as f32 + 0.5) * scale_x - 0.5).clamp(0.0, (orig_w - 1) as f32);
                let x0 = src_x_f.floor() as usize;
                let x1 = (x0 + 1).min(orig_w - 1);
                let wx = src_x_f - x0 as f32;
                let wx0 = 1.0 - wx;

                let w00 = wy0 * wx0;
                let w01 = wy0 * wx;
                let w10 = wy * wx0;
                let w11 = wy * wx;

                let i00 = row0 + x0 * 3;
                let i01 = row0 + x1 * 3;
                let i10 = row1 + x0 * 3;
                let i11 = row1 + x1 * 3;

                let idx = out_row + dx;
                plane_r[idx] = (f32::from(rgb[i00]) * w00
                    + f32::from(rgb[i01]) * w01
                    + f32::from(rgb[i10]) * w10
                    + f32::from(rgb[i11]) * w11)
                    * inv255;
                plane_g[idx] = (f32::from(rgb[i00 + 1]) * w00
                    + f32::from(rgb[i01 + 1]) * w01
                    + f32::from(rgb[i10 + 1]) * w10
                    + f32::from(rgb[i11 + 1]) * w11)
                    * inv255;
                plane_b[idx] = (f32::from(rgb[i00 + 2]) * w00
                    + f32::from(rgb[i01 + 2]) * w01
                    + f32::from(rgb[i10 + 2]) * w10
                    + f32::from(rgb[i11 + 2]) * w11)
                    * inv255;
            }
        }

        (scale, (pad_x, pad_y))
    }

    pub fn detect_rgb(
        &mut self,
        rgb: &[u8],
        orig_w: usize,
        orig_h: usize,
    ) -> Result<DetectionResult, String> {
        let expected_len = orig_w
            .checked_mul(orig_h)
            .and_then(|px| px.checked_mul(3))
            .ok_or_else(|| "Kích thước ảnh không hợp lệ".to_string())?;
        if rgb.len() < expected_len || orig_w == 0 || orig_h == 0 {
            return Err("Dữ liệu khung hình RGB không đủ kích thước".to_string());
        }

        let (tw, th) = self.input_size;
        let (scale, pad) = self.preprocess_rgb_into(rgb, orig_w, orig_h);
        let tensor = TensorRef::from_array_view(([1usize, 3, th, tw], self.blob_buf.as_slice()))
            .map_err(|e| format!("Tensor error: {e}"))?;

        let cfg = PostprocessConfig {
            conf_threshold: self.conf_threshold,
            iou_threshold: self.iou_threshold,
            is_nms_free: self.is_nms_free,
            target_classes: self.target_classes.as_ref(),
        };

        let outputs = self
            .session
            .run(ort::inputs![self.input_name.as_str() => tensor])
            .map_err(|e| format!("ONNX inference error: {e}"))?;
        let (shape, data) = outputs[0]
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("ONNX output extract error: {e}"))?;
        let dims: Vec<i64> = shape.iter().copied().collect();
        Ok(postprocess(&cfg, &dims, data, orig_w, orig_h, scale, pad))
    }
}

fn nms(boxes: &[[f32; 4]], scores: &[f32], iou_threshold: f32) -> Vec<usize> {
    let mut order: Vec<usize> = (0..boxes.len()).collect();
    order.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]));

    let mut keep = Vec::with_capacity(order.len());
    let mut next = Vec::with_capacity(order.len());
    while let Some(&i) = order.first() {
        keep.push(i);
        let bi = boxes[i];
        let area_i = (bi[2] - bi[0]).max(0.0) * (bi[3] - bi[1]).max(0.0);

        next.clear();
        for &j in &order[1..] {
            let bj = boxes[j];
            let xx1 = bi[0].max(bj[0]);
            let yy1 = bi[1].max(bj[1]);
            let xx2 = bi[2].min(bj[2]);
            let yy2 = bi[3].min(bj[3]);
            let inter = (xx2 - xx1).max(0.0) * (yy2 - yy1).max(0.0);
            let area_j = (bj[2] - bj[0]).max(0.0) * (bj[3] - bj[1]).max(0.0);
            let iou = inter / (area_i + area_j - inter + 1e-7);
            if iou <= iou_threshold {
                next.push(j);
            }
        }
        std::mem::swap(&mut order, &mut next);
    }
    keep
}

fn postprocess(
    cfg: &PostprocessConfig<'_>,
    shape: &[i64],
    data: &[f32],
    orig_w: usize,
    orig_h: usize,
    scale: f32,
    pad: (usize, usize),
) -> DetectionResult {
    let pad_x = pad.0 as f32;
    let pad_y = pad.1 as f32;
    let ow = orig_w as f32;
    let oh = orig_h as f32;

    if cfg.is_nms_free && shape.len() == 3 && shape[2] == 6 {
        let count = shape[1].max(0) as usize;
        let mut boxes = Vec::new();
        let mut scores = Vec::new();
        let mut class_ids = Vec::new();
        for chunk in data.chunks_exact(6).take(count) {
            let score = chunk[4];
            if score < cfg.conf_threshold {
                continue;
            }
            let cls = chunk[5] as i32;
            if let Some(targets) = cfg.target_classes
                && !targets.contains(&cls)
            {
                continue;
            }
            let x1 = ((chunk[0] - pad_x) / scale).clamp(0.0, ow);
            let y1 = ((chunk[1] - pad_y) / scale).clamp(0.0, oh);
            let x2 = ((chunk[2] - pad_x) / scale).clamp(0.0, ow);
            let y2 = ((chunk[3] - pad_y) / scale).clamp(0.0, oh);
            boxes.push([x1, y1, x2, y2]);
            scores.push(score);
            class_ids.push(cls);
        }
        return DetectionResult {
            boxes,
            scores,
            class_ids,
        };
    }

    if shape.len() != 3 || shape[1] < 5 {
        return DetectionResult {
            boxes: Vec::new(),
            scores: Vec::new(),
            class_ids: Vec::new(),
        };
    }
    let channels = shape[1] as usize;
    let anchors = shape[2].max(0) as usize;
    let num_classes = channels - 4;

    let mut per_class: HashMap<i32, (Vec<[f32; 4]>, Vec<f32>)> = HashMap::new();

    for a in 0..anchors {
        let mut best_score = 0.0_f32;
        let mut best_cls = 0_i32;
        for c in 0..num_classes {
            let s = data[(4 + c) * anchors + a];
            if s > best_score {
                best_score = s;
                best_cls = c as i32;
            }
        }
        if best_score < cfg.conf_threshold {
            continue;
        }
        if let Some(targets) = cfg.target_classes
            && !targets.contains(&best_cls)
        {
            continue;
        }
        let cx = data[a];
        let cy = data[anchors + a];
        let w = data[2 * anchors + a];
        let h = data[3 * anchors + a];
        let x1 = (((cx - w * 0.5) - pad_x) / scale).clamp(0.0, ow);
        let y1 = (((cy - h * 0.5) - pad_y) / scale).clamp(0.0, oh);
        let x2 = (((cx + w * 0.5) - pad_x) / scale).clamp(0.0, ow);
        let y2 = (((cy + h * 0.5) - pad_y) / scale).clamp(0.0, oh);
        let entry = per_class.entry(best_cls).or_default();
        entry.0.push([x1, y1, x2, y2]);
        entry.1.push(best_score);
    }

    let mut boxes = Vec::new();
    let mut scores = Vec::new();
    let mut class_ids = Vec::new();
    for (cls, (c_boxes, c_scores)) in per_class {
        for idx in nms(&c_boxes, &c_scores, cfg.iou_threshold) {
            boxes.push(c_boxes[idx]);
            scores.push(c_scores[idx]);
            class_ids.push(cls);
        }
    }
    DetectionResult {
        boxes,
        scores,
        class_ids,
    }
}
