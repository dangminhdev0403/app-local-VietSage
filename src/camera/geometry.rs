//! Shared geometry primitives and path helpers for the camera subsystem.

use std::env;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const WIDTH: i32 = 960;
pub const HEIGHT: i32 = 540;

#[must_use]
pub fn app_root_dir() -> PathBuf {
    if let Ok(cwd) = env::current_dir()
        && cwd.join("models").join("yolo26n.onnx").is_file()
    {
        return cwd;
    }
    if let Ok(exe) = env::current_exe()
        && let Some(parent) = exe.parent()
    {
        if parent.join("models").join("yolo26n.onnx").is_file() {
            return parent.to_path_buf();
        }
        // When running from target/debug or target/release during development
        if let Some(grand) = parent.parent().and_then(|p| p.parent())
            && grand.join("models").join("yolo26n.onnx").is_file()
        {
            return grand.to_path_buf();
        }
        return parent.to_path_buf();
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Zone {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Zone {
    #[must_use]
    pub const fn contains(&self, x: i32, y: i32) -> bool {
        self.left <= x && x < self.right && self.top <= y && y < self.bottom
    }

    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }
}

#[must_use]
pub fn foot(b: [i32; 4]) -> (i32, i32) {
    let [x1, _, x2, y2] = b;
    ((x1 + x2) / 2, y2.min(HEIGHT - 1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountingLine {
    pub start: [i32; 2],
    pub end: [i32; 2],
    /// Direction: +1 if positive cross product is inside, -1 if negative cross product is inside.
    pub inside_side: i8,
}

impl CountingLine {
    #[must_use]
    pub const fn new(start: [i32; 2], end: [i32; 2], inside_side: i8) -> Self {
        Self {
            start,
            end,
            inside_side,
        }
    }

    /// Evaluates which side of the line segment a point is on:
    ///  1: strictly INSIDE
    /// -1: strictly OUTSIDE
    ///  0: on the line / deadband (15px) or outside segment projection
    #[must_use]
    pub fn side_of(&self, pt: (i32, i32)) -> i8 {
        let dx = f64::from(self.end[0] - self.start[0]);
        let dy = f64::from(self.end[1] - self.start[1]);
        let len_sq = dx * dx + dy * dy;
        if len_sq < 1.0 {
            return 0;
        }

        let ptx = f64::from(pt.0 - self.start[0]);
        let pty = f64::from(pt.1 - self.start[1]);

        let cross = dx * pty - dy * ptx;
        let dist = cross.abs() / len_sq.sqrt();

        // 15-pixel deadband around the line to prevent jitter
        if dist <= 15.0 {
            return 0;
        }

        // Projection along line segment
        let proj = ptx * dx + pty * dy;
        if proj < -30.0 || proj > len_sq + 30.0 {
            return 0;
        }

        let side = if cross > 0.0 { 1 } else { -1 };
        let inside = side * (if self.inside_side >= 0 { 1 } else { -1 });
        if inside > 0 {
            1
        } else {
            -1
        }
    }
}
