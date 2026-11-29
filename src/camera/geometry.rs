//! Shared geometry primitives and Windows helpers for the camera subsystem.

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

#[cfg(windows)]
pub fn restore_camera_window(title: &str) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, IsIconic, ShowWindow, SW_RESTORE,
    };

    let wide: Vec<u16> = OsStr::new(title)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is a valid NUL-terminated UTF-16 string; passing a null class name
    // queries any top-level window matching `title`.
    let hwnd = unsafe { FindWindowW(std::ptr::null(), wide.as_ptr()) };
    if hwnd.is_null() {
        return Err(format!("Open the camera window '{title}' first"));
    }
    // SAFETY: `hwnd` was verified non-null immediately above.
    let is_minimized = unsafe { IsIconic(hwnd) } != 0;
    if is_minimized {
        // SAFETY: `hwnd` is a valid top-level window handle and `SW_RESTORE` is a valid command.
        unsafe { ShowWindow(hwnd, SW_RESTORE) };
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn restore_camera_window(title: &str) -> Result<(), String> {
    Err(format!("Open the camera window '{title}' first"))
}
