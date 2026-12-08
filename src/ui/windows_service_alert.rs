use std::fs;
use std::mem::size_of;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Diagnostics::Debug::Beep;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, NOTIFYICONDATAW_0, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDI_INFORMATION, LoadIconW, MB_ICONASTERISK, MB_ICONEXCLAMATION,
};

use crate::camera::geometry::app_root_dir;
use crate::scanner::web_account::web_portal_data_dir;

const SND_SYNC: u32 = 0x0000;
const SND_MEMORY: u32 = 0x0004;
const SND_ALIAS: u32 = 0x0001_0000;
const SND_FILENAME: u32 = 0x0002_0000;

const EMBEDDED_NORMAL_WAV: &[u8] = include_bytes!("../../assets/sounds/service-normal.wav");
const EMBEDDED_URGENT_WAV: &[u8] = include_bytes!("../../assets/sounds/service-urgent.wav");

#[link(name = "winmm")]
unsafe extern "system" {
    fn PlaySoundW(psz_sound: *const u16, hmod: isize, fdw_sound: u32) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn MessageBeep(u_type: u32) -> i32;
}

const SERVICE_ALERT_ICON_ID: u32 = 1;
static NOTICE_GENERATION: Mutex<u64> = Mutex::new(0);
static SOUND_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn notify(hwnd: isize, title: &str, message: &str, urgent: bool) -> bool {
    let displayed = show_and_schedule_cleanup(hwnd, title, message, urgent);
    if displayed {
        thread::spawn(move || play_service_chime(urgent));
    }
    displayed
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn resolve_sound_file(urgent: bool) -> Option<PathBuf> {
    let file_name = if urgent {
        "service-urgent.wav"
    } else {
        "service-normal.wav"
    };
    let override_path = app_root_dir().join("assets").join("sounds").join(file_name);
    if override_path.is_file() {
        return Some(override_path);
    }

    let bytes = if urgent {
        EMBEDDED_URGENT_WAV
    } else {
        EMBEDDED_NORMAL_WAV
    };
    let cache_dir = web_portal_data_dir().join("sounds");
    if fs::create_dir_all(&cache_dir).is_ok() {
        let cached = cache_dir.join(file_name);
        let needs_write = fs::metadata(&cached)
            .map(|m| m.len() != bytes.len() as u64)
            .unwrap_or(true);
        if (!needs_write) || fs::write(&cached, bytes).is_ok() {
            return Some(cached);
        }
    }

    let temp_path = std::env::temp_dir().join(format!("vietsage_{file_name}"));
    if fs::write(&temp_path, bytes).is_ok() {
        return Some(temp_path);
    }
    None
}

fn play_service_chime(urgent: bool) {
    let _guard = SOUND_LOCK.lock().unwrap_or_else(PoisonError::into_inner);

    // Tier 1: Play app-bundled (or user-overridden) WAV file via SND_FILENAME.
    if let Some(path) = resolve_sound_file(urgent)
        && let Some(path_str) = path.to_str()
    {
        let wide_path = to_wide_null(path_str);
        // SAFETY: `wide_path` is null-terminated UTF-16 and lives across `PlaySoundW`.
        if unsafe { PlaySoundW(wide_path.as_ptr(), 0, SND_FILENAME | SND_SYNC) != 0 } {
            return;
        }
    }

    // Tier 1b: Play embedded WAV bytes directly from memory.
    let embedded = if urgent {
        EMBEDDED_URGENT_WAV
    } else {
        EMBEDDED_NORMAL_WAV
    };
    // SAFETY: `embedded` is `'static` and valid for the entire synchronous `PlaySoundW` call.
    if unsafe { PlaySoundW(embedded.as_ptr().cast::<u16>(), 0, SND_MEMORY | SND_SYNC) != 0 } {
        return;
    }

    // Tier 2: Rollback to Windows built-in system notification sound alias.
    let alias = if urgent {
        "SystemExclamation"
    } else {
        "SystemNotification"
    };
    let wide_alias = to_wide_null(alias);
    // SAFETY: `wide_alias` is null-terminated UTF-16 and lives across `PlaySoundW`.
    if unsafe { PlaySoundW(wide_alias.as_ptr(), 0, SND_ALIAS | SND_SYNC) != 0 } {
        return;
    }

    // Tier 3: Rollback to Windows MessageBeep.
    let icon = if urgent {
        MB_ICONEXCLAMATION
    } else {
        MB_ICONASTERISK
    };
    // SAFETY: Standard Windows MessageBeep with documented MB_ICON* constant.
    if unsafe { MessageBeep(icon) != 0 } {
        return;
    }

    // Tier 4: Final fallback to Win32 Beep.
    // SAFETY: Documented audible frequencies and brief durations on a dedicated worker thread.
    unsafe {
        if urgent {
            for round in 0..3 {
                Beep(880, 160);
                Beep(1_175, 180);
                Beep(1_568, 300);
                if round < 2 {
                    thread::sleep(Duration::from_millis(160));
                }
            }
        } else {
            for round in 0..2 {
                Beep(659, 170);
                Beep(880, 320);
                if round == 0 {
                    thread::sleep(Duration::from_millis(180));
                }
            }
        }
    }
}

fn show_and_schedule_cleanup(hwnd: isize, title: &str, message: &str, urgent: bool) -> bool {
    let mut notification = notification_icon(hwnd);
    notification.uFlags = NIF_ICON | NIF_INFO | NIF_TIP;
    // SAFETY: IDI_INFORMATION is a predefined, shared icon, valid with no module handle.
    notification.hIcon = unsafe { LoadIconW(ptr::null_mut(), IDI_INFORMATION) };
    notification.szTip = wide("VietSage · Yêu cầu dịch vụ");
    notification.szInfo = wide(message);
    notification.szInfoTitle = wide(title);
    notification.dwInfoFlags = (if urgent { NIIF_WARNING } else { NIIF_INFO }) | NIIF_NOSOUND;

    let mut generation = NOTICE_GENERATION
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    // The transient notification needs its own visible Shell icon while Windows
    // presents it. The regular tray menu uses a different HWND.
    // SAFETY: The pointer addresses a fully initialized NOTIFYICONDATAW for the
    // station HWND. Shell_NotifyIconW reads the buffer during the call.
    let displayed = unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &notification) != 0
            || Shell_NotifyIconW(NIM_ADD, &notification) != 0
    };
    if displayed {
        *generation = generation.wrapping_add(1);
        let current_generation = *generation;
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(60));
            let current = NOTICE_GENERATION
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *current == current_generation {
                // SAFETY: The value identifies only this station's transient
                // icon. Deleting it is safe even after Explorer removes it.
                unsafe { Shell_NotifyIconW(NIM_DELETE, &notification_icon(hwnd)) };
            }
        });
    }
    displayed
}

fn notification_icon(hwnd: isize) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd as HWND,
        uID: SERVICE_ALERT_ICON_ID,
        uFlags: 0,
        uCallbackMessage: 0,
        hIcon: ptr::null_mut(),
        szTip: [0; 128],
        dwState: 0,
        dwStateMask: 0,
        szInfo: [0; 256],
        Anonymous: NOTIFYICONDATAW_0 { uTimeout: 30_000 },
        szInfoTitle: [0; 64],
        dwInfoFlags: 0,
        guidItem: windows_sys::core::GUID::from_u128(0),
        hBalloonIcon: ptr::null_mut(),
    }
}

fn wide<const N: usize>(text: &str) -> [u16; N] {
    let mut result = [0; N];
    for (slot, unit) in result
        .iter_mut()
        .take(N.saturating_sub(1))
        .zip(text.encode_utf16())
    {
        *slot = unit;
    }
    result
}
