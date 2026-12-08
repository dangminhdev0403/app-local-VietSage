use std::mem::size_of;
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
use windows_sys::Win32::UI::WindowsAndMessaging::{IDI_INFORMATION, LoadIconW};

const SERVICE_ALERT_ICON_ID: u32 = 1;
static NOTICE_GENERATION: Mutex<u64> = Mutex::new(0);

pub(super) fn notify(hwnd: isize, title: &str, message: &str, urgent: bool) -> bool {
    let displayed = show_and_schedule_cleanup(hwnd, title, message, urgent);
    if displayed {
        // SAFETY: These are documented audible frequencies and brief durations.
        // The worker is independent of the scanner, camera and UI threads.
        unsafe {
            if urgent {
                Beep(1_050, 125);
                Beep(1_450, 175);
            } else {
                Beep(950, 170);
            }
        }
    }
    displayed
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
            thread::sleep(Duration::from_secs(20));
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
        Anonymous: NOTIFYICONDATAW_0 { uTimeout: 0 },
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
