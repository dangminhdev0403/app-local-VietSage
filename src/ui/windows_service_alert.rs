use std::f32::consts::TAU;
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

const SND_SYNC: u32 = 0x0000;
const SND_MEMORY: u32 = 0x0004;

#[link(name = "winmm")]
unsafe extern "system" {
    fn PlaySoundW(psz_sound: *const u16, hmod: isize, fdw_sound: u32) -> i32;
}

const SERVICE_ALERT_ICON_ID: u32 = 1;
static NOTICE_GENERATION: Mutex<u64> = Mutex::new(0);

pub(super) fn notify(hwnd: isize, title: &str, message: &str, urgent: bool) -> bool {
    let displayed = show_and_schedule_cleanup(hwnd, title, message, urgent);
    if displayed {
        thread::spawn(move || play_service_chime(urgent));
    }
    displayed
}

fn play_service_chime(urgent: bool) {
    let wav = build_chime_wav(urgent);
    // SAFETY: `wav` lives for the entire synchronous `PlaySoundW` call (`SND_SYNC | SND_MEMORY`).
    let ok = unsafe { PlaySoundW(wav.as_ptr().cast::<u16>(), 0, SND_MEMORY | SND_SYNC) != 0 };
    if ok {
        return;
    }

    // Fallback to Beep if WinMM audio device is unavailable.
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
                Beep(523, 170);
                Beep(659, 170);
                Beep(784, 340);
                if round == 0 {
                    thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }
}

fn build_chime_wav(urgent: bool) -> Vec<u8> {
    const SAMPLE_RATE: u32 = 44_100;
    // (start_sec, freq_hz, ring_sec, gain)
    let notes: &[(f32, f32, f32, f32)] = if urgent {
        &[
            (0.00, 880.00, 0.45, 0.42),
            (0.14, 1_108.73, 0.45, 0.42),
            (0.28, 1_318.51, 0.65, 0.46),
            (0.86, 880.00, 0.45, 0.42),
            (1.00, 1_108.73, 0.45, 0.42),
            (1.14, 1_318.51, 0.65, 0.46),
            (1.72, 880.00, 0.45, 0.42),
            (1.86, 1_108.73, 0.45, 0.42),
            (2.00, 1_318.51, 0.75, 0.48),
        ]
    } else {
        &[
            (0.00, 523.25, 0.55, 0.40),
            (0.17, 659.25, 0.55, 0.40),
            (0.34, 783.99, 0.75, 0.44),
            (1.05, 523.25, 0.55, 0.40),
            (1.22, 659.25, 0.55, 0.40),
            (1.39, 783.99, 0.85, 0.45),
        ]
    };

    let total_sec = notes
        .iter()
        .map(|(start, _, ring, _)| start + ring)
        .fold(0.0_f32, f32::max)
        + 0.05;
    let total_samples = (total_sec * SAMPLE_RATE as f32).ceil() as usize;
    let mut pcm = vec![0.0_f32; total_samples];

    for &(start_sec, freq, ring_sec, gain) in notes {
        let start_idx = (start_sec * SAMPLE_RATE as f32) as usize;
        let len_samples = (ring_sec * SAMPLE_RATE as f32) as usize;
        let attack_sec = 0.008_f32;
        let decay_rate = 5.5_f32 / ring_sec.max(0.2);

        for offset in 0..len_samples {
            let idx = start_idx + offset;
            if idx >= total_samples {
                break;
            }
            let t = offset as f32 / SAMPLE_RATE as f32;
            let attack = (t / attack_sec).min(1.0);
            let env = attack * (-t * decay_rate).exp();
            let overtone_env = attack * (-t * decay_rate * 2.2).exp();
            let fundamental = (TAU * freq * t).sin();
            let harmonic2 = (TAU * freq * 2.0 * t).sin();
            let sample = gain * (0.80 * fundamental * env + 0.20 * harmonic2 * overtone_env);
            pcm[idx] += sample;
        }
    }

    let data_bytes = (total_samples * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16_u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1_u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1_u16.to_le_bytes()); // Mono
    wav.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
    wav.extend_from_slice(&(SAMPLE_RATE * 2).to_le_bytes()); // Byte rate
    wav.extend_from_slice(&2_u16.to_le_bytes()); // Block align
    wav.extend_from_slice(&16_u16.to_le_bytes()); // Bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());

    for sample in pcm {
        let clamped = sample.clamp(-0.92, 0.92);
        let val = (clamped * i16::MAX as f32) as i16;
        wav.extend_from_slice(&val.to_le_bytes());
    }
    wav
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
