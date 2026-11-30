//! Manage process-isolated camera worker sessions and RTSP probing (ffprobe).

use std::collections::HashMap;
use std::io::{BufReader, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::Duration;

use regex::Regex;

use crate::camera::geometry::{HEIGHT, WIDTH};
use crate::camera::worker::{
    rtsp_input_args, which_program, WorkerEvent, WorkerObservation, TAG_EVENT, TAG_OBSERVATION,
    TAG_PREVIEW,
};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static RTSP_STATUS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:failed|error):\s*(401|403|404)\b").expect("valid rtsp status regex")
});

#[derive(Debug, Clone)]
pub struct PreviewFrame {
    pub frame_number: u64,
    pub rgb_bytes: Arc<[u8]>,
    pub boxes: HashMap<i64, [i32; 4]>,
}

#[must_use]
pub fn probe_rtsp(url: &str) -> (bool, String) {
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("rtsp://") || lower.starts_with("rtsps://")) {
        return (
            false,
            "Nhập địa chỉ luồng bắt đầu bằng rtsp:// hoặc rtsps://.".to_string(),
        );
    }
    let Some(ffprobe) = which_program(&["ffprobe.exe", "ffprobe"]) else {
        return (false, "Không tìm thấy FFprobe trên máy này.".to_string());
    };

    let mut cmd = Command::new(&ffprobe);
    cmd.args(["-hide_banner", "-v", "error"])
        .args(rtsp_input_args(url))
        .args([
            "-select_streams",
            "v:0",
            "-show_entries",
            "stream=codec_type",
            "-of",
            "csv=p=0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(mut child) = cmd.spawn() else {
        return (
            false,
            "Không khởi động được công cụ kiểm tra RTSP.".to_string(),
        );
    };

    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() >= Duration::from_secs(12) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return (
                        false,
                        "Kết nối quá thời gian. Kiểm tra mạng và địa chỉ camera.".to_string(),
                    );
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                return (
                    false,
                    "Không khởi động được công cụ kiểm tra RTSP.".to_string(),
                );
            }
        }
    }

    let Ok(output) = child.wait_with_output() else {
        return (
            false,
            "Không khởi động được công cụ kiểm tra RTSP.".to_string(),
        );
    };

    if output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.lines().any(|l| l.trim() == "video") {
            return (true, "Kết nối thành công. Đã tìm thấy luồng hình.".to_string());
        }
        return (false, "Kết nối được nhưng luồng không có video.".to_string());
    }

    let err_lower = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
    if let Some(cap) = RTSP_STATUS_RE.captures(&err_lower) {
        match &cap[1] {
            "401" | "403" => {
                return (
                    false,
                    "Camera từ chối truy cập. Kiểm tra tài khoản và mật khẩu hoặc mã xác minh."
                        .to_string(),
                );
            }
            "404" => {
                return (
                    false,
                    "Không tìm thấy luồng hình. Kiểm tra đường dẫn RTSP hoặc tên luồng go2rtc."
                        .to_string(),
                );
            }
            _ => {}
        }
    }
    if [
        "timed out",
        "connection refused",
        "unreachable",
        "resolve hostname",
        "no route to host",
    ]
    .iter()
    .any(|reason| err_lower.contains(reason))
    {
        return (
            false,
            "Không kết nối được camera. Kiểm tra mạng, địa chỉ và cổng RTSP.".to_string(),
        );
    }
    (
        false,
        "Không đọc được luồng RTSP. Kiểm tra địa chỉ và quyền truy cập camera.".to_string(),
    )
}

const COUNT_FRAME_QUEUE: usize = 32;

pub struct CountFrame {
    pub observation: WorkerObservation,
    pub rgb_bytes: Arc<[u8]>,
}

fn pair_observation(
    pending: &mut Option<WorkerObservation>,
    preview: &PreviewFrame,
) -> Option<CountFrame> {
    let observation = pending.take()?;
    (observation.frame_number == preview.frame_number).then(|| CountFrame {
        observation,
        rgb_bytes: Arc::clone(&preview.rgb_bytes),
    })
}

pub struct CaptureSession {
    pub mode: String,
    pub address: String,
    pub model_path: Option<String>,
    latest: Arc<Mutex<Option<PreviewFrame>>>,
    obs_rx: Receiver<CountFrame>,
    obs_tx: Option<SyncSender<CountFrame>>,
    events_rx: Receiver<WorkerEvent>,
    events_tx: Option<mpsc::Sender<WorkerEvent>>,
    ending: Arc<AtomicBool>,
    pub finished: Arc<AtomicBool>,
    child_stdin: Arc<Mutex<Option<ChildStdin>>>,
    child_proc: Arc<Mutex<Option<Child>>>,
}

impl CaptureSession {
    #[must_use]
    pub fn new(mode: String, address: String, model_path: Option<String>) -> Self {
        let (obs_tx, obs_rx) = mpsc::sync_channel(COUNT_FRAME_QUEUE);
        let (events_tx, events_rx) = mpsc::channel();
        Self {
            mode,
            address,
            model_path,
            latest: Arc::new(Mutex::new(None)),
            obs_rx,
            obs_tx: Some(obs_tx),
            events_rx,
            events_tx: Some(events_tx),
            ending: Arc::new(AtomicBool::new(false)),
            finished: Arc::new(AtomicBool::new(false)),
            child_stdin: Arc::new(Mutex::new(None)),
            child_proc: Arc::new(Mutex::new(None)),
        }
    }

    pub fn start(&mut self) -> Result<(), String> {
        let obs_tx = self
            .obs_tx
            .take()
            .ok_or_else(|| "Phiên camera đã được khởi động trước đó.".to_string())?;
        let events_tx = self
            .events_tx
            .take()
            .ok_or_else(|| "Phiên camera đã được khởi động trước đó.".to_string())?;

        let exe = std::env::current_exe()
            .map_err(|e| format!("Không tìm thấy tệp thực thi ứng dụng: {e}"))?;
        let mut cmd = Command::new(exe);
        cmd.arg("--camera-worker").arg("--mode").arg(&self.mode);
        if let Some(ref mp) = self.model_path {
            cmd.arg("--model").arg(mp);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|_| "Không thể khởi động tiến trình camera. Hãy thử lại.".to_string())?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Không mở được stdin cho tiến trình camera.".to_string())?;
        let _ = writeln!(stdin, "{}", self.address);
        let _ = stdin.flush();

        let raw_stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Không mở được stdout cho tiến trình camera.".to_string())?;

        *self
            .child_stdin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stdin);
        *self
            .child_proc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(child);

        let latest = Arc::clone(&self.latest);
        let ending = Arc::clone(&self.ending);
        let finished = Arc::clone(&self.finished);
        let child_proc = Arc::clone(&self.child_proc);

        thread::spawn(move || {
            let mut stdout = BufReader::with_capacity(256 * 1024, raw_stdout);
            let mut header = [0_u8; 5];
            let mut payload = Vec::with_capacity(12 + 4096 + 960 * 540 * 3);
            let mut pending_observation = None;

            while stdout.read_exact(&mut header).is_ok() {
                let tag = header[0];
                let len = u32::from_le_bytes([header[1], header[2], header[3], header[4]]) as usize;
                if len > 16 * 1024 * 1024 {
                    break;
                }
                payload.resize(len, 0);
                if stdout.read_exact(&mut payload).is_err() {
                    break;
                }
                match tag {
                    TAG_EVENT => {
                        if let Ok(ev) = serde_json::from_slice::<WorkerEvent>(&payload) {
                            let _ = events_tx.send(ev);
                        }
                    }
                    TAG_OBSERVATION => {
                        pending_observation = serde_json::from_slice(&payload).ok();
                    }
                    TAG_PREVIEW if payload.len() >= 12 => {
                        let (Ok(frame_arr), Ok(blen_arr)) = (
                            <[u8; 8]>::try_from(&payload[0..8]),
                            <[u8; 4]>::try_from(&payload[8..12]),
                        ) else {
                            continue;
                        };
                        let frame_number = u64::from_le_bytes(frame_arr);
                        let boxes_len = u32::from_le_bytes(blen_arr) as usize;
                        if payload.len() == 12 + boxes_len + (WIDTH * HEIGHT * 3) as usize {
                            let boxes_vec: Vec<(i64, [i32; 4])> =
                                serde_json::from_slice(&payload[12..12 + boxes_len])
                                    .unwrap_or_default();
                            let boxes: HashMap<i64, [i32; 4]> = boxes_vec.into_iter().collect();
                            let preview = PreviewFrame {
                                frame_number,
                                rgb_bytes: Arc::from(&payload[12 + boxes_len..]),
                                boxes,
                            };
                            if let Some(frame) = pair_observation(&mut pending_observation, &preview)
                                && matches!(obs_tx.try_send(frame), Err(TrySendError::Full(_)))
                                && !ending.load(Ordering::Relaxed)
                            {
                                let _ = events_tx.send(WorkerEvent {
                                    kind: "error".to_string(),
                                    message: "Bộ đếm không xử lý kịp hình. Hãy dừng rồi kết nối lại."
                                        .to_string(),
                                });
                            }
                            *latest
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(preview);
                        }
                    }
                    _ => {}
                }
            }

            let exit_ok = child_proc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_mut()
                .and_then(|c| c.wait().ok())
                .is_none_or(|s| s.success());

            if !ending.load(Ordering::Relaxed) && !exit_ok {
                let _ = events_tx.send(WorkerEvent {
                    kind: "error".to_string(),
                    message: "Tiến trình camera đã dừng đột ngột. Máy quét CCCD vẫn hoạt động bình thường.".to_string(),
                });
            }
            finished.store(true, Ordering::Relaxed);
        });

        Ok(())
    }

    pub fn try_recv_event(&self) -> Option<WorkerEvent> {
        self.events_rx.try_recv().ok()
    }

    pub fn try_recv_observation(&self) -> Option<CountFrame> {
        self.obs_rx.try_recv().ok()
    }

    pub fn take_latest_preview(&self) -> Option<PreviewFrame> {
        self.latest
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.ending.store(true, Ordering::Relaxed);
        self.child_stdin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let proc_arc = Arc::clone(&self.child_proc);
        let finished = Arc::clone(&self.finished);
        thread::spawn(move || {
            let start = std::time::Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                let done = proc_arc
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_mut()
                    .and_then(|c| c.try_wait().ok().flatten())
                    .is_some();
                if done {
                    finished.store(true, Ordering::Relaxed);
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
            if let Some(ref mut c) = *proc_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                let _ = c.kill();
                let _ = c.wait();
            }
            finished.store(true, Ordering::Relaxed);
        });
    }

    pub fn force_kill(&self) {
        self.ending.store(true, Ordering::Relaxed);
        self.child_stdin
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let proc_arc = Arc::clone(&self.child_proc);
        let finished = Arc::clone(&self.finished);
        thread::spawn(move || {
            if let Some(ref mut c) = *proc_arc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
            {
                let _ = c.kill();
                let _ = c.wait();
            }
            finished.store(true, Ordering::Relaxed);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counting_retains_the_matching_frame_even_after_preview_advances() {
        let observation = |frame_number| WorkerObservation {
            frame_number,
            seen_at: 1.0,
            boxes: Vec::new(),
            signatures: Vec::new(),
        };
        let preview = |frame_number, pixel| PreviewFrame {
            frame_number,
            rgb_bytes: Arc::from([pixel; 3]),
            boxes: HashMap::new(),
        };
        let mut pending = Some(observation(20));
        let original = preview(20, 20);
        let Some(count) = pair_observation(&mut pending, &original) else {
            panic!("matching observation must have a count frame");
        };
        assert!(Arc::ptr_eq(&count.rgb_bytes, &original.rgb_bytes));
        drop(original);
        let newer = preview(99, 99);
        assert!(pair_observation(&mut pending, &newer).is_none());
        assert!(pair_observation(&mut Some(observation(21)), &newer).is_none());
        assert_eq!(count.observation.frame_number, 20);
        assert_eq!(count.rgb_bytes.as_ref(), &[20; 3]);
    }
}
