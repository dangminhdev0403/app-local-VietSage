//! Process-isolated camera worker (FFmpeg raw RGB24 + scrcpy named pipe + ONNX CPU + PersonTracker).
//!
//! Invoked as a child process via `vietsage-station.exe --camera-worker --mode <mode> [--model <path>]`.
//! Reads target stream address from stdin line 1 (keeping RTSP credentials off command line),
//! watches stdin for EOF as graceful stop signal, and streams length-prefixed packets to stdout.

use std::collections::HashMap;
use std::env;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::camera::detector::ONNXDetectorCPU;
use crate::camera::geometry::{app_root_dir, HEIGHT, WIDTH};
use crate::camera::relay::{is_relay_rtsp_ready, register_push_stream, stream_name};
use crate::camera::tracker::PersonTracker;

pub const MKV_CLUSTER_ID: [u8; 4] = [0x1F, 0x43, 0xB6, 0x75];
const MAX_MKV_HEADER_BYTES: usize = 256 * 1024;

#[must_use]
pub fn find_mkv_cluster_offset(buf: &[u8]) -> Option<usize> {
    buf.windows(MKV_CLUSTER_ID.len())
        .position(|window| window == MKV_CLUSTER_ID)
}

#[derive(Debug, Default)]
pub struct MkvStreamSplitter {
    header: Option<Vec<u8>>,
    pending: Vec<u8>,
    overflowed: bool,
}

impl MkvStreamSplitter {
    #[must_use]
    pub fn header(&self) -> Option<&[u8]> {
        self.header.as_deref()
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Option<Vec<u8>> {
        if self.header.is_some() || self.overflowed {
            return Some(chunk.to_vec());
        }
        self.pending.extend_from_slice(chunk);
        if let Some(pos) = find_mkv_cluster_offset(&self.pending) {
            let cluster_tail = self.pending.split_off(pos);
            self.header = Some(std::mem::take(&mut self.pending));
            return Some(cluster_tail);
        }
        if self.pending.len() > MAX_MKV_HEADER_BYTES {
            self.overflowed = true;
            return Some(std::mem::take(&mut self.pending));
        }
        None
    }
}

#[derive(Debug, Default)]
pub struct MkvClusterResync {
    tail: Vec<u8>,
    synced: bool,
}

impl MkvClusterResync {
    pub fn push(&mut self, chunk: &[u8]) -> Option<Vec<u8>> {
        if self.synced {
            return Some(chunk.to_vec());
        }
        let mut combined = Vec::with_capacity(self.tail.len() + chunk.len());
        combined.extend_from_slice(&self.tail);
        combined.extend_from_slice(chunk);
        if let Some(pos) = find_mkv_cluster_offset(&combined) {
            self.synced = true;
            self.tail.clear();
            return Some(combined[pos..].to_vec());
        }
        let keep = combined.len().min(MKV_CLUSTER_ID.len() - 1);
        self.tail.clear();
        self.tail.extend_from_slice(&combined[combined.len() - keep..]);
        None
    }
}

pub const TAG_EVENT: u8 = 1;
pub const TAG_OBSERVATION: u8 = 2;
pub const TAG_PREVIEW: u8 = 3;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerEvent {
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerObservation {
    #[serde(default)]
    pub frame_number: u64,
    pub seen_at: f64,
    pub boxes: Vec<(i64, [i32; 4])>,
    pub signatures: Vec<(i64, Vec<f32>)>,
}

#[must_use]
pub fn rtsp_input_args(url: &str) -> Vec<String> {
    vec![
        "-rtsp_transport".to_string(),
        "tcp".to_string(),
        "-timeout".to_string(),
        "5000000".to_string(),
        "-i".to_string(),
        url.to_string(),
    ]
}

#[must_use]
pub fn which_program(candidates: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for name in candidates {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Convert RGB (0..255) to OpenCV-compatible HSV (H: 0..179, S: 0..255, V: 0..255).
#[inline]
fn rgb_to_cv_hsv(red: u8, green: u8, blue: u8) -> (i32, i32, i32) {
    let rf = f32::from(red);
    let gf = f32::from(green);
    let bf = f32::from(blue);
    let max_c = rf.max(gf).max(bf);
    let min_c = rf.min(gf).min(bf);
    let delta = max_c - min_c;

    let val = max_c.round() as i32;
    let sat = if max_c > 0.0 {
        ((delta / max_c) * 255.0).round() as i32
    } else {
        0
    };
    let mut hue = if delta <= 0.0 {
        0.0
    } else if (max_c - rf).abs() < f32::EPSILON {
        60.0 * ((gf - bf) / delta)
    } else if (max_c - gf).abs() < f32::EPSILON {
        120.0 + 60.0 * ((bf - rf) / delta)
    } else {
        240.0 + 60.0 * ((rf - gf) / delta)
    };
    if hue < 0.0 {
        hue += 360.0;
    }
    let hue_cv = ((hue / 2.0).round() as i32).clamp(0, 179);
    (hue_cv, sat.clamp(0, 255), val.clamp(0, 255))
}

/// Describe torso and legs color signature without retaining images or faces (RGB24 frame).
#[must_use]
pub fn clothing_signatures_rgb(
    rgb_frame: &[u8],
    boxes: &HashMap<i64, [i32; 4]>,
) -> HashMap<i64, Vec<f32>> {
    let mut signatures = HashMap::with_capacity(boxes.len());
    let frame_w = WIDTH as usize;
    let frame_h = HEIGHT as usize;
    if rgb_frame.len() < frame_w * frame_h * 3 {
        return signatures;
    }

    for (&track_id, &[left, top, right, bottom]) in boxes {
        let width = right - left;
        let height = bottom - top;
        if width < 32 || height < 95 {
            continue;
        }
        let ratio = height as f32 / width as f32;
        if !(1.15..=4.8).contains(&ratio) || left <= 5 || right >= WIDTH - 5 || top <= 5 {
            continue;
        }
        let x1 = (left + ((width as f32 * 0.25).round() as i32)).clamp(0, WIDTH) as usize;
        let x2 = (right - ((width as f32 * 0.25).round() as i32)).clamp(0, WIDTH) as usize;
        let y1 = (top + ((height as f32 * 0.25).round() as i32)).clamp(0, HEIGHT) as usize;
        let y2 = (top + ((height as f32 * 0.90).round() as i32)).clamp(0, HEIGHT) as usize;
        if x2 <= x1 || y2 <= y1 {
            continue;
        }

        let crop_w = x2 - x1;
        let crop_h = y2 - y1;
        let mut upper_hist = [0.0_f32; 17];
        let mut lower_hist = [0.0_f32; 17];

        const DST_W: usize = 24;
        const DST_H: usize = 40;
        for dy in 0..DST_H {
            let sy0 = y1 + (dy * crop_h) / DST_H;
            let sy1 = (y1 + ((dy + 1) * crop_h) / DST_H).max(sy0 + 1).min(y2);
            let hist = if dy < 20 {
                &mut upper_hist
            } else {
                &mut lower_hist
            };
            for dx in 0..DST_W {
                let sx0 = x1 + (dx * crop_w) / DST_W;
                let sx1 = (x1 + ((dx + 1) * crop_w) / DST_W).max(sx0 + 1).min(x2);
                let mut r_sum = 0_u32;
                let mut g_sum = 0_u32;
                let mut b_sum = 0_u32;
                let mut cnt = 0_u32;
                for sy in sy0..sy1 {
                    let row_off = sy * frame_w * 3;
                    for sx in sx0..sx1 {
                        let off = row_off + sx * 3;
                        r_sum += u32::from(rgb_frame[off]);
                        g_sum += u32::from(rgb_frame[off + 1]);
                        b_sum += u32::from(rgb_frame[off + 2]);
                        cnt += 1;
                    }
                }
                let red = (r_sum / cnt) as u8;
                let green = (g_sum / cnt) as u8;
                let blue = (b_sum / cnt) as u8;
                let (hue, sat, val) = rgb_to_cv_hsv(red, green, blue);
                let bin = if val < 45 {
                    0_usize
                } else if sat < 45 {
                    (1 + (val / 64)) as usize
                } else {
                    (5 + (hue / 15)).min(16) as usize
                };
                hist[bin] += 1.0;
            }
        }

        let u_sum = upper_hist.iter().sum::<f32>().max(1.0);
        let l_sum = lower_hist.iter().sum::<f32>().max(1.0);
        let mut sig = Vec::with_capacity(34);
        for &v in &upper_hist {
            sig.push(((v / u_sum) * 0.5).sqrt());
        }
        for &v in &lower_hist {
            sig.push(((v / l_sum) * 0.5).sqrt());
        }
        signatures.insert(track_id, sig);
    }
    signatures
}

fn demo_video_path() -> PathBuf {
    let root = app_root_dir();
    let p = root.join("assets").join("bus-simulated.mp4");
    if p.is_file() {
        return p;
    }
    PathBuf::from("assets/bus-simulated.mp4")
}

fn resolve_input(mode: &str, address: &str) -> Result<(Vec<String>, String, &'static str), String> {
    let frame_filter = format!("fps=12,scale={WIDTH}:{HEIGHT}");
    match mode {
        "phone" => Ok((
            vec![
                "-probesize".into(),
                "65536".into(),
                "-analyzeduration".into(),
                "1000000".into(),
                "-f".into(),
                "matroska".into(),
                "-i".into(),
                "pipe:0".into(),
            ],
            frame_filter,
            "Mất hình từ điện thoại. Kiểm tra kết nối.",
        )),
        "rtsp" => {
            let lower = address.to_ascii_lowercase();
            if !(lower.starts_with("rtsp://") || lower.starts_with("rtsps://")) {
                return Err("Nhập địa chỉ luồng bắt đầu bằng rtsp:// hoặc rtsps://.".to_string());
            }
            Ok((
                rtsp_input_args(address),
                frame_filter,
                "Không lấy được hình RTSP. Kiểm tra mạng, địa chỉ và quyền truy cập camera rồi thử lại.",
            ))
        }
        "demo" => {
            let sample = demo_video_path();
            if !sample.is_file() {
                return Err("Không tìm thấy video dùng để chạy thử.".to_string());
            }
            Ok((
                vec![
                    "-stream_loop".into(),
                    "-1".into(),
                    "-re".into(),
                    "-i".into(),
                    sample.to_string_lossy().to_string(),
                ],
                frame_filter,
                "Không đọc được video dùng để chạy thử.",
            ))
        }
        _ => Err("Nguồn hình không được hỗ trợ.".to_string()),
    }
}

#[cfg(windows)]
fn phone_adb_command(adb: &Path) -> Command {
    use std::os::windows::process::CommandExt;

    let mut command = Command::new(adb);
    command.stdin(Stdio::null()).creation_flags(CREATE_NO_WINDOW);
    command
}

#[cfg(windows)]
fn connect_wireless_adb(adb: &Path) {
    // ADB normally reconnects paired devices automatically through mDNS.
    if phone_adb_command(adb)
        .args(["-e", "get-state"])
        .output()
        .is_ok_and(|output| output.status.success())
    {
        return;
    }
    let Ok(output) = phone_adb_command(adb).args(["mdns", "services"]).output() else {
        return;
    };
    let listing = String::from_utf8_lossy(&output.stdout);
    let mut endpoints: Vec<_> = listing
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            fields.next()?;
            if fields.next()? != "_adb-tls-connect._tcp" {
                return None;
            }
            fields.next()
        })
        .collect();
    endpoints.sort_unstable();
    endpoints.dedup();
    if let [endpoint] = endpoints.as_slice() {
        let _ = phone_adb_command(adb).args(["connect", endpoint]).output();
    }
}

#[cfg(windows)]
fn open_phone_scrcpy(
    wirelessly: bool,
    stop: &Arc<AtomicBool>,
    emit_status: &dyn Fn(&str),
) -> Result<(std::fs::File, Child), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::CommandExt;
    use std::ptr;
    use uuid::Uuid;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_GENERIC_WRITE, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS,
    };

    let exe = which_program(&["scrcpy.exe"]).or_else(|| {
        let home = env::var("USERPROFILE").ok()?;
        let candidate =
            PathBuf::from(home).join("AppData/Local/Programs/scrcpy-win64-v3.3.4/scrcpy.exe");
        candidate.is_file().then_some(candidate)
    });
    let exe = exe.ok_or_else(|| "Không tìm thấy scrcpy trên máy này.".to_string())?;
    let adb = which_program(&["adb.exe"]).unwrap_or_else(|| exe.with_file_name("adb.exe"));

    let transport = if wirelessly { "Wi-Fi" } else { "USB" };
    emit_status(&format!("Đang mở camera sau qua {transport}…"));
    let selector = if wirelessly { "-e" } else { "-d" };
    if wirelessly {
        connect_wireless_adb(&adb);
    }
    let state = phone_adb_command(&adb)
        .args([selector, "get-state"])
        .output()
        .map_err(|_| "Không khởi chạy được ADB.".to_string())?;
    if !state.status.success() || state.stdout.trim_ascii() != b"device" {
        let diagnostic = String::from_utf8_lossy(&state.stderr);
        return Err(if diagnostic.contains("more than one") {
            "ADB thấy nhiều thiết bị. Chỉ kết nối điện thoại cần dùng.".into()
        } else if wirelessly {
            "Bật và ghép đôi Gỡ lỗi không dây trên cùng mạng.".into()
        } else {
            "Dùng cáp dữ liệu, bật Gỡ lỗi USB và cấp quyền trên điện thoại.".into()
        });
    }
    if stop.load(Ordering::Relaxed) {
        return Err("Đã dừng kết nối.".into());
    }

    let pipe_name = format!(r"\\.\pipe\CameraReception-{}", Uuid::new_v4().simple());
    let pipe_wide: Vec<u16> = OsStr::new(&pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `pipe_wide` is a valid NUL-terminated UTF-16 pipe name; null security attributes
    // apply the default user security descriptor.
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_wide.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            65536,
            0,
            ptr::null(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err("Không mở được kênh video cục bộ của scrcpy.".to_string());
    }

    let mut cmd = Command::new(&exe);
    cmd.args([
        if wirelessly { "--select-tcpip" } else { "--select-usb" },
        "--video-source=camera",
        "--camera-facing=back",
        "--video-codec=h264",
        "--video-codec-options=i-frame-interval=1",
        "--camera-size=1280x720",
        "--camera-fps=15",
        "--no-audio",
        "--no-control",
        "--no-window",
        "--record-format=mkv",
        &format!("--record={pipe_name}"),
    ])
    .env("ADB", &adb)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .creation_flags(CREATE_NO_WINDOW);
    if let Some(parent) = exe.parent() {
        cmd.current_dir(parent);
    }

    let Ok(mut child) = cmd.spawn() else {
        // SAFETY: `handle` is a valid, unowned named pipe handle created above.
        unsafe { CloseHandle(handle) };
        return Err("Không khởi chạy được scrcpy.".to_string());
    };

    let connected = Arc::new(AtomicBool::new(false));
    let aborted = Arc::new(AtomicBool::new(false));
    let conn_bg = Arc::clone(&connected);
    let abort_bg = Arc::clone(&aborted);
    let stop_bg = Arc::clone(stop);

    thread::spawn(move || {
        for _ in 0..60 {
            if conn_bg.load(Ordering::Relaxed) {
                return;
            }
            if stop_bg.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(200));
        }
        if !conn_bg.load(Ordering::Relaxed) {
            abort_bg.store(true, Ordering::Relaxed);
            // SAFETY: `pipe_wide` is a valid NUL-terminated UTF-16 pipe name; opening and
            // closing the client side unblocks `ConnectNamedPipe` on timeout/stop.
            let writer = unsafe {
                CreateFileW(
                    pipe_wide.as_ptr(),
                    FILE_GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if writer != INVALID_HANDLE_VALUE {
                // SAFETY: `writer` was just returned as a valid handle by `CreateFileW`.
                unsafe { CloseHandle(writer) };
            }
        }
    });

    // SAFETY: `handle` is a valid synchronous server-side named pipe handle.
    let ready = unsafe { ConnectNamedPipe(handle, ptr::null_mut()) };
    // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
    let last_err = unsafe { GetLastError() };
    connected.store(true, Ordering::Relaxed);

    if (ready != 0 || last_err == 535) && !aborted.load(Ordering::Relaxed) {
        // SAFETY: `handle` is a valid, exclusively owned Win32 handle transferred to `File`.
        let file = unsafe { std::fs::File::from_raw_handle(handle as _) };
        Ok((file, child))
    } else {
        // SAFETY: `handle` is valid and not transferred to any owner on this error path.
        unsafe { CloseHandle(handle) };
        let _ = child.kill();
        let _ = child.wait();
        Err("Không nhận được hình từ scrcpy. Kiểm tra quyền truy cập camera trên điện thoại.".to_string())
    }
}

#[cfg(not(windows))]
fn open_phone_scrcpy(
    _wirelessly: bool,
    _stop: &Arc<AtomicBool>,
    _emit_status: &dyn Fn(&str),
) -> Result<(std::fs::File, Child), String> {
    Err("Chế độ camera điện thoại chỉ hỗ trợ trên Windows.".to_string())
}

fn stop_child(child: Option<Child>) {
    if let Some(mut child) = child {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn stop_video_decoder(child: &Mutex<Option<Child>>) {
    let child = child
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    stop_child(child);
}

fn write_packet(out: &mut impl Write, tag: u8, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "packet too large"))?;
    out.write_all(&[tag])?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(payload)?;
    out.flush()
}

pub fn run_worker_cli(mode: &str, model_path: Option<&str>) -> i32 {
    let mut stdin_reader = BufReader::new(io::stdin());
    let mut address_line = String::new();
    let _ = stdin_reader.read_line(&mut address_line);
    let address = address_line.trim().to_string();

    let stop = Arc::new(AtomicBool::new(false));
    let ffmpeg_child: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));

    let stop_watch = Arc::clone(&stop);
    let ffmpeg_watch = Arc::clone(&ffmpeg_child);
    thread::spawn(move || {
        let mut sink = [0_u8; 64];
        loop {
            match stdin_reader.read(&mut sink) {
                Ok(0) | Err(_) => {
                    stop_watch.store(true, Ordering::Relaxed);
                    let mut guard = ffmpeg_watch
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(ref mut child) = *guard {
                        let _ = child.kill();
                    }
                    break;
                }
                Ok(_) => {}
            }
        }
    });

    let stdout_lock = Arc::new(Mutex::new(BufWriter::with_capacity(
        64 * 1024,
        io::stdout(),
    )));
    let emit_event = |kind: &str, msg: &str| {
        if let Ok(bytes) = serde_json::to_vec(&json!({ "kind": kind, "message": msg })) {
            let mut out = stdout_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = write_packet(&mut *out, TAG_EVENT, &bytes);
        }
    };

    let result: Result<(), String> = (|| {
        let ffmpeg = which_program(&["ffmpeg.exe", "ffmpeg"])
            .ok_or_else(|| "Không tìm thấy FFmpeg trên máy này.".to_string())?;
        let (input_args, frame_filter, input_error) = resolve_input(mode, &address)?;
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }

        emit_event("status", "Đang nạp mô hình ONNX CPU…");
        let mut detector = ONNXDetectorCPU::new(
            model_path.map(Path::new),
            0.20,
            0.45,
            Some(&[0]),
            (640, 640),
            Some(2),
        )
        .map_err(|_| "Không tìm thấy mô hình ONNX (models/yolo26n.onnx).".to_string())?;

        let mut tracker = PersonTracker::new(0.45, 0.20, 0.25, 0.45, 24);
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }

        emit_event("status", "Đang kết nối nguồn hình…");
        let frame_bytes = (WIDTH as usize) * (HEIGHT as usize) * 3;
        let mut raw = vec![0_u8; frame_bytes];
        let open_video = |phone: Option<(std::fs::File, Child)>| -> Result<_, String> {
            match phone {
                Some((mut scrcpy_pipe, child)) => {
                    let mut cmd = Command::new(&ffmpeg);
                    cmd.args(["-nostdin", "-hide_banner", "-loglevel", "error"])
                        .args(&input_args)
                        .args([
                            "-map",
                            "0:v:0",
                            "-an",
                            "-vf",
                            &frame_filter,
                            "-pix_fmt",
                            "rgb24",
                            "-f",
                            "rawvideo",
                            "pipe:1",
                        ])
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null());
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(CREATE_NO_WINDOW);
                    }

                    let Ok(mut decoder_child) = cmd.spawn() else {
                        stop_child(Some(child));
                        return Err("Không khởi chạy được FFmpeg.".into());
                    };
                    let Some(mut decoder_stdin) = decoder_child.stdin.take() else {
                        stop_child(Some(decoder_child));
                        stop_child(Some(child));
                        return Err("Không mở được ống ghi hình FFmpeg.".into());
                    };
                    let Some(raw_stdout) = decoder_child.stdout.take() else {
                        stop_child(Some(decoder_child));
                        stop_child(Some(child));
                        return Err("Không mở được ống đọc hình FFmpeg.".into());
                    };

                    let target_stream = stream_name(&address).ok();
                    let ffmpeg_bin = ffmpeg.clone();
                    let stop_tee = Arc::clone(&stop);
                    let attempt_stop = Arc::new(AtomicBool::new(false));
                    let attempt_stop_tee = Arc::clone(&attempt_stop);

                    let tee_handle = thread::spawn(move || {
                        let (web_tx, web_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(128);
                        let shared_header: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
                        let dropped_chunks = Arc::new(AtomicBool::new(false));

                        let fw_thread = target_stream.map(|sn| {
                            let rtsp_url = format!("rtsp://127.0.0.1:8554/{sn}");
                            let stop_fw = Arc::clone(&stop_tee);
                            let attempt_stop_fw = Arc::clone(&attempt_stop_tee);
                            let header_ref = Arc::clone(&shared_header);
                            let dropped_ref = Arc::clone(&dropped_chunks);
                            thread::spawn(move || {
                                while !stop_fw.load(Ordering::Relaxed)
                                    && !attempt_stop_fw.load(Ordering::Relaxed)
                                {
                                    if !is_relay_rtsp_ready() {
                                        while web_rx.try_recv().is_ok() {}
                                        thread::sleep(Duration::from_millis(250));
                                        continue;
                                    }
                                    let header_bytes = header_ref
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .clone();
                                    let Some(header_bytes) = header_bytes else {
                                        thread::sleep(Duration::from_millis(50));
                                        continue;
                                    };
                                    let _ = register_push_stream(&sn);

                                    let mut fw_cmd = Command::new(&ffmpeg_bin);
                                    fw_cmd.args([
                                        "-nostdin",
                                        "-hide_banner",
                                        "-loglevel",
                                        "error",
                                        "-fflags",
                                        "nobuffer",
                                        "-probesize",
                                        "65536",
                                        "-analyzeduration",
                                        "1000000",
                                        "-f",
                                        "matroska",
                                        "-i",
                                        "pipe:0",
                                        "-map",
                                        "0:v:0",
                                        "-c:v",
                                        "copy",
                                        "-copyinkf",
                                        "-an",
                                        "-f",
                                        "rtsp",
                                        "-rtsp_transport",
                                        "tcp",
                                        &rtsp_url,
                                    ])
                                    .stdin(Stdio::piped())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null());
                                    #[cfg(windows)]
                                    {
                                        use std::os::windows::process::CommandExt;
                                        fw_cmd.creation_flags(CREATE_NO_WINDOW);
                                    }
                                    let Ok(mut fw_proc) = fw_cmd.spawn() else {
                                        thread::sleep(Duration::from_secs(2));
                                        continue;
                                    };
                                    let Some(mut fw_stdin) = fw_proc.stdin.take() else {
                                        stop_child(Some(fw_proc));
                                        thread::sleep(Duration::from_secs(2));
                                        continue;
                                    };

                                    dropped_ref.store(false, Ordering::Release);
                                    let mut wrote_header = false;
                                    let mut resync = MkvClusterResync::default();
                                    let mut disconnected = false;
                                    loop {
                                        if stop_fw.load(Ordering::Relaxed)
                                            || attempt_stop_fw.load(Ordering::Relaxed)
                                        {
                                            break;
                                        }
                                        let chunk = match web_rx.recv_timeout(Duration::from_millis(200)) {
                                            Ok(chunk) => chunk,
                                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                                disconnected = true;
                                                break;
                                            }
                                        };
                                        if wrote_header && dropped_ref.swap(false, Ordering::AcqRel) {
                                            break;
                                        }
                                        let Some(payload) = resync.push(&chunk) else {
                                            continue;
                                        };
                                        if !wrote_header {
                                            if fw_stdin.write_all(&header_bytes).is_err() {
                                                break;
                                            }
                                            wrote_header = true;
                                            dropped_ref.store(false, Ordering::Release);
                                        }
                                        if fw_stdin.write_all(&payload).is_err() {
                                            break;
                                        }
                                    }
                                    drop(fw_stdin);
                                    stop_child(Some(fw_proc));
                                    if disconnected
                                        || stop_fw.load(Ordering::Relaxed)
                                        || attempt_stop_fw.load(Ordering::Relaxed)
                                    {
                                        break;
                                    }
                                    thread::sleep(Duration::from_millis(500));
                                }
                            })
                        });

                        let mut splitter = MkvStreamSplitter::default();
                        let mut header_published = false;
                        let mut buf = [0_u8; 32768];
                        while let Ok(n) = scrcpy_pipe.read(&mut buf) {
                            if n == 0
                                || stop_tee.load(Ordering::Relaxed)
                                || attempt_stop_tee.load(Ordering::Relaxed)
                            {
                                break;
                            }
                            if decoder_stdin.write_all(&buf[..n]).is_err() {
                                break;
                            }
                            if let Some(chunk) = splitter.feed(&buf[..n]) {
                                if !header_published
                                    && let Some(hdr) = splitter.header()
                                {
                                    *shared_header
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(hdr.to_vec());
                                    header_published = true;
                                }
                                if web_tx.try_send(chunk).is_err() {
                                    dropped_chunks.store(true, Ordering::Release);
                                }
                            }
                        }
                        drop(decoder_stdin);
                        drop(web_tx);
                        if let Some(t) = fw_thread {
                            let _ = t.join();
                        }
                    });

                    let pipe = BufReader::with_capacity(256 * 1024, raw_stdout);
                    *ffmpeg_child
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(decoder_child);
                    Ok((pipe, Some((child, attempt_stop, tee_handle))))
                }
                None => {
                    let mut cmd = Command::new(&ffmpeg);
                    cmd.args(["-nostdin", "-hide_banner", "-loglevel", "error"])
                        .args(&input_args)
                        .args([
                            "-map",
                            "0:v:0",
                            "-an",
                            "-vf",
                            &frame_filter,
                            "-pix_fmt",
                            "rgb24",
                            "-f",
                            "rawvideo",
                            "pipe:1",
                        ])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null());
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        cmd.creation_flags(CREATE_NO_WINDOW);
                    }

                    let Ok(mut child) = cmd.spawn() else {
                        return Err("Không khởi chạy được FFmpeg.".into());
                    };
                    let Some(raw_stdout) = child.stdout.take() else {
                        stop_child(Some(child));
                        return Err("Không mở được ống đọc hình FFmpeg.".into());
                    };
                    let pipe = BufReader::with_capacity(256 * 1024, raw_stdout);
                    *ffmpeg_child
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(child);
                    Ok((pipe, None))
                }
            }
        };

        let stop_phone_resources =
            |phone_res: Option<(Child, Arc<AtomicBool>, thread::JoinHandle<()>)>| {
                if let Some((phone_child, attempt_stop, tee_handle)) = phone_res {
                    attempt_stop.store(true, Ordering::Relaxed);
                    stop_child(Some(phone_child));
                    let _ = tee_handle.join();
                }
            };

        let (mut pipe, phone_proc) = if mode == "phone" {
            let mut errors = Vec::new();
            let mut video = None;
            for (wirelessly, transport) in [(false, "USB"), (true, "Wi-Fi")] {
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let attempt = (|| {
                    let phone =
                        open_phone_scrcpy(wirelessly, &stop, &|msg| emit_event("status", msg))?;
                    let (mut pipe, phone_proc) = open_video(Some(phone))?;

                    // A connected pipe can still produce no video. Require a decoded frame
                    // before accepting this transport.
                    let (done, wait) = std::sync::mpsc::channel();
                    let watchdog = thread::spawn({
                        let ffmpeg_child = Arc::clone(&ffmpeg_child);
                        move || {
                            if wait.recv_timeout(Duration::from_secs(12)).is_err() {
                                stop_video_decoder(&ffmpeg_child);
                            }
                        }
                    });
                    let frame = pipe.read_exact(&mut raw);
                    let _ = done.send(());
                    let _ = watchdog.join();
                    if frame.is_ok() {
                        return Ok((pipe, phone_proc));
                    }

                    stop_video_decoder(&ffmpeg_child);
                    stop_phone_resources(phone_proc);
                    Err(input_error.to_string())
                })();
                match attempt {
                    Ok(stream) => {
                        video = Some(stream);
                        break;
                    }
                    Err(error) => errors.push(format!("{transport}: {error}")),
                }
            }
            video.ok_or_else(|| format!("Không mở được camera điện thoại. {}", errors.join(" ")))?
        } else {
            open_video(None)?
        };

        let started = Instant::now();
        let mut first_frame_ready = phone_proc.is_some();
        let mut preview_payload = Vec::with_capacity(12 + 4096 + frame_bytes);
        let mut frame_number: u64 = 0;

        let loop_res: Result<(), String> = loop {
            if stop.load(Ordering::Relaxed) {
                break Ok(());
            }
            if !std::mem::take(&mut first_frame_ready) && pipe.read_exact(&mut raw).is_err() {
                if stop.load(Ordering::Relaxed) {
                    break Ok(());
                }
                break Err(input_error.to_string());
            }
            let Ok(det) = detector.detect_rgb(&raw, WIDTH as usize, HEIGHT as usize) else {
                break Err("Không khởi động được nhận diện ONNX. Hãy thử lại.".into());
            };
            if stop.load(Ordering::Relaxed) {
                break Ok(());
            }

            let (boxes, scores) = tracker.update(&det.boxes, &det.scores);
            let qualified: HashMap<i64, [i32; 4]> = boxes
                .iter()
                .filter(|(tid, _)| scores.get(tid).copied().unwrap_or(0.0) >= 0.45)
                .map(|(&tid, &b)| (tid, b))
                .collect();
            let sigs = clothing_signatures_rgb(&raw, &qualified);

            frame_number += 1;
            let obs = WorkerObservation {
                frame_number,
                seen_at: started.elapsed().as_secs_f64(),
                boxes: boxes.iter().map(|(&id, &b)| (id, b)).collect(),
                signatures: sigs.into_iter().collect(),
            };
            let Ok(obs_bytes) = serde_json::to_vec(&obs) else {
                continue;
            };
            let Ok(boxes_json) = serde_json::to_vec(&obs.boxes) else {
                continue;
            };

            preview_payload.clear();
            preview_payload.extend_from_slice(&frame_number.to_le_bytes());
            preview_payload.extend_from_slice(&(boxes_json.len() as u32).to_le_bytes());
            preview_payload.extend_from_slice(&boxes_json);
            preview_payload.extend_from_slice(&raw);

            let mut out = stdout_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if write_packet(&mut *out, TAG_OBSERVATION, &obs_bytes).is_err()
                || write_packet(&mut *out, TAG_PREVIEW, &preview_payload).is_err()
            {
                break Ok(());
            }
        };

        stop_video_decoder(&ffmpeg_child);
        stop_phone_resources(phone_proc);
        loop_res
    })();

    if let Err(err_msg) = result
        && !stop.load(Ordering::Relaxed)
    {
        emit_event("error", &err_msg);
    }
    0
}
