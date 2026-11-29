//! Localhost-only WebSocket client for HN-212 CCCD Plugin.
//!
//! Enforces:
//! - Strictly localhost (`127.0.0.1`, `localhost`, `::1`) and `ws://` scheme.
//! - Maximum frame size 1 MiB (larger frames rejected).
//! - Ignores empty heartbeats and `"Đã kết nối!"`.
//! - Non-JSON frames emit hashed error without exposing identity-bearing payload.
//! - Readiness requires recent `lastSeen` AND a valid `id=="2"` card message (`idCode` + `personName`).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Local;
use rand::RngCore;
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use url::Url;

pub const MAX_FRAME_BYTES: usize = 1_048_576; // 1 MiB
pub const READER_STATE_FRESHNESS_S: f64 = 30.0;

fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Strictly in-memory preview of the most recently tapped CCCD card (never written to disk/logs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScannedCardPreview {
    pub sequence: u64,
    pub id_code: String,
    pub person_name: String,
    pub date_of_birth: String,
    pub gender: String,
    pub nationality: String,
    pub residence_place: String,
    pub issue_date: String,
    pub expiry_date: String,
    pub chip_authenticated: Option<bool>,
    pub sod_verified: Option<bool>,
    pub photo_jpeg: Option<Vec<u8>>,
    pub scanned_at_label: String,
}

#[derive(Debug, Clone, Default)]
pub struct ReaderSnapshot {
    pub online: bool,
    pub connected_at: Option<Instant>,
    pub last_seen: Option<f64>,
    pub error: Option<String>,
    pub last_card_read_at: Option<f64>,
    pub last_card: Option<ScannedCardPreview>,
}

fn json_trimmed_str(map: &serde_json::Map<String, Value>, key: &str) -> String {
    map.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string()
}

fn json_flag_bool(obj: &serde_json::Map<String, Value>, key: &str) -> Option<bool> {
    obj.get(key)
        .map(|val| val == &Value::Bool(true) || val.as_i64() == Some(1))
}

fn decode_photo_base64(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let b64 = match trimmed.find("base64,") {
        Some(idx) => &trimmed[idx + 7..],
        None => trimmed,
    };
    let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(clean.as_bytes()).ok()
}

#[derive(Debug, Default)]
pub struct LocalState {
    inner: Mutex<ReaderSnapshot>,
}

impl LocalState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(
        &self,
        online: Option<bool>,
        connected_at: Option<Option<Instant>>,
        last_seen: Option<Option<f64>>,
        error: Option<Option<String>>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(is_online) = online {
                if !is_online {
                    guard.last_card_read_at = None;
                }
                guard.online = is_online;
            }
            if let Some(ca) = connected_at {
                guard.connected_at = ca;
            }
            if let Some(ls) = last_seen {
                guard.last_seen = ls;
            }
            if let Some(err) = error {
                guard.error = err;
            }
        }
    }

    pub fn get(&self) -> ReaderSnapshot {
        self.inner.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear_last_card(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.last_card = None;
        }
    }

    pub fn update_reader_message(&self, message: &Value) {
        let Some(obj) = message.as_object() else {
            return;
        };
        let msg_id = match obj.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        let chip_auth = json_flag_bool(obj, "ChipAuthen");
        let sod_ok = json_flag_bool(obj, "VerifySOD");

        if msg_id == "2" {
            if let Some(data) = obj.get("data").and_then(Value::as_object) {
                let id_code = json_trimmed_str(data, "idCode");
                let person_name = json_trimmed_str(data, "personName");
                if !id_code.is_empty() && !person_name.is_empty() {
                    if let Ok(mut guard) = self.inner.lock() {
                        guard.last_card_read_at = Some(now_unix_secs());
                        let next_seq = guard
                            .last_card
                            .as_ref()
                            .map_or(1, |prev| prev.sequence.saturating_add(1));
                        let prev_photo = guard
                            .last_card
                            .as_ref()
                            .filter(|prev| prev.id_code == id_code)
                            .and_then(|prev| prev.photo_jpeg.clone());
                        guard.last_card = Some(ScannedCardPreview {
                            sequence: next_seq,
                            id_code,
                            person_name,
                            date_of_birth: json_trimmed_str(data, "dateOfBirth"),
                            gender: json_trimmed_str(data, "gender"),
                            nationality: json_trimmed_str(data, "nationality"),
                            residence_place: json_trimmed_str(data, "residencePlace"),
                            issue_date: json_trimmed_str(data, "issueDate"),
                            expiry_date: json_trimmed_str(data, "expiryDate"),
                            chip_authenticated: chip_auth,
                            sod_verified: sod_ok,
                            photo_jpeg: prev_photo,
                            scanned_at_label: Local::now().format("%H:%M:%S").to_string(),
                        });
                    }
                }
            }
        } else if msg_id == "4" {
            if let Some(data) = obj.get("data").and_then(Value::as_object) {
                let raw_b64 = data
                    .get("img_data")
                    .or_else(|| data.get("dg2"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let photo = decode_photo_base64(raw_b64);
                if let Ok(mut guard) = self.inner.lock()
                    && let Some(ref mut card) = guard.last_card
                {
                    if let Some(bytes) = photo {
                        card.photo_jpeg = Some(bytes);
                        card.sequence = card.sequence.saturating_add(1);
                    }
                    if chip_auth.is_some() {
                        card.chip_authenticated = chip_auth;
                    }
                    if sod_ok.is_some() {
                        card.sod_verified = sod_ok;
                    }
                }
            }
        }
    }

    pub fn has_valid_reader_state(&self, freshness_s: f64) -> bool {
        let snap = self.get();
        if !snap.online {
            return false;
        }
        let now = now_unix_secs();
        let Some(last_seen) = snap.last_seen else {
            return false;
        };
        if now - last_seen > freshness_s {
            return false;
        }
        match snap.last_card_read_at {
            Some(card_at) => now - card_at <= freshness_s,
            None => false,
        }
    }
}

pub fn parse_hn212_message(message: &str) -> Result<Option<Value>, String> {
    if message.is_empty() || message.trim().is_empty() || message == "Đã kết nối!" {
        return Ok(None);
    }
    match serde_json::from_str::<Value>(message) {
        Ok(val) => Ok(Some(val)),
        Err(_) => {
            let digest = hex::encode(Sha256::digest(message.as_bytes()));
            let short = &digest[..12.min(digest.len())];
            Err(format!(
                "HN-212 non-JSON frame len={} sha256={short}",
                message.chars().count()
            ))
        }
    }
}

pub fn validate_hn212_url(raw_url: &str) -> Result<(String, u16, String), String> {
    let parsed = Url::parse(raw_url)
        .map_err(|_| "HN-212 WebSocket phải chạy trên localhost".to_string())?;
    let host = parsed.host_str().unwrap_or("");
    if parsed.scheme() != "ws" || !matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") {
        return Err("HN-212 WebSocket phải chạy trên localhost".to_string());
    }
    let clean_host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = parsed.port().unwrap_or(80);
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    Ok((clean_host, port, path))
}

pub struct Hn212Client {
    url: String,
    state: Arc<LocalState>,
    stop: Arc<AtomicBool>,
    on_message: Arc<dyn Fn(Value) + Send + Sync>,
}

impl Hn212Client {
    pub fn new(
        url: String,
        state: Arc<LocalState>,
        stop: Arc<AtomicBool>,
        on_message: Arc<dyn Fn(Value) + Send + Sync>,
    ) -> Self {
        Self {
            url,
            state,
            stop,
            on_message,
        }
    }

    pub fn run(&self) {
        while !self.stop.load(Ordering::Relaxed) {
            match self.connect() {
                Ok(mut stream) => {
                    self.state.update(
                        Some(true),
                        Some(Some(Instant::now())),
                        Some(Some(now_unix_secs())),
                        Some(None),
                    );
                    while !self.stop.load(Ordering::Relaxed) {
                        match self.recv_text(&mut stream) {
                            Ok(Some(msg)) => {
                                self.state.update(
                                    Some(true),
                                    None,
                                    Some(Some(now_unix_secs())),
                                    Some(None),
                                );
                                match parse_hn212_message(&msg) {
                                    Ok(Some(parsed)) => {
                                        self.state.update_reader_message(&parsed);
                                        (self.on_message)(parsed);
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        self.state.update(
                                            Some(false),
                                            None,
                                            Some(Some(now_unix_secs())),
                                            Some(Some(err.chars().take(160).collect())),
                                        );
                                        break;
                                    }
                                }
                            }
                            Ok(None) => {
                                self.state.update(
                                    Some(false),
                                    None,
                                    Some(Some(now_unix_secs())),
                                    Some(Some("HN-212 WebSocket đã đóng".to_string())),
                                );
                                break;
                            }
                            Err(err) => {
                                self.state.update(
                                    Some(false),
                                    None,
                                    Some(Some(now_unix_secs())),
                                    Some(Some(err.chars().take(160).collect())),
                                );
                                break;
                            }
                        }
                    }
                }
                Err(err) => {
                    self.state.update(
                        Some(false),
                        None,
                        Some(Some(now_unix_secs())),
                        Some(Some(err.chars().take(160).collect())),
                    );
                }
            }
            for _ in 0..20 {
                if self.stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    fn connect(&self) -> Result<TcpStream, String> {
        let (host, port, path) = validate_hn212_url(&self.url)?;
        let addr = format!("{host}:{port}");
        let sock_addr = std::net::ToSocketAddrs::to_socket_addrs(&addr)
            .map_err(|e| format!("Lỗi phân giải HN-212: {e}"))?
            .next()
            .ok_or_else(|| "Không phân giải được địa chỉ HN-212".to_string())?;
        let mut stream = TcpStream::connect_timeout(&sock_addr, Duration::from_secs(5))
            .map_err(|e| format!("Không kết nối được HN-212: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

        let mut key_raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut key_raw);
        let key = STANDARD.encode(key_raw);

        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("Lỗi gửi handshake: {e}"))?;

        let response = Self::recv_until(&mut stream, b"\r\n\r\n")?;
        let mut sha = Sha1::new();
        sha.update(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
        let expected_accept = STANDARD.encode(sha.finalize());

        let resp_str = String::from_utf8_lossy(&response);
        let first_line = resp_str.split("\r\n").next().unwrap_or("");
        let has_101 = first_line.contains(" 101 ");
        let has_accept = resp_str
            .to_ascii_lowercase()
            .contains(&format!("sec-websocket-accept: {}", expected_accept.to_ascii_lowercase()));

        if !has_101 || !has_accept {
            return Err("HN-212 WebSocket handshake thất bại".to_string());
        }
        Ok(stream)
    }

    fn recv_until(stream: &mut TcpStream, marker: &[u8]) -> Result<Vec<u8>, String> {
        let mut data = Vec::with_capacity(512);
        let mut chunk = [0u8; 1024];
        while !data.windows(marker.len()).any(|w| w == marker) {
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("Lỗi đọc handshake: {e}"))?;
            if n == 0 {
                return Err("WebSocket đóng khi handshake".to_string());
            }
            data.extend_from_slice(&chunk[..n]);
            if data.len() > 65536 {
                return Err("WebSocket header quá lớn".to_string());
            }
        }
        Ok(data)
    }

    fn read_exact_opt(stream: &mut TcpStream, size: usize) -> Result<Option<Vec<u8>>, String> {
        let mut buf = vec![0u8; size];
        let mut read = 0;
        while read < size {
            match stream.read(&mut buf[read..]) {
                Ok(0) => return Ok(None),
                Ok(n) => read += n,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    return Err("Hết thời gian chờ khung WebSocket HN-212".to_string());
                }
                Err(e) => return Err(format!("Lỗi đọc WebSocket: {e}")),
            }
        }
        Ok(Some(buf))
    }

    fn recv_text(&self, stream: &mut TcpStream) -> Result<Option<String>, String> {
        loop {
            let Some(header) = Self::read_exact_opt(stream, 2)? else {
                return Ok(None);
            };
            let opcode = header[0] & 0x0F;
            let masked = (header[1] & 0x80) != 0;
            let mut length = (header[1] & 0x7F) as usize;
            if length == 126 {
                let Some(ext) = Self::read_exact_opt(stream, 2)? else {
                    return Ok(None);
                };
                length = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            } else if length == 127 {
                let Some(ext) = Self::read_exact_opt(stream, 8)? else {
                    return Ok(None);
                };
                let len64 = u64::from_be_bytes([
                    ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                ]);
                if len64 > MAX_FRAME_BYTES as u64 {
                    return Err(format!(
                        "WebSocket frame quá lớn ({len64} bytes > {MAX_FRAME_BYTES})"
                    ));
                }
                length = len64 as usize;
            }
            if length > MAX_FRAME_BYTES {
                return Err(format!(
                    "WebSocket frame quá lớn ({length} bytes > {MAX_FRAME_BYTES})"
                ));
            }
            let mask = if masked {
                Self::read_exact_opt(stream, 4)?
            } else {
                None
            };
            let Some(mut payload) = Self::read_exact_opt(stream, length)? else {
                return Ok(None);
            };
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            match opcode {
                8 => return Ok(None),
                9 => {
                    Self::send_pong(stream, &payload)?;
                    continue;
                }
                1 => {
                    let text = String::from_utf8(payload)
                        .map_err(|_| "WebSocket text không phải UTF-8".to_string())?;
                    return Ok(Some(text));
                }
                _ => continue,
            }
        }
    }

    fn send_pong(stream: &mut TcpStream, payload: &[u8]) -> Result<(), String> {
        if payload.len() >= 126 {
            return Err("Ping frame quá lớn".to_string());
        }
        // RFC 6455 client-to-server frames SHOULD be masked (or unmasked on local plugin)
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.push(0x8A);
        frame.push(payload.len() as u8);
        frame.extend_from_slice(payload);
        stream
            .write_all(&frame)
            .map_err(|e| format!("Lỗi gửi pong: {e}"))
    }
}
