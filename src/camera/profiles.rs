//! Persist camera profiles (`camera_settings.json` v2 + legacy v1) with Windows DPAPI RTSP protection.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::LazyLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use url::Url;
use uuid::Uuid;

use crate::camera::geometry::{CountingLine, Zone, HEIGHT, WIDTH};
use crate::scanner::local_secrets::{dpapi_protect, dpapi_unprotect};
use crate::scanner::local_storage::atomic_write_text;

pub const FORMAT_VERSION: i64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CountingMode {
    #[default]
    Appearance,
    Crossing,
}

// Compatibility identifiers used only when reading configurations from previous releases.
const RETIRED_WINDOW_MODE: &str = "ezviz";
const LEGACY_WINDOW_SOURCE: &str = "EZVIZ Studio · từ xa";
const LEGACY_DEFAULT_RELAY_STREAM: &str = "ezviz_c6n";

#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static STREAM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]{1,64}$").expect("valid stream regex"));
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static RTSP_CHARS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_.~:/?\[\]@!$&'()*+,;=%-]+$").expect("valid rtsp chars regex")
});
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static BAD_PCT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"%(?:[^0-9A-Fa-f]|.$|[0-9A-Fa-f][^0-9A-Fa-f]|[01][0-9A-Fa-f]|7[fF])")
        .expect("valid pct regex")
});
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static AUTH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.-]+(?::[0-9]+)?$").expect("valid auth regex"));
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static IPV6_AUTH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[[^\[\]]+\](?::[0-9]+)?$").expect("valid ipv6 auth regex"));
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static IPV4_CHARS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9.]+$").expect("valid ipv4 regex"));
#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$").expect("valid label regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CameraProfile {
    pub id: String,
    pub name: String,
    pub area: String,
    pub mode: String,
    pub stream: String,
    pub zones: Option<(Zone, Zone)>,
    pub region: Option<Zone>,
    pub enabled: bool,
    pub counting_mode: CountingMode,
    pub counting_line: Option<CountingLine>,
    pub photo_capture_enabled: bool,
}

impl CameraProfile {
    #[must_use]
    pub fn needs_rtsp_url(&self) -> bool {
        self.mode == "rtsp_direct" && self.stream.is_empty()
    }
}

#[must_use]
pub fn validate_stream(name: &str) -> bool {
    name != "." && name != ".." && STREAM_RE.is_match(name)
}

#[must_use]
pub fn validate_rtsp_url(value: &str) -> bool {
    if value.is_empty() || value.len() > 8192 {
        return false;
    }
    if !RTSP_CHARS_RE.is_match(value) || BAD_PCT_RE.is_match(value) {
        return false;
    }
    let Ok(parsed) = Url::parse(value) else {
        return false;
    };
    if !matches!(parsed.scheme(), "rtsp" | "rtsps") {
        return false;
    }
    let Some(host_raw) = parsed.host_str() else {
        return false;
    };
    if parsed.port() == Some(0) {
        return false;
    }

    let Some((_, after_scheme)) = value.split_once("://") else {
        return false;
    };
    let netloc = after_scheme.split(['/', '?', '#']).next().unwrap_or("");

    let authority = if let Some((userinfo, auth)) = netloc.rsplit_once('@') {
        let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        if username.is_empty()
            || username.contains('@')
            || password.contains('@')
            || userinfo.chars().any(|c| matches!(c, '/' | '?' | '[' | ']'))
        {
            return false;
        }
        auth
    } else {
        netloc
    };

    if authority.starts_with('[') {
        if !IPV6_AUTH_RE.is_match(authority) {
            return false;
        }
        let clean_v6 = host_raw.trim_start_matches('[').trim_end_matches(']');
        if clean_v6.contains('%') {
            return false;
        }
        return clean_v6.parse::<Ipv6Addr>().is_ok();
    }

    if !AUTH_RE.is_match(authority) {
        return false;
    }

    if IPV4_CHARS_RE.is_match(host_raw) && host_raw.contains('.') {
        return host_raw.parse::<Ipv4Addr>().is_ok();
    }

    let stripped = host_raw.strip_suffix('.').unwrap_or(host_raw);
    if stripped.len() > 253 {
        return false;
    }
    stripped.split('.').all(|label| LABEL_RE.is_match(label))
}

fn read_direct_stream(value: Option<&Value>) -> Result<String, String> {
    let encoded = value
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 32768)
        .ok_or_else(|| "Thiếu địa chỉ RTSP đã được bảo vệ.".to_string())?;
    let raw_blob = STANDARD
        .decode(encoded)
        .map_err(|_| "Dữ liệu RTSP được bảo vệ không hợp lệ.".to_string())?;
    let decrypted = dpapi_unprotect(&raw_blob).map_err(|_| {
        "Không mở được địa chỉ RTSP đã lưu bằng tài khoản Windows này.".to_string()
    })?;
    let url = String::from_utf8(decrypted)
        .map_err(|_| "Dữ liệu RTSP được bảo vệ không hợp lệ.".to_string())?;
    if !validate_rtsp_url(&url) {
        return Err("Địa chỉ RTSP đã lưu không hợp lệ.".to_string());
    }
    Ok(url)
}

fn read_region(val: Option<&Value>) -> Result<Option<Zone>, String> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let arr = v
        .as_array()
        .filter(|a| a.len() == 4)
        .ok_or_else(|| "Tọa độ vùng đếm không hợp lệ.".to_string())?;
    let mut coords = [0_i32; 4];
    for (slot, item) in coords.iter_mut().zip(arr.iter()) {
        let Some(n) = item.as_i64() else {
            return Err("Tọa độ vùng đếm không hợp lệ.".to_string());
        };
        *slot = i32::try_from(n).map_err(|_| "Tọa độ vùng đếm không hợp lệ.".to_string())?;
    }
    let z = Zone {
        left: coords[0],
        top: coords[1],
        right: coords[2],
        bottom: coords[3],
    };
    if !(0 <= z.left
        && z.left <= z.right - 24
        && z.right <= WIDTH
        && 0 <= z.top
        && z.top <= z.bottom - 24
        && z.bottom <= HEIGHT)
    {
        return Err("Vùng đếm quá nhỏ hoặc nằm ngoài hình ảnh.".to_string());
    }
    Ok(Some(z))
}

fn read_zones(val: Option<&Value>) -> Result<Option<(Zone, Zone)>, String> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let arr = v
        .as_array()
        .filter(|a| a.len() == 2)
        .ok_or_else(|| "Vùng đếm cũ phải có đủ hai vùng.".to_string())?;
    let first = read_region(Some(&arr[0]))?
        .ok_or_else(|| "Vùng đếm cũ phải có đủ hai vùng.".to_string())?;
    let second = read_region(Some(&arr[1]))?
        .ok_or_else(|| "Vùng đếm cũ phải có đủ hai vùng.".to_string())?;
    if first.overlaps(&second) {
        return Err("Hai vùng đếm cũ không được chồng nhau.".to_string());
    }
    Ok(Some((first, second)))
}

fn read_profile(val: &Value) -> Result<CameraProfile, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "Hồ sơ camera không hợp lệ.".to_string())?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 80)
        .ok_or_else(|| "Mã camera không hợp lệ hoặc vượt quá 80 ký tự.".to_string())?
        .to_string();
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 120)
        .ok_or_else(|| "Tên camera không hợp lệ hoặc vượt quá 120 ký tự.".to_string())?
        .to_string();
    let area = match obj.get("area") {
        None => String::new(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| "Thiếu tên camera hoặc khu vực không hợp lệ.".to_string())?
            .to_string(),
    };
    let mode = obj
        .get("mode")
        .and_then(Value::as_str)
        .filter(|m| matches!(*m, RETIRED_WINDOW_MODE | "rtsp" | "demo" | "rtsp_direct" | "phone"))
        .ok_or_else(|| "Nguồn camera không được hỗ trợ.".to_string())?;
    let mut stream = match obj.get("stream") {
        None => String::new(),
        Some(v) => v
            .as_str()
            .ok_or_else(|| "Trường tên luồng không hợp lệ.".to_string())?
            .to_string(),
    };
    if mode == "rtsp" && !validate_stream(&stream) {
        return Err("Tên luồng go2rtc không hợp lệ.".to_string());
    }
    if mode != "rtsp" && !stream.is_empty() {
        return Err("Trường tên luồng chỉ áp dụng cho go2rtc.".to_string());
    }
    let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
    if mode == "rtsp_direct" {
        let protected_stream = obj.get("protected_stream");
        if enabled || protected_stream.is_some() {
            stream = read_direct_stream(protected_stream)?;
        }
    }
    let zones = read_zones(obj.get("zones"))?;
    let region = read_region(obj.get("region"))?;
    let counting_mode = match obj.get("counting_mode").and_then(Value::as_str) {
        Some("crossing") => CountingMode::Crossing,
        _ => CountingMode::Appearance,
    };
    let counting_line = obj
        .get("counting_line")
        .and_then(|v| serde_json::from_value::<CountingLine>(v.clone()).ok());
    let photo_capture_enabled = obj
        .get("photo_capture_enabled")
        .or_else(|| obj.get("photoCaptureEnabled"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (mode, enabled) = match mode {
        RETIRED_WINDOW_MODE => ("rtsp_direct", false),
        _ => (mode, enabled),
    };
    Ok(CameraProfile {
        id,
        name,
        area,
        mode: mode.to_string(),
        stream,
        zones,
        region,
        enabled,
        counting_mode,
        counting_line,
        photo_capture_enabled,
    })
}

fn read_profiles(val: Option<&Value>) -> Result<Vec<CameraProfile>, String> {
    let arr = val
        .and_then(Value::as_array)
        .ok_or_else(|| "Danh sách camera không hợp lệ.".to_string())?;
    let mut profiles = Vec::with_capacity(arr.len());
    let mut ids = HashSet::with_capacity(arr.len());
    for item in arr {
        let p = read_profile(item)?;
        if !ids.insert(p.id.clone()) {
            return Err("Có camera trùng mã trong cấu hình.".to_string());
        }
        profiles.push(p);
    }
    Ok(profiles)
}

fn read_legacy(data: &Map<String, Value>) -> Result<Vec<CameraProfile>, String> {
    for k in data.keys() {
        if !matches!(k.as_str(), "source" | "stream" | "zones") {
            return Err("Không nhận ra định dạng cấu hình camera.".to_string());
        }
    }
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let source = data
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or(LEGACY_WINDOW_SOURCE);
    let active_mode = match source {
        LEGACY_WINDOW_SOURCE => RETIRED_WINDOW_MODE,
        "RTSP · go2rtc nội bộ" => "rtsp",
        "Video mẫu" => "demo",
        _ => return Err("Nguồn camera trong cấu hình cũ không hợp lệ.".to_string()),
    };
    let stream = data
        .get("stream")
        .and_then(Value::as_str)
        .unwrap_or(LEGACY_DEFAULT_RELAY_STREAM);
    if active_mode == "rtsp" && !validate_stream(stream) {
        return Err("Tên luồng go2rtc trong cấu hình cũ không hợp lệ.".to_string());
    }
    let saved_zones = match data.get("zones") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        _ => return Err("Vùng đếm trong cấu hình cũ không hợp lệ.".to_string()),
    };

    let active_key = if active_mode == "rtsp" {
        format!("rtsp:{stream}")
    } else {
        active_mode.to_string()
    };

    let mut keys = Vec::with_capacity(1 + saved_zones.len());
    keys.push(active_key);
    for k in saved_zones.keys() {
        if !keys.contains(k) {
            keys.push(k.clone());
        }
    }

    let mut profiles = Vec::with_capacity(keys.len());
    for key in keys {
        let (mode, stream_val) = match key.split_once(':') {
            Some((m, s)) => (m, Some(s)),
            None => (key.as_str(), None),
        };
        if !matches!(mode, RETIRED_WINDOW_MODE | "rtsp" | "demo") {
            return Err("Nguồn vùng đếm trong cấu hình cũ không hợp lệ.".to_string());
        }
        if mode == "rtsp" && !stream_val.is_some_and(validate_stream) {
            return Err("Nguồn vùng đếm trong cấu hình cũ không hợp lệ.".to_string());
        }
        if mode != "rtsp" && stream_val.is_some() {
            return Err("Nguồn vùng đếm trong cấu hình cũ không hợp lệ.".to_string());
        }
        let s_str = stream_val.unwrap_or("").to_string();
        let (name, mode, enabled) = match mode {
            "rtsp" => (s_str.clone(), "rtsp", true),
            RETIRED_WINDOW_MODE => ("Camera".to_string(), "rtsp_direct", false),
            _ => ("Video mẫu".to_string(), "demo", true),
        };
        let cam_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!("camera-ai-agents:legacy:{key}").as_bytes(),
        )
        .simple()
        .to_string();
        let zones = read_zones(saved_zones.get(&key))?;
        profiles.push(CameraProfile {
            id: cam_id,
            name,
            area: String::new(),
            mode: mode.to_string(),
            stream: s_str,
            zones,
            region: None,
            enabled,
            counting_mode: CountingMode::Appearance,
            counting_line: None,
            photo_capture_enabled: false,
        });
    }
    Ok(profiles)
}

pub fn load_profiles(path: &Path) -> Result<Vec<CameraProfile>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err("Không đọc được định dạng cấu hình camera.".to_string()),
    };
    let clean = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let data: Value = serde_json::from_str(clean)
        .map_err(|_| "Không đọc được định dạng cấu hình camera.".to_string())?;
    let obj = data
        .as_object()
        .ok_or_else(|| "Cấu hình camera không hợp lệ.".to_string())?;
    if !obj.contains_key("version") {
        return read_legacy(obj);
    }
    let _version = obj
        .get("version")
        .and_then(Value::as_i64)
        .filter(|v| *v == 1 || *v == FORMAT_VERSION)
        .ok_or_else(|| "Phiên bản cấu hình camera chưa được hỗ trợ.".to_string())?;
    read_profiles(obj.get("profiles"))
}

pub fn save_profiles(path: &Path, profiles: &[CameraProfile]) -> Result<(), String> {
    let mut values = Vec::with_capacity(profiles.len());
    for profile in profiles {
        let zones_val = match profile.zones {
            Some((z1, z2)) => json!([
                [z1.left, z1.top, z1.right, z1.bottom],
                [z2.left, z2.top, z2.right, z2.bottom]
            ]),
            None => Value::Null,
        };
        let region_val = match profile.region {
            Some(r) => json!([r.left, r.top, r.right, r.bottom]),
            None => Value::Null,
        };
        let mut map = Map::new();
        map.insert("id".to_string(), Value::String(profile.id.clone()));
        map.insert("name".to_string(), Value::String(profile.name.clone()));
        map.insert("area".to_string(), Value::String(profile.area.clone()));
        map.insert("mode".to_string(), Value::String(profile.mode.clone()));
        map.insert(
            "stream".to_string(),
            Value::String(if profile.mode == "rtsp_direct" {
                String::new()
            } else {
                profile.stream.clone()
            }),
        );
        map.insert("zones".to_string(), zones_val);
        map.insert("region".to_string(), region_val);
        map.insert("enabled".to_string(), Value::Bool(profile.enabled));
        map.insert(
            "counting_mode".to_string(),
            json!(profile.counting_mode),
        );
        map.insert(
            "counting_line".to_string(),
            json!(profile.counting_line),
        );
        map.insert(
            "photo_capture_enabled".to_string(),
            Value::Bool(profile.photo_capture_enabled),
        );

        if profile.mode == "rtsp_direct" && (profile.enabled || !profile.needs_rtsp_url()) {
            if !validate_rtsp_url(&profile.stream) {
                return Err("Địa chỉ RTSP trực tiếp không hợp lệ.".to_string());
            }
            let blob = dpapi_protect(profile.stream.as_bytes()).map_err(|_| {
                "Windows không bảo vệ được địa chỉ RTSP. Chưa lưu cấu hình.".to_string()
            })?;
            map.insert(
                "protected_stream".to_string(),
                Value::String(STANDARD.encode(blob)),
            );
        }
        values.push(Value::Object(map));
    }

    read_profiles(Some(&Value::Array(values.clone())))?;
    let _ = load_profiles(path)?;

    let out = json!({
        "version": FORMAT_VERSION,
        "profiles": values,
    });
    let mut text = serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?;
    text.push('\n');
    atomic_write_text(path, &text).map_err(|e| format!("Không lưu được cấu hình camera: {e}"))
}

#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    if clean == "localhost" {
        return true;
    }
    let stripped = clean.trim_start_matches('[').trim_end_matches(']');
    match stripped.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}
