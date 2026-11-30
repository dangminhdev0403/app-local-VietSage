//! Register app-owned RTSP streams in the local go2rtc relay (127.0.0.1:1984 / :8554).

use std::net::{SocketAddr, TcpStream};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use reqwest::Method;
use sha2::{Digest, Sha256};
use url::Url;

use crate::camera::profiles::{is_loopback_host, validate_rtsp_url};

pub const RELAY_HOST: &str = "127.0.0.1";
pub const RELAY_API_PORT: u16 = 1984;
pub const RELAY_RTSP_PORT: u16 = 8554;
/// Non-loopback placeholder source so go2rtc creates an in-memory stream slot
/// that accepts incoming RTSP publish (ANNOUNCE/RECORD) without self-dialing
/// its own RTSP listener (`127.0.0.1:8554`) and deadlocking WebRTC offers.
pub const PUSH_PLACEHOLDER_SRC: &str = "rtsp://127.0.0.1:1/push-only";
const NAME_PREFIX: &str = "vietsage_";

#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^vietsage_[0-9a-f]{32}$").expect("valid stream name regex"));

pub fn stream_name(camera_id: &str) -> Result<String, String> {
    if camera_id.is_empty() {
        return Err("Không xác định được mã luồng camera.".to_string());
    }
    let digest = hex::encode(Sha256::digest(camera_id.as_bytes()));
    Ok(format!("{NAME_PREFIX}{}", &digest[..32]))
}

fn check_name(name: &str) -> Result<(), String> {
    if !NAME_RE.is_match(name) {
        return Err("Tên luồng không thuộc ứng dụng.".to_string());
    }
    Ok(())
}

fn relay_request_at(
    host: &str,
    port: u16,
    method: &Method,
    params: &[(&str, &str)],
) -> Result<u16, String> {
    let mut url = Url::parse(&format!("http://{host}:{port}/api/streams"))
        .map_err(|_| "Không kết nối được với go2rtc trên máy này.".to_string())?;
    {
        let mut qp = url.query_pairs_mut();
        for (k, v) in params {
            qp.append_pair(k, v);
        }
    }

    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|_| "Không kết nối được với go2rtc trên máy này.".to_string())?;

    let status = client
        .request(method.clone(), url)
        .send()
        .map_err(|_| "Không kết nối được với go2rtc trên máy này.".to_string())?
        .status()
        .as_u16();

    if (200..300).contains(&status)
        || ((method == Method::GET || method == Method::DELETE) && status == 404)
    {
        return Ok(status);
    }
    if status == 401 || status == 403 {
        return Err(
            "go2rtc từ chối truy cập. Hãy kiểm tra quyền kết nối trên máy này.".to_string(),
        );
    }
    if method == Method::GET {
        return Err("Không kiểm tra được danh sách luồng go2rtc.".to_string());
    }
    if method == Method::PATCH || method == Method::PUT {
        return Err("go2rtc không đăng ký được luồng. Hãy kiểm tra URL RTSP và thử lại.".to_string());
    }
    Err("go2rtc không xóa được luồng.".to_string())
}

fn relay_request(method: &Method, params: &[(&str, &str)]) -> Result<u16, String> {
    relay_request_at(RELAY_HOST, RELAY_API_PORT, method, params)
}

#[must_use]
pub fn is_relay_rtsp_ready() -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], RELAY_RTSP_PORT));
    TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

#[must_use]
pub fn wait_for_relay_ready(timeout: Duration) -> bool {
    let api_addr = SocketAddr::from(([127, 0, 0, 1], RELAY_API_PORT));
    let rtsp_addr = SocketAddr::from(([127, 0, 0, 1], RELAY_RTSP_PORT));
    let deadline = Instant::now() + timeout;
    loop {
        let api_ok = TcpStream::connect_timeout(&api_addr, Duration::from_millis(120)).is_ok();
        let rtsp_ok = TcpStream::connect_timeout(&rtsp_addr, Duration::from_millis(120)).is_ok();
        if api_ok && rtsp_ok {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(60));
    }
}

pub fn register_stream(name: &str, rtsp_url: &str) -> Result<String, String> {
    check_name(name)?;
    if !validate_rtsp_url(rtsp_url) {
        return Err("URL RTSP của camera không hợp lệ.".to_string());
    }
    let parsed = Url::parse(rtsp_url)
        .map_err(|_| "URL RTSP của camera không hợp lệ.".to_string())?;
    if parsed.port() == Some(RELAY_RTSP_PORT) && parsed.host_str().is_some_and(is_loopback_host) {
        return Err(
            "Hãy nhập URL của camera hoặc đầu ghi để cấu hình luồng go2rtc.".to_string(),
        );
    }
    if parsed.scheme() == "rtsp" && parsed.path().len() > 1 {
        let path_name = &parsed.path()[1..];
        if relay_request(&Method::GET, &[("src", path_name)])? == 200 {
            return Err("Đường dẫn RTSP trùng tên luồng đã có trong go2rtc.".to_string());
        }
    }
    relay_request(&Method::PATCH, &[("name", name), ("src", rtsp_url)])?;
    Ok(format!("rtsp://{RELAY_HOST}:{RELAY_RTSP_PORT}/{name}"))
}

pub fn remove_stream(name: &str) -> Result<(), String> {
    check_name(name)?;
    relay_request(&Method::DELETE, &[("src", name)])?;
    Ok(())
}

pub fn register_push_stream(name: &str) -> Result<String, String> {
    register_push_stream_at(RELAY_HOST, RELAY_API_PORT, name)
}

pub fn register_push_stream_at(host: &str, api_port: u16, name: &str) -> Result<String, String> {
    check_name(name)?;
    relay_request_at(
        host,
        api_port,
        &Method::PUT,
        &[("name", name), ("src", PUSH_PLACEHOLDER_SRC)],
    )?;
    Ok(format!("rtsp://{host}:{RELAY_RTSP_PORT}/{name}"))
}

pub fn exchange_sdp(stream_name: &str, offer_sdp: &str) -> Result<String, String> {
    exchange_sdp_at(RELAY_HOST, RELAY_API_PORT, stream_name, offer_sdp)
}

pub fn exchange_sdp_at(
    host: &str,
    port: u16,
    stream_name: &str,
    offer_sdp: &str,
) -> Result<String, String> {
    check_name(stream_name)?;
    let trimmed = offer_sdp.trim();
    if trimmed.is_empty() {
        return Err("SDP offer không hợp lệ.".to_string());
    }
    // RFC 4566 / Pion SDP requires every line, including the final line, to end with CRLF.
    let mut normalized_sdp = String::with_capacity(trimmed.len() + 16);
    for line in trimmed.lines() {
        normalized_sdp.push_str(line.trim_end_matches('\r'));
        normalized_sdp.push_str("\r\n");
    }

    let url = Url::parse(&format!("http://{host}:{port}/api/webrtc?src={stream_name}"))
        .map_err(|_| "Không kết nối được với go2rtc trên máy này.".to_string())?;

    let client = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|_| "Không kết nối được với go2rtc trên máy này.".to_string())?;

    let resp = client
        .post(url)
        .header("Content-Type", "application/sdp")
        .body(normalized_sdp)
        .send()
        .map_err(|e| format!("Lỗi kết nối tới go2rtc WebRTC: {e}"))?;

    let status = resp.status().as_u16();
    if (200..300).contains(&status) {
        let answer = resp
            .text()
            .map_err(|e| format!("Lỗi đọc SDP answer từ go2rtc: {e}"))?;
        if answer.trim().is_empty() {
            return Err("go2rtc trả về SDP answer rỗng.".to_string());
        }
        Ok(answer)
    } else {
        let body = resp.text().unwrap_or_default();
        Err(format!(
            "go2rtc từ chối thương lượng WebRTC (mã {status}): {body}"
        ))
    }
}
