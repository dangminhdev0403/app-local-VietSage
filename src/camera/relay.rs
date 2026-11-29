//! Register app-owned RTSP streams in the local go2rtc relay (127.0.0.1:1984 / :8554).

use std::sync::LazyLock;
use std::time::Duration;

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

fn relay_request(method: &Method, params: &[(&str, &str)]) -> Result<u16, String> {
    let mut url = Url::parse(&format!("http://{RELAY_HOST}:{RELAY_API_PORT}/api/streams"))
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
    if method == Method::PATCH {
        return Err("go2rtc không đăng ký được luồng. Hãy kiểm tra URL RTSP và thử lại.".to_string());
    }
    Err("go2rtc không xóa được luồng.".to_string())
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
