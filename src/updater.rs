//! Self-updater for VietSage Trạm lễ tân (production-only manifest check, SHA-256 staging, and atomic Windows swap).

use std::cmp::Ordering as CmpOrdering;
use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::blocking::Client;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::scanner::local_storage::{atomic_write_bytes, atomic_write_text};
use crate::scanner::receiver_server::{is_port_in_use, LISTEN_PORT};
use crate::scanner::workstation_client::{is_local_dev_host, is_local_dev_mode};

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

const FALLBACK_MANIFEST_URL: &str =
    "https://github.com/dangminhdev0403/app-local-VietSage/releases/latest/download/latest.json";

pub const DEFAULT_UPDATE_MANIFEST_URL: &str = match option_env!("VIETSAGE_UPDATE_MANIFEST_URL") {
    Some(u) if !u.is_empty() => u,
    _ => FALLBACK_MANIFEST_URL,
};

const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_ASSET_BYTES: u64 = 256 * 1024 * 1024;
const GITHUB_RELEASE_CDN_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
];

#[must_use]
pub const fn is_prod_build() -> bool {
    !cfg!(debug_assertions) && !cfg!(feature = "local-dev")
}

#[must_use]
pub fn is_updater_enabled_in_runtime() -> bool {
    is_prod_build() && !is_local_dev_mode()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let core_and_pre = without_v.split('+').next().unwrap_or(without_v);
        let (core, pre_raw) = match core_and_pre.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (core_and_pre, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() != 3 {
            return Err(format!("Phiên bản không hợp lệ: {raw}"));
        }
        let major = parts[0]
            .parse::<u64>()
            .map_err(|_| format!("Phiên bản không hợp lệ: {raw}"))?;
        let minor = parts[1]
            .parse::<u64>()
            .map_err(|_| format!("Phiên bản không hợp lệ: {raw}"))?;
        let patch = parts[2]
            .parse::<u64>()
            .map_err(|_| format!("Phiên bản không hợp lệ: {raw}"))?;

        let pre = match pre_raw {
            Some(p) => {
                if p.is_empty() {
                    return Err(format!("Phiên bản không hợp lệ: {raw}"));
                }
                let segs: Vec<String> = p.split('.').map(str::to_string).collect();
                if segs.iter().any(String::is_empty) {
                    return Err(format!("Phiên bản không hợp lệ: {raw}"));
                }
                segs
            }
            None => Vec::new(),
        };

        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        match (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)) {
            CmpOrdering::Equal => {}
            ord => return ord,
        }
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => CmpOrdering::Equal,
            (true, false) => CmpOrdering::Greater,
            (false, true) => CmpOrdering::Less,
            (false, false) => {
                for (a, b) in self.pre.iter().zip(other.pre.iter()) {
                    let ord = match (a.parse::<u64>(), b.parse::<u64>()) {
                        (Ok(na), Ok(nb)) => na.cmp(&nb),
                        (Ok(_), Err(_)) => CmpOrdering::Less,
                        (Err(_), Ok(_)) => CmpOrdering::Greater,
                        (Err(_), Err(_)) => a.cmp(b),
                    };
                    if ord != CmpOrdering::Equal {
                        return ord;
                    }
                }
                self.pre.len().cmp(&other.pre.len())
            }
        }
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, String> {
    let cur = SemVer::parse(current)?;
    let cand = SemVer::parse(candidate)?;
    Ok(cand > cur)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFile {
    pub path: String,
    pub url: String,
    pub sha256: String,
    #[serde(default)]
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub mandatory: bool,
    #[serde(default)]
    pub min_supported_version: Option<String>,
    pub files: Vec<ManifestFile>,
}

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub enabled: bool,
    pub current_version: String,
    pub manifest_url: String,
    pub install_dir: PathBuf,
    pub exe_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub listen_port: u16,
    pub allow_http_loopback: bool,
}

impl UpdaterConfig {
    pub fn for_production(runtime_dir: PathBuf, listen_port: u16) -> Result<Self, String> {
        let exe_path = env::current_exe()
            .map_err(|e| format!("Không xác định được vị trí ứng dụng: {e}"))?;
        let install_dir = exe_path
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| "Không xác định được thư mục cài đặt ứng dụng.".to_string())?;
        Ok(Self {
            enabled: is_updater_enabled_in_runtime(),
            current_version: APP_VERSION.to_string(),
            manifest_url: DEFAULT_UPDATE_MANIFEST_URL.to_string(),
            install_dir,
            exe_path,
            runtime_dir,
            listen_port,
            allow_http_loopback: false,
        })
    }

    #[must_use]
    pub fn updates_dir(&self) -> PathBuf {
        self.runtime_dir.join("updates")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UpdatePhase {
    DisabledDev,
    Idle,
    Checking,
    UpToDate,
    Downloading,
    ReadyToInstall,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSnapshot {
    pub enabled: bool,
    pub current_version: String,
    pub phase: UpdatePhase,
    pub available_version: Option<String>,
    pub notes: Option<String>,
    pub mandatory: bool,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub error: Option<String>,
    pub last_checked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlannedFile {
    pub relative_path: String,
    pub staged_path: PathBuf,
    pub sha256: String,
    pub skip_if_exists: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdatePlan {
    pub version: String,
    pub install_dir: PathBuf,
    pub exe_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub listen_port: u16,
    pub relaunch_silent: bool,
    pub staging_dir: PathBuf,
    pub files: Vec<PlannedFile>,
}

#[derive(Debug, Clone)]
pub struct PendingUpdateLaunch {
    pub version: String,
    pub updater_exe: PathBuf,
    pub plan_path: PathBuf,
    pub needs_elevation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastUpdateOutcome {
    pub ok: bool,
    pub version: String,
    pub error: Option<String>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_protected_config_path(norm_lower: &str) -> bool {
    if matches!(
        norm_lower,
        "camera_settings.json" | "workstation.json" | "account.json" | "face_devices.json" | ".env"
    ) {
        return true;
    }
    if norm_lower.starts_with(".env.")
        || norm_lower.ends_with(".dpapi")
        || norm_lower.ends_with(".db")
        || norm_lower.ends_with(".sqlite3")
    {
        return true;
    }
    false
}

fn is_preserve_existing_path(norm_lower: &str) -> bool {
    norm_lower == "go2rtc/go2rtc.yaml"
}

pub fn validate_relative_install_path(raw: &str) -> Result<(String, PathBuf, bool), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 240 || trimmed.contains('\0') {
        return Err(format!("Đường dẫn tệp cập nhật không hợp lệ: {raw}"));
    }
    if trimmed.contains('\\') || trimmed.starts_with('/') || trimmed.contains(':') {
        return Err(format!("Đường dẫn tệp cập nhật không hợp lệ: {raw}"));
    }
    let mut parts = Vec::new();
    let mut rel = PathBuf::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("Đường dẫn tệp cập nhật không hợp lệ: {raw}"));
        }
        let p = Path::new(seg);
        let mut comps = p.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(_)), None) => {}
            _ => return Err(format!("Đường dẫn tệp cập nhật không hợp lệ: {raw}")),
        }
        parts.push(seg);
        rel.push(seg);
    }
    let normalized = parts.join("/");
    let lower = normalized.to_ascii_lowercase();
    if is_protected_config_path(&lower) {
        return Err(format!("Không được phép ghi đè tệp cấu hình: {normalized}"));
    }
    let skip_if_exists = is_preserve_existing_path(&lower);
    Ok((normalized, rel, skip_if_exists))
}

fn normalize_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Mã kiểm tra SHA-256 trong bản cập nhật không hợp lệ.".to_string());
    }
    Ok(trimmed)
}

fn allowed_hosts_for_manifest(manifest_url: &str, allow_http_loopback: bool) -> Result<Vec<String>, String> {
    let parsed = Url::parse(manifest_url.trim())
        .map_err(|_| "Địa chỉ kiểm tra cập nhật không hợp lệ.".to_string())?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "Địa chỉ kiểm tra cập nhật không hợp lệ.".to_string())?
        .to_ascii_lowercase();
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Địa chỉ kiểm tra cập nhật không hợp lệ.".to_string());
    }
    let scheme_ok = parsed.scheme() == "https"
        || (allow_http_loopback && parsed.scheme() == "http" && is_local_dev_host(&host));
    if !scheme_ok {
        return Err("Địa chỉ kiểm tra cập nhật phải dùng HTTPS.".to_string());
    }
    let mut hosts = vec![host.clone()];
    if host == "github.com" {
        for cdn in GITHUB_RELEASE_CDN_HOSTS {
            if !hosts.iter().any(|h| h == cdn) {
                hosts.push((*cdn).to_string());
            }
        }
    }
    Ok(hosts)
}

fn is_allowed_host(host: &str, allowed_hosts: &[String]) -> bool {
    if allowed_hosts.iter().any(|h| h == host) {
        return true;
    }
    allowed_hosts.iter().any(|h| h == "github.com") && host.ends_with(".githubusercontent.com")
}

pub fn validate_update_url(
    url_str: &str,
    allowed_hosts: &[String],
    allow_http_loopback: bool,
) -> Result<Url, String> {
    let parsed = Url::parse(url_str.trim())
        .map_err(|_| "Liên kết tải cập nhật không hợp lệ.".to_string())?;
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "Liên kết tải cập nhật không hợp lệ.".to_string())?
        .to_ascii_lowercase();
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Liên kết tải cập nhật không hợp lệ.".to_string());
    }
    let scheme_ok = parsed.scheme() == "https"
        || (allow_http_loopback && parsed.scheme() == "http" && is_local_dev_host(&host));
    if !scheme_ok {
        return Err("Liên kết tải cập nhật phải dùng HTTPS.".to_string());
    }
    if !is_allowed_host(&host, allowed_hosts) {
        return Err(format!("Máy chủ cập nhật không nằm trong danh sách tin cậy: {host}"));
    }
    Ok(parsed)
}

fn build_update_client(
    allowed_hosts: Vec<String>,
    allow_http_loopback: bool,
    timeout: Duration,
) -> Result<Client, String> {
    let policy = Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Quá nhiều chuyển hướng khi tải bản cập nhật.");
        }
        let target = attempt.url();
        let came_from_https = attempt
            .previous()
            .last()
            .is_some_and(|u| u.scheme() == "https");
        if came_from_https && target.scheme() != "https" {
            return attempt.error("Không cho phép hạ cấp kết nối cập nhật xuống HTTP.");
        }
        if let Err(err) = validate_update_url(target.as_str(), &allowed_hosts, allow_http_loopback)
        {
            return attempt.error(err);
        }
        attempt.follow()
    });

    Client::builder()
        .redirect(policy)
        .timeout(timeout)
        .user_agent(format!("VietSage-Station/{APP_VERSION}"))
        .build()
        .map_err(|_| "Không khởi tạo được kết nối tải bản cập nhật.".to_string())
}

pub fn sha256_file(path: &Path) -> io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn fetch_manifest(
    config: &UpdaterConfig,
    allowed_hosts: &[String],
) -> Result<UpdateManifest, String> {
    let url = validate_update_url(&config.manifest_url, allowed_hosts, config.allow_http_loopback)?;
    let client = build_update_client(
        allowed_hosts.to_vec(),
        config.allow_http_loopback,
        Duration::from_secs(15),
    )?;
    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .map_err(|e| format!("Không kiểm tra được bản cập nhật: {e}"))?;
    if !resp.status().is_success() {
        let code = resp.status().as_u16();
        if code == 404 {
            return Err("Hiện chưa có bản phát hành nào trên máy chủ.".to_string());
        }
        return Err(format!("Máy chủ cập nhật phản hồi mã {code}."));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_MANIFEST_BYTES as u64
    {
        return Err("Tệp thông tin cập nhật vượt quá kích thước cho phép.".to_string());
    }
    let bytes = resp
        .bytes()
        .map_err(|e| format!("Lỗi đọc thông tin cập nhật: {e}"))?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err("Tệp thông tin cập nhật vượt quá kích thước cho phép.".to_string());
    }
    serde_json::from_slice::<UpdateManifest>(&bytes)
        .map_err(|_| "Thông tin bản cập nhật không đúng định dạng.".to_string())
}

fn download_verified_file<F>(
    client: &Client,
    url: &Url,
    dest_path: &Path,
    expected_sha256: &str,
    expected_size: u64,
    mut on_chunk: F,
) -> Result<(), String>
where
    F: FnMut(u64),
{
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Không tạo được thư mục tạm cập nhật: {e}"))?;
    }
    let part_path = dest_path.with_extension("part");
    let _ = fs::remove_file(&part_path);

    let mut resp = client
        .get(url.clone())
        .send()
        .map_err(|e| format!("Không tải được tệp cập nhật: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Không tải được tệp cập nhật (mã {}).",
            resp.status().as_u16()
        ));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_ASSET_BYTES
    {
        return Err("Tệp cập nhật vượt quá giới hạn dung lượng cho phép.".to_string());
    }

    let download_res = (|| -> Result<u64, String> {
        let mut out = File::create(&part_path)
            .map_err(|e| format!("Không ghi được tệp tạm cập nhật: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0_u8; 64 * 1024];
        let mut total = 0_u64;
        loop {
            let n = resp
                .read(&mut buf)
                .map_err(|e| format!("Lỗi tải dữ liệu cập nhật: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_ASSET_BYTES {
                return Err("Tệp cập nhật vượt quá giới hạn dung lượng cho phép.".to_string());
            }
            out.write_all(&buf[..n])
                .map_err(|e| format!("Lỗi ghi dữ liệu cập nhật: {e}"))?;
            hasher.update(&buf[..n]);
            on_chunk(n as u64);
        }
        out.flush()
            .map_err(|e| format!("Lỗi đồng bộ dữ liệu cập nhật: {e}"))?;
        let _ = out.sync_all();

        if expected_size > 0 && total != expected_size {
            return Err("Kích thước tệp cập nhật tải về không khớp.".to_string());
        }
        let actual_sha = hex::encode(hasher.finalize());
        if actual_sha != expected_sha256 {
            return Err("Mã kiểm tra SHA-256 của tệp cập nhật không khớp.".to_string());
        }
        Ok(total)
    })();

    if let Err(err) = download_res {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    if dest_path.exists() {
        let _ = fs::remove_file(dest_path);
    }
    fs::rename(&part_path, dest_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        format!("Không hoàn tất lưu tệp cập nhật tạm: {e}")
    })?;
    Ok(())
}

fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".vietsage-update-probe-{}.tmp", std::process::id()));
    match File::create(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn check_and_stage_update<F>(
    config: &UpdaterConfig,
    mut on_progress: F,
) -> Result<Option<(UpdateManifest, PathBuf, PathBuf)>, String>
where
    F: FnMut(&str, u64, u64),
{
    if !config.enabled {
        return Err("Tự động cập nhật chỉ bật ở bản phát hành Production.".to_string());
    }
    let allowed_hosts = allowed_hosts_for_manifest(&config.manifest_url, config.allow_http_loopback)?;
    let manifest = fetch_manifest(config, &allowed_hosts)?;

    let current_ver = SemVer::parse(&config.current_version)?;
    let next_ver = SemVer::parse(&manifest.version)?;
    if let Some(ref min_ver_raw) = manifest.min_supported_version {
        let min_ver = SemVer::parse(min_ver_raw)?;
        if current_ver < min_ver {
            return Err(format!(
                "Phiên bản hiện tại (v{}) quá cũ để tự nâng cấp lên v{}. Vui lòng tải bản cài đặt mới.",
                config.current_version, manifest.version
            ));
        }
    }
    if next_ver <= current_ver {
        return Ok(None);
    }
    if manifest.files.is_empty() {
        return Err("Danh sách tệp trong bản cập nhật đang trống.".to_string());
    }

    let mut validated_files = Vec::with_capacity(manifest.files.len());
    let mut seen_paths = HashSet::new();
    for f in &manifest.files {
        let (norm_path, rel_path, skip_if_exists) = validate_relative_install_path(&f.path)?;
        if !seen_paths.insert(norm_path.to_ascii_lowercase()) {
            return Err(format!("Trùng đường dẫn trong manifest cập nhật: {norm_path}"));
        }
        let sha = normalize_sha256(&f.sha256)?;
        let url = validate_update_url(&f.url, &allowed_hosts, config.allow_http_loopback)?;
        validated_files.push((norm_path, rel_path, skip_if_exists, sha, url, f.size));
    }

    let updates_dir = config.updates_dir();
    let staging_dir = updates_dir.join("staging").join(&manifest.version);
    let staging_files_dir = staging_dir.join("files");
    fs::create_dir_all(&staging_files_dir)
        .map_err(|e| format!("Không tạo được thư mục cập nhật: {e}"))?;

    struct DownloadCandidate {
        norm_path: String,
        skip_if_exists: bool,
        sha: String,
        url: Url,
        size: u64,
        staged_path: PathBuf,
        already_staged: bool,
    }

    let mut candidates = Vec::new();
    let mut total_download_bytes = 0_u64;
    for (norm_path, rel_path, skip_if_exists, sha, url, size) in validated_files {
        let live_target = config.install_dir.join(&rel_path);
        if skip_if_exists && live_target.is_file() {
            continue;
        }
        if live_target.is_file()
            && let Ok((local_sha, local_size)) = sha256_file(&live_target)
            && local_sha == sha
            && (size == 0 || local_size == size)
        {
            continue;
        }

        let staged_path = staging_files_dir.join(&rel_path);
        let already_staged = staged_path.is_file()
            && sha256_file(&staged_path)
                .is_ok_and(|(s, sz)| s == sha && (size == 0 || sz == size));
        if !already_staged {
            total_download_bytes = total_download_bytes.saturating_add(size);
        }
        candidates.push(DownloadCandidate {
            norm_path,
            skip_if_exists,
            sha,
            url,
            size,
            staged_path,
            already_staged,
        });
    }

    on_progress(&manifest.version, 0, total_download_bytes);
    let client = build_update_client(
        allowed_hosts,
        config.allow_http_loopback,
        Duration::from_secs(120),
    )?;
    let mut downloaded_so_far = 0_u64;
    let mut planned_files = Vec::with_capacity(candidates.len());

    for cand in candidates {
        if !cand.already_staged {
            let ver = manifest.version.clone();
            download_verified_file(
                &client,
                &cand.url,
                &cand.staged_path,
                &cand.sha,
                cand.size,
                |chunk| {
                    downloaded_so_far = downloaded_so_far.saturating_add(chunk);
                    on_progress(&ver, downloaded_so_far, total_download_bytes);
                },
            )?;
        }
        planned_files.push(PlannedFile {
            relative_path: cand.norm_path,
            staged_path: cand.staged_path,
            sha256: cand.sha,
            skip_if_exists: cand.skip_if_exists,
        });
    }

    let plan = UpdatePlan {
        version: manifest.version.clone(),
        install_dir: config.install_dir.clone(),
        exe_path: config.exe_path.clone(),
        runtime_dir: config.runtime_dir.clone(),
        listen_port: config.listen_port,
        relaunch_silent: false,
        staging_dir: staging_dir.clone(),
        files: planned_files,
    };
    let plan_path = staging_dir.join("plan.json");
    let plan_bytes = serde_json::to_vec_pretty(&plan)
        .map_err(|e| format!("Không tạo được kế hoạch cập nhật: {e}"))?;
    atomic_write_bytes(&plan_path, &plan_bytes)
        .map_err(|e| format!("Không lưu được kế hoạch cập nhật: {e}"))?;

    let helper_src = plan
        .files
        .iter()
        .find(|f| {
            config
                .exe_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|exe_name| f.relative_path.eq_ignore_ascii_case(exe_name))
        })
        .map_or_else(|| config.exe_path.clone(), |f| f.staged_path.clone());

    let updater_exe = updates_dir.join("vietsage-updater.exe");
    fs::create_dir_all(&updates_dir)
        .map_err(|e| format!("Không tạo được thư mục updater: {e}"))?;
    fs::copy(&helper_src, &updater_exe)
        .map_err(|e| format!("Không chuẩn bị được trình cài đặt cập nhật: {e}"))?;

    Ok(Some((manifest, plan_path, updater_exe)))
}

struct InternalUpdateState {
    snapshot: UpdateSnapshot,
    staged_plan_path: Option<PathBuf>,
    staged_updater_exe: Option<PathBuf>,
}

pub struct UpdateManager {
    config: UpdaterConfig,
    in_flight: AtomicBool,
    state: Mutex<InternalUpdateState>,
}

impl UpdateManager {
    #[must_use]
    pub fn new(config: UpdaterConfig) -> Arc<Self> {
        let phase = if config.enabled {
            UpdatePhase::Idle
        } else {
            UpdatePhase::DisabledDev
        };
        let snapshot = UpdateSnapshot {
            enabled: config.enabled,
            current_version: config.current_version.clone(),
            phase,
            available_version: None,
            notes: None,
            mandatory: false,
            downloaded_bytes: 0,
            total_bytes: 0,
            error: None,
            last_checked_at: None,
        };
        Arc::new(Self {
            config,
            in_flight: AtomicBool::new(false),
            state: Mutex::new(InternalUpdateState {
                snapshot,
                staged_plan_path: None,
                staged_updater_exe: None,
            }),
        })
    }

    #[must_use]
    pub fn config(&self) -> &UpdaterConfig {
        &self.config
    }

    #[must_use]
    pub fn snapshot(&self) -> UpdateSnapshot {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot
            .clone()
    }

    pub fn startup_housekeeping(&self) -> Option<LastUpdateOutcome> {
        let updates_dir = self.config.updates_dir();
        let result_path = updates_dir.join("last_result.json");
        let outcome = if result_path.is_file() {
            let parsed = fs::read(&result_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<LastUpdateOutcome>(&b).ok());
            let _ = fs::remove_file(&result_path);
            parsed
        } else {
            None
        };
        let helper = updates_dir.join("vietsage-updater.exe");
        if helper.is_file() {
            let _ = fs::remove_file(&helper);
        }
        let staging_root = updates_dir.join("staging");
        if staging_root.is_dir()
            && let Ok(entries) = fs::read_dir(&staging_root)
        {
            let cur = SemVer::parse(&self.config.current_version).ok();
            for entry in entries.flatten() {
                let p = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let remove_it = match (&cur, SemVer::parse(&name_str)) {
                    (Some(c), Ok(v)) => &v <= c,
                    _ => false,
                };
                if remove_it {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
        outcome
    }

    pub fn check_and_prepare(&self, manual: bool) -> Result<UpdateSnapshot, String> {
        if !self.config.enabled {
            return Err("Chế độ LOCAL DEV không kiểm tra hay đẩy cập nhật Production.".to_string());
        }
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(self.snapshot());
        }

        struct ResetFlag<'a>(&'a AtomicBool);
        impl Drop for ResetFlag<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = ResetFlag(&self.in_flight);

        {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.snapshot.phase = UpdatePhase::Checking;
            st.snapshot.error = None;
        }

        let res = check_and_stage_update(&self.config, |version, done, total| {
            if let Ok(mut st) = self.state.lock() {
                st.snapshot.phase = UpdatePhase::Downloading;
                st.snapshot.available_version = Some(version.to_string());
                st.snapshot.downloaded_bytes = done;
                st.snapshot.total_bytes = total;
            }
        });

        let mut st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.snapshot.last_checked_at = Some(now_unix_secs());

        match res {
            Ok(Some((manifest, plan_path, updater_exe))) => {
                st.snapshot.phase = UpdatePhase::ReadyToInstall;
                st.snapshot.available_version = Some(manifest.version);
                st.snapshot.notes = manifest.notes;
                st.snapshot.mandatory = manifest.mandatory;
                st.snapshot.error = None;
                st.staged_plan_path = Some(plan_path);
                st.staged_updater_exe = Some(updater_exe);
                Ok(st.snapshot.clone())
            }
            Ok(None) => {
                st.snapshot.phase = UpdatePhase::UpToDate;
                st.snapshot.available_version = None;
                st.snapshot.notes = None;
                st.snapshot.mandatory = false;
                st.snapshot.downloaded_bytes = 0;
                st.snapshot.total_bytes = 0;
                st.snapshot.error = None;
                st.staged_plan_path = None;
                st.staged_updater_exe = None;
                Ok(st.snapshot.clone())
            }
            Err(err) => {
                if manual {
                    st.snapshot.phase = UpdatePhase::Error;
                    st.snapshot.error = Some(err.clone());
                } else {
                    st.snapshot.phase = UpdatePhase::Idle;
                    st.snapshot.error = None;
                }
                Err(err)
            }
        }
    }

    pub fn prepare_apply(&self, relaunch_silent: bool) -> Result<PendingUpdateLaunch, String> {
        if !self.config.enabled {
            return Err("Chế độ LOCAL DEV không áp dụng cập nhật.".to_string());
        }
        let st = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.snapshot.phase != UpdatePhase::ReadyToInstall {
            return Err("Chưa có bản cập nhật nào sẵn sàng để cài đặt.".to_string());
        }
        let Some(ref plan_path) = st.staged_plan_path else {
            return Err("Không tìm thấy kế hoạch cập nhật.".to_string());
        };
        let Some(ref updater_exe) = st.staged_updater_exe else {
            return Err("Không tìm thấy trình cập nhật tạm.".to_string());
        };
        if !plan_path.is_file() || !updater_exe.is_file() {
            return Err("Gói cập nhật tạm không còn đầy đủ. Vui lòng kiểm tra lại.".to_string());
        }
        let raw_plan = fs::read(plan_path)
            .map_err(|e| format!("Không đọc được kế hoạch cập nhật: {e}"))?;
        let mut plan: UpdatePlan = serde_json::from_slice(&raw_plan)
            .map_err(|_| "Kế hoạch cập nhật không hợp lệ.".to_string())?;
        plan.relaunch_silent = relaunch_silent;
        let updated_bytes = serde_json::to_vec_pretty(&plan)
            .map_err(|e| format!("Không ghi được kế hoạch cập nhật: {e}"))?;
        atomic_write_bytes(plan_path, &updated_bytes)
            .map_err(|e| format!("Không lưu được kế hoạch cập nhật: {e}"))?;

        let needs_elevation = !is_dir_writable(&plan.install_dir);
        Ok(PendingUpdateLaunch {
            version: plan.version,
            updater_exe: updater_exe.clone(),
            plan_path: plan_path.clone(),
            needs_elevation,
        })
    }
}

pub fn spawn_updater_helper(launch: &PendingUpdateLaunch, parent_pid: u32) -> Result<(), String> {
    if launch.needs_elevation {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let mut cmd = Command::new("powershell");
            cmd.args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Start-Process -FilePath $env:VS_UPDATER_EXE -ArgumentList @('--apply-update','--pid',$env:VS_UPDATER_PID,'--plan',$env:VS_UPDATER_PLAN) -Verb RunAs -WindowStyle Hidden",
            ])
            .env("VS_UPDATER_EXE", &launch.updater_exe)
            .env("VS_UPDATER_PID", parent_pid.to_string())
            .env("VS_UPDATER_PLAN", &launch.plan_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000);
            cmd.spawn()
                .map_err(|e| format!("Không thể mở trình cập nhật với quyền quản trị: {e}"))?;
            return Ok(());
        }
    }

    let mut cmd = Command::new(&launch.updater_exe);
    cmd.args(["--apply-update", "--pid"])
        .arg(parent_pid.to_string())
        .arg("--plan")
        .arg(&launch.plan_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    cmd.spawn()
        .map_err(|e| format!("Không khởi chạy được trình cập nhật: {e}"))?;
    Ok(())
}

#[cfg(windows)]
fn wait_for_pid_exit(pid: u32, timeout: Duration) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if pid == 0 {
        return;
    }
    // SAFETY: `OpenProcess` with `PROCESS_SYNCHRONIZE` requests only wait permission for `pid`;
    // handle validity is checked for non-null and closed unconditionally before returning.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return;
    }
    let ms = timeout.as_millis().min(u128::from(u32::MAX)) as u32;
    // SAFETY: `handle` is a valid synchronization handle obtained from `OpenProcess`.
    unsafe {
        WaitForSingleObject(handle, ms);
        CloseHandle(handle);
    }
}

#[cfg(not(windows))]
fn wait_for_pid_exit(_pid: u32, _timeout: Duration) {}

fn copy_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut last_err = None;
    for attempt in 0..20 {
        match fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                if attempt < 19 {
                    thread::sleep(Duration::from_millis(250));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("Không thể sao chép tệp cập nhật")))
}

pub fn apply_update_plan(plan: &UpdatePlan) -> Result<(), String> {
    let backup_dir = plan.staging_dir.join("backup");
    let mut backed_up: Vec<(PathBuf, PathBuf, bool)> = Vec::new();

    let apply_res: Result<(), String> = (|| {
        for item in &plan.files {
            let (norm, rel_path, skip_if_exists) =
                validate_relative_install_path(&item.relative_path)?;
            let expected_sha = normalize_sha256(&item.sha256)?;
            if !item.staged_path.is_file() {
                return Err(format!("Thiếu tệp cập nhật tạm cho {norm}."));
            }
            let (staged_sha, _) = sha256_file(&item.staged_path)
                .map_err(|e| format!("Không kiểm tra được tệp tạm {norm}: {e}"))?;
            if staged_sha != expected_sha {
                return Err(format!("Mã SHA-256 tệp tạm không khớp cho {norm}."));
            }

            let target = plan.install_dir.join(&rel_path);
            if skip_if_exists && target.is_file() {
                continue;
            }
            let backup_file = backup_dir.join(&rel_path);
            let existed = target.is_file();
            if existed {
                if let Some(parent) = backup_file.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("Không tạo được bản sao lưu cho {norm}: {e}"))?;
                }
                fs::copy(&target, &backup_file)
                    .map_err(|e| format!("Không sao lưu được {norm}: {e}"))?;
            }
            backed_up.push((target.clone(), backup_file, existed));

            copy_with_retry(&item.staged_path, &target)
                .map_err(|e| format!("Không ghi đè được {norm}: {e}"))?;

            let (applied_sha, _) = sha256_file(&target)
                .map_err(|e| format!("Không xác minh được tệp sau cập nhật {norm}: {e}"))?;
            if applied_sha != expected_sha {
                return Err(format!("Tệp sau cập nhật bị sai lệch SHA-256: {norm}."));
            }
        }
        Ok(())
    })();

    if let Err(err) = apply_res {
        for (target, backup_file, existed) in backed_up.into_iter().rev() {
            if existed {
                let _ = copy_with_retry(&backup_file, &target);
            } else {
                let _ = fs::remove_file(&target);
            }
        }
        return Err(err);
    }

    let _ = fs::remove_dir_all(&plan.staging_dir);
    Ok(())
}

fn write_last_outcome(runtime_dir: &Path, outcome: &LastUpdateOutcome) {
    let result_path = runtime_dir.join("updates").join("last_result.json");
    if let Ok(bytes) = serde_json::to_vec_pretty(outcome) {
        let _ = atomic_write_bytes(&result_path, &bytes);
    }
}

fn relaunch_application(plan: &UpdatePlan) {
    let mut cmd = Command::new(&plan.exe_path);
    if plan.relaunch_silent {
        cmd.arg("--silent");
    }
    if let Some(dir) = plan.exe_path.parent() {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn();
}

pub fn run_apply_update_cli(args: &[String]) -> i32 {
    let mut pid: u32 = 0;
    let mut plan_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pid" if i + 1 < args.len() => {
                pid = args[i + 1].parse::<u32>().unwrap_or(0);
                i += 2;
            }
            "--plan" if i + 1 < args.len() => {
                plan_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }

    let Some(plan_file) = plan_path else {
        return 2;
    };
    let Ok(raw) = fs::read(&plan_file) else {
        return 2;
    };
    let Ok(plan) = serde_json::from_slice::<UpdatePlan>(&raw) else {
        return 2;
    };

    wait_for_pid_exit(pid, Duration::from_secs(15));
    let port = if plan.listen_port >= 1024 {
        plan.listen_port
    } else {
        LISTEN_PORT
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && is_port_in_use(port) {
        thread::sleep(Duration::from_millis(100));
    }

    let outcome = match apply_update_plan(&plan) {
        Ok(()) => LastUpdateOutcome {
            ok: true,
            version: plan.version.clone(),
            error: None,
        },
        Err(err) => LastUpdateOutcome {
            ok: false,
            version: plan.version.clone(),
            error: Some(err),
        },
    };
    write_last_outcome(&plan.runtime_dir, &outcome);
    relaunch_application(&plan);
    if outcome.ok {
        0
    } else {
        1
    }
}

/// Write an empty helper wrapper if unused text write helper is needed in tests.
pub fn write_manifest_file(path: &Path, manifest: &UpdateManifest) -> Result<(), String> {
    let text = serde_json::to_string_pretty(manifest).map_err(|e| e.to_string())?;
    atomic_write_text(path, &text).map_err(|e| e.to_string())
}
