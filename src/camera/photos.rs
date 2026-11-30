//! Local camera count event photos management, desktop storage, retention, and indexing.

use std::collections::HashMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, FixedOffset, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::scanner::local_storage::atomic_write_bytes;

pub const PHOTO_RETENTION_DAYS: i64 = 30;
pub const MAX_PHOTO_JOBS: usize = 64;
const MAX_JPEG_BYTES: u64 = 8 * 1024 * 1024;
const CLEANUP_INTERVAL: StdDuration = StdDuration::from_secs(15 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoContextRoom {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhotoContext {
    pub camera_code: String,
    pub camera_name: String,
    #[serde(default)]
    pub room: Option<PhotoContextRoom>,
    pub expires_at: String,
    #[serde(default)]
    pub local_date: Option<String>,
    #[serde(default)]
    pub recorded_today: bool,
}

/// Format an instant as `YYYY-MM-DD` in Vietnam time (UTC+7), matching hotel daily boundaries.
#[must_use]
pub fn hotel_local_date(dt: DateTime<Utc>) -> String {
    match FixedOffset::east_opt(7 * 3600) {
        Some(tz) => dt.with_timezone(&tz).format("%Y-%m-%d").to_string(),
        None => dt.format("%Y-%m-%d").to_string(),
    }
}

/// Build the canonical daily deduplication scope key (`room:<id>` or `camera:<id>`).
#[must_use]
pub fn daily_scope_key(room_id: Option<&str>, camera_id: &str) -> String {
    match room_id.map(str::trim).filter(|id| !id.is_empty()) {
        Some(id) => format!("room:{id}"),
        None => format!("camera:{camera_id}"),
    }
}

impl PhotoContext {
    #[must_use]
    pub fn is_valid_at(&self, now: DateTime<Utc>) -> bool {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|dt| dt.with_timezone(&Utc) > now)
            .unwrap_or(false)
    }
}

pub struct PhotoContextStore {
    inner: Mutex<PhotoContextStoreInner>,
}

#[derive(Default)]
struct PhotoContextStoreInner {
    hotel_id: String,
    workstation_id: String,
    contexts: HashMap<String, PhotoContext>,
}

impl Default for PhotoContextStore {
    fn default() -> Self {
        Self::new()
    }
}

impl PhotoContextStore {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(PhotoContextStoreInner::default()),
        }
    }

    pub fn update(&self, hotel_id: &str, workstation_id: &str, contexts: Vec<PhotoContext>) {
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.hotel_id = hotel_id.to_string();
        guard.workstation_id = workstation_id.to_string();
        guard.contexts.clear();
        for ctx in contexts {
            guard.contexts.insert(ctx.camera_code.clone(), ctx);
        }
    }

    #[must_use]
    pub fn get_confirmed_context(
        &self,
        hotel_id: &str,
        workstation_id: &str,
        camera_code: &str,
        now: DateTime<Utc>,
    ) -> Option<PhotoContext> {
        let guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.hotel_id != hotel_id || guard.workstation_id != workstation_id {
            return None;
        }
        guard.contexts.get(camera_code).filter(|c| c.is_valid_at(now)).cloned()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.hotel_id.clear();
        guard.workstation_id.clear();
        guard.contexts.clear();
    }
}

/// Normalize Vietnamese string to ASCII lowercase slug, handle separators and Windows reserved names.
#[must_use]
pub fn slugify(name: &str, scope_id: Option<&str>) -> String {
    let mut normalized = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            'a' | 'A' | 'á' | 'Á' | 'à' | 'À' | 'ả' | 'Ả' | 'ã' | 'Ã' | 'ạ' | 'Ạ'
            | 'ă' | 'Ă' | 'ắ' | 'Ắ' | 'ằ' | 'Ằ' | 'ẳ' | 'Ẳ' | 'ẵ' | 'Ẵ' | 'ặ' | 'Ặ'
            | 'â' | 'Â' | 'ấ' | 'Ấ' | 'ầ' | 'Ầ' | 'ẩ' | 'Ẩ' | 'ẫ' | 'Ẫ' | 'ậ' | 'Ậ' => {
                normalized.push('a');
            }
            'e' | 'E' | 'é' | 'É' | 'è' | 'È' | 'ẻ' | 'Ẻ' | 'ẽ' | 'Ẽ' | 'ẹ' | 'Ẹ'
            | 'ê' | 'Ê' | 'ế' | 'Ế' | 'ề' | 'Ề' | 'ể' | 'Ể' | 'ễ' | 'Ễ' | 'ệ' | 'Ệ' => {
                normalized.push('e');
            }
            'i' | 'I' | 'í' | 'Í' | 'ì' | 'Ì' | 'ỉ' | 'Ỉ' | 'ĩ' | 'Ĩ' | 'ị' | 'Ị' => {
                normalized.push('i');
            }
            'o' | 'O' | 'ó' | 'Ó' | 'ò' | 'Ò' | 'ỏ' | 'Ỏ' | 'õ' | 'Õ' | 'ọ' | 'Ọ'
            | 'ô' | 'Ô' | 'ố' | 'Ố' | 'ồ' | 'Ồ' | 'ổ' | 'Ổ' | 'ỗ' | 'Ỗ' | 'ộ' | 'Ộ'
            | 'ơ' | 'Ơ' | 'ớ' | 'Ớ' | 'ờ' | 'Ờ' | 'ở' | 'Ở' | 'ỡ' | 'Ỡ' | 'ợ' | 'Ợ' => {
                normalized.push('o');
            }
            'u' | 'U' | 'ú' | 'Ú' | 'ù' | 'Ù' | 'ủ' | 'Ủ' | 'ũ' | 'Ũ' | 'ụ' | 'Ụ'
            | 'ư' | 'Ư' | 'ứ' | 'Ứ' | 'ừ' | 'Ừ' | 'ử' | 'Ử' | 'ữ' | 'Ữ' | 'ự' | 'Ự' => {
                normalized.push('u');
            }
            'y' | 'Y' | 'ý' | 'Ý' | 'ỳ' | 'Ỳ' | 'ỷ' | 'Ỷ' | 'ỹ' | 'Ỹ' | 'ỵ' | 'Ỵ' => {
                normalized.push('y');
            }
            'd' | 'D' | 'đ' | 'Đ' => {
                normalized.push('d');
            }
            c if c.is_ascii_alphanumeric() => {
                normalized.push(c.to_ascii_lowercase());
            }
            '\u{0300}'..='\u{036f}' => {}
            _ => {
                normalized.push('-');
            }
        }
    }

    // Collapse multiple consecutive hyphens into a single hyphen
    let mut clean = String::with_capacity(normalized.len());
    let mut last_dash = true; // trims leading hyphens
    for c in normalized.chars() {
        if c == '-' {
            if !last_dash {
                clean.push('-');
                last_dash = true;
            }
        } else {
            clean.push(c);
            last_dash = false;
        }
    }
    clean.truncate(64);
    if clean.ends_with('-') {
        clean.pop();
    }

    if clean.is_empty() {
        clean.push_str("unnamed");
    }

    // Check Windows reserved device names
    let reserved = [
        "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7",
        "com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    ];
    if reserved.contains(&clean.as_str()) {
        clean = format!("vs-{clean}");
    }

    if let Some(scope) = scope_id {
        if !scope.is_empty() {
            let mut hasher = Sha256::new();
            hasher.update(scope.as_bytes());
            let hash = hex::encode(hasher.finalize());
            let short = &hash[..6];
            clean = format!("{clean}-{short}");
        }
    }

    clean
}

/// Resolve the local photos storage root, avoiding cloud sync roots (OneDrive, etc.).
#[must_use]
pub fn resolve_photos_root() -> PathBuf {
    if let Some(custom) = std::env::var_os("VIETSAGE_PHOTOS_ROOT").map(PathBuf::from)
        && safe_photo_path(&custom)
    {
        return custom;
    }

    let fallback = std::env::var_os("LOCALAPPDATA")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("VietSage")
        .join("images");

    #[cfg(windows)]
    if let Some(desktop) = windows_desktop() {
        let desktop_images = desktop.join("VietSage").join("images");
        if safe_photo_path(&desktop_images) {
            return desktop_images;
        }
        if safe_photo_path(&fallback) {
            offer_desktop_shortcut(&desktop, &fallback);
        }
    }

    fallback
}

#[cfg(windows)]
fn windows_powershell() -> std::process::Command {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut command = Command::new("powershell");
    command.args(["-NoProfile", "-NonInteractive", "-Command"]);
    command.stdin(Stdio::null()).stderr(Stdio::null());
    command.creation_flags(0x0800_0000);
    command
}

#[cfg(windows)]
fn windows_desktop() -> Option<PathBuf> {
    let output = windows_powershell()
        .arg("[Console]::OutputEncoding=[Text.Encoding]::UTF8; [Console]::Write([Environment]::GetFolderPath('DesktopDirectory'))")
        .output()
        .ok()?;
    let path = PathBuf::from(std::str::from_utf8(&output.stdout).ok()?.trim());
    (output.status.success() && path.is_absolute()).then_some(path)
}

#[cfg(windows)]
fn offer_desktop_shortcut(desktop: &Path, target: &Path) {
    let link = desktop.join("VietSage.lnk");
    if desktop.join("VietSage").exists() || fs::symlink_metadata(&link).is_ok() {
        return;
    }
    let _ = windows_powershell()
        .arg("$shell = New-Object -ComObject WScript.Shell; $link = $shell.CreateShortcut($env:VIETSAGE_PHOTO_SHORTCUT); $link.TargetPath = $env:VIETSAGE_PHOTO_TARGET; $link.Save()")
        .env("VIETSAGE_PHOTO_SHORTCUT", link)
        .env("VIETSAGE_PHOTO_TARGET", target.parent().unwrap_or(target))
        .stdout(std::process::Stdio::null())
        .status();
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn safe_photo_path(path: &Path) -> bool {
    if !path.is_absolute()
        || path.components().any(|component| match component {
            Component::ParentDir => true,
            Component::Normal(name) => {
                let name = name.to_string_lossy().to_ascii_lowercase();
                name.starts_with("onedrive")
                    || matches!(name.as_str(), "dropbox" | "google drive" | "icloud drive")
            }
            _ => false,
        })
    {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::path::Prefix;
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
        if !matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))) {
            return false;
        }
        let Some(volume) = path.ancestors().last() else {
            return false;
        };
        let drive: Vec<u16> = volume.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: drive is a live, NUL-terminated Windows volume path.
        let drive_type = unsafe { GetDriveTypeW(drive.as_ptr()) };
        if drive_type != 3 {
            return false;
        }
        let candidate = path.to_string_lossy().to_ascii_lowercase();
        for variable in ["OneDrive", "OneDriveCommercial", "OneDriveConsumer"] {
            if let Some(sync_root) = std::env::var_os(variable) {
                let root = sync_root.to_string_lossy().to_ascii_lowercase();
                if !root.is_empty() && Path::new(&candidate).starts_with(Path::new(&root)) {
                    return false;
                }
            }
        }
    }
    path.ancestors().all(|part| match fs::symlink_metadata(part) {
        Ok(meta) => !is_reparse_point(&meta),
        Err(err) => err.kind() == ErrorKind::NotFound,
    })
}

pub struct PhotoStore {
    pub root: PathBuf,
    conn: Mutex<Connection>,
}

impl PhotoStore {
    pub fn new(root: impl AsRef<Path>, db_path: impl AsRef<Path>) -> Result<Self, String> {
        let root_buf = root.as_ref().to_path_buf();
        let db_buf = db_path.as_ref().to_path_buf();
        if let Some(parent) = db_buf.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let conn = Connection::open(&db_buf)
            .map_err(|e| format!("Không mở được SQLite photo store: {e}"))?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS managed_camera_photos (
                event_id TEXT PRIMARY KEY,
                hotel_id TEXT NOT NULL,
                camera_id TEXT NOT NULL,
                file_path TEXT NOT NULL,
                captured_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_restored INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_managed_photos_hotel_event
            ON managed_camera_photos (hotel_id, event_id);
            CREATE INDEX IF NOT EXISTS idx_managed_photos_expiry
            ON managed_camera_photos (expires_at);
            CREATE TABLE IF NOT EXISTS managed_photo_directories (
                slug TEXT PRIMARY KEY,
                scope TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("Không khởi tạo được bảng managed_camera_photos: {e}"))?;

        Ok(Self {
            root: root_buf,
            conn: Mutex::new(conn),
        })
    }

    /// Save confirmed count RGB frame as JPEG in Desktop folder structure.
    #[allow(clippy::too_many_arguments)]
    pub fn save_count_photo(
        &self,
        event_id: &str,
        hotel_id: &str,
        camera_id: &str,
        room: Option<(&str, &str)>,
        camera_name: &str,
        captured_at: DateTime<Utc>,
        rgb_bytes: &[u8],
        width: u32,
        height: u32,
    ) -> Result<PathBuf, String> {
        if !valid_event_key(event_id) {
            return Err("Mã sự kiện ảnh không hợp lệ".to_string());
        }
        let (label, scope) = match room {
            Some((id, name)) => (name, format!("{hotel_id}/room/{id}")),
            None => (camera_name, format!("{hotel_id}/camera/{camera_id}")),
        };
        let camera_slug = slugify(camera_name, None);

        // Hotel-local time UTC+7
        let tz = match FixedOffset::east_opt(7 * 3600) {
            Some(t) => t,
            None => match FixedOffset::east_opt(0) {
                Some(t0) => t0,
                None => return Err("Invalid timezone offset".to_string()),
            },
        };
        let local_dt = captured_at.with_timezone(&tz);
        let date_folder = local_dt.format("%Y-%m-%d").to_string();
        let time_prefix = local_dt.format("%H-%M-%S").to_string();

        let filename = format!("{time_prefix}-{camera_slug}-{event_id}.jpg");
        // Encode to JPEG in memory
        let mut jpeg_bytes = Vec::new();
        let mut encoder =
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg_bytes, 85);
        encoder
            .encode(rgb_bytes, width, height, image::ExtendedColorType::Rgb8)
            .map_err(|e| format!("Không mã hóa được hình ảnh JPEG: {e}"))?;

        let expires_at = captured_at + Duration::days(PHOTO_RETENTION_DAYS);
        let captured_str = captured_at.to_rfc3339_opts(SecondsFormat::Micros, true);
        let expires_str = expires_at.to_rfc3339_opts(SecondsFormat::Micros, true);

        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let folder = claim_photo_directory(&conn, label, &scope)?;
        let file_path = self.root.join(folder).join(date_folder).join(filename);
        if !safe_photo_path(&file_path) {
            return Err("Thư mục ảnh không nằm trên ổ cục bộ an toàn".to_string());
        }
        let path_str = file_path.to_string_lossy();
        if let Some(existing) = conn.query_row(
            "SELECT file_path FROM managed_camera_photos WHERE event_id = ?1 AND hotel_id = ?2",
            params![event_id, hotel_id],
            |row| row.get::<_, String>(0),
        ).optional().map_err(|e| e.to_string())? {
            let existing = PathBuf::from(existing);
            if self.is_safe_managed_file(&existing) {
                return Ok(existing);
            }
        }

        // Register before writing so a crash cannot leave an untracked photo.
        conn.execute(
            "INSERT INTO managed_camera_photos (
                event_id, hotel_id, camera_id, file_path, captured_at, expires_at, is_restored
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)
            ON CONFLICT (event_id) DO UPDATE SET
                file_path = excluded.file_path,
                expires_at = excluded.expires_at
            WHERE managed_camera_photos.hotel_id = excluded.hotel_id",
            params![event_id, hotel_id, camera_id, path_str, captured_str, expires_str],
        )
        .map_err(|e| format!("Không lưu bản ghi ảnh vào cơ sở dữ liệu: {e}"))
        .and_then(|changed| {
            if changed == 0 {
                return Err("Mã sự kiện ảnh thuộc khách sạn khác".to_string());
            }
            atomic_write_bytes(&file_path, &jpeg_bytes)
                .map_err(|e| format!("Không ghi được tệp ảnh: {e}"))
        })?;

        Ok(file_path)
    }

    /// Resolve and read local photo bytes by event_id for the authorized hotel.
    /// Safely indexes restored files from `khoi-phuc` if active file is missing.
    pub fn resolve_photo(&self, hotel_id: &str, event_id: &str) -> Result<Option<Vec<u8>>, String> {
        if !valid_event_key(event_id) {
            return Ok(None);
        }
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let now = Utc::now();
        let record: Option<(String, String, String)> = conn
            .query_row(
                "SELECT file_path, hotel_id, expires_at FROM managed_camera_photos WHERE event_id = ?1",
                params![event_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("Lỗi truy vấn ảnh: {e}"))?;

        if let Some((path, owner, expires)) = record {
            let expired = DateTime::parse_from_rfc3339(&expires)
                .map_or(true, |dt| dt.with_timezone(&Utc) <= now);
            if owner != hotel_id || expired {
                return Ok(None);
            }
            let path = PathBuf::from(path);
            if let Some(bytes) = self.read_photo(&path) {
                return Ok(Some(bytes));
            }
        }

        let Some((path, bytes)) = self.find_in_khoi_phuc(event_id) else {
            return Ok(None);
        };
        let expires = now + Duration::days(PHOTO_RETENTION_DAYS);
        let now_str = now.to_rfc3339_opts(SecondsFormat::Micros, true);
        let expires_str = expires.to_rfc3339_opts(SecondsFormat::Micros, true);
        let changed = conn
            .execute(
                "INSERT INTO managed_camera_photos (
                    event_id, hotel_id, camera_id, file_path, captured_at, expires_at, is_restored
                ) VALUES (?1, ?2, 'restored', ?3, ?4, ?5, 1)
                ON CONFLICT (event_id) DO UPDATE SET
                    file_path = excluded.file_path,
                    expires_at = excluded.expires_at,
                    is_restored = 1
                WHERE managed_camera_photos.hotel_id = excluded.hotel_id",
                params![event_id, hotel_id, path.to_string_lossy(), now_str, expires_str],
            )
            .map_err(|e| format!("Không lập được chỉ mục ảnh khôi phục: {e}"))?;
        if changed == 0 {
            return Ok(None);
        }
        Ok(Some(bytes))
    }

    /// Check that a file is within managed root and is not a reparse point or symlink.
    #[must_use]
    pub fn is_safe_managed_file(&self, path: &Path) -> bool {
        path.starts_with(&self.root) && safe_photo_path(path) && path.is_file()
    }

    fn read_photo(&self, path: &Path) -> Option<Vec<u8>> {
        if !self.is_safe_managed_file(path) {
            return None;
        }
        let mut bytes = Vec::new();
        fs::File::open(path).ok()?.take(MAX_JPEG_BYTES + 1).read_to_end(&mut bytes).ok()?;
        (bytes.len() as u64 <= MAX_JPEG_BYTES && is_valid_jpeg(&bytes)).then_some(bytes)
    }

    /// Scan `khoi-phuc` directories (at root or under room/camera folders) for matching event ID filename.
    fn find_in_khoi_phuc(&self, event_id: &str) -> Option<(PathBuf, Vec<u8>)> {
        let search_suffix = format!("-{event_id}.jpg").to_ascii_lowercase();
        if !safe_photo_path(&self.root) {
            return None;
        }
        let entries = fs::read_dir(&self.root).ok()?;
        let directories = std::iter::once(self.root.join("khoi-phuc")).chain(
            entries.flatten().map(|entry| entry.path().join("khoi-phuc"))
        );
        for restore_dir in directories {
            if !safe_photo_path(&restore_dir) {
                continue;
            }
            let Ok(files) = fs::read_dir(&restore_dir) else {
                continue;
            };
            for file_entry in files.flatten() {
                let file_path = file_entry.path();
                let fname = file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if fname.ends_with(&search_suffix)
                    && let Some(bytes) = self.read_photo(&file_path)
                {
                    return Some((file_path, bytes));
                }
            }
        }
        None
    }

    /// Purge managed photos that have exceeded the 30-day retention period.
    /// Never touches unmanaged or arbitrary files placed in the folders.
    pub fn cleanup_expired_photos(&self, now: DateTime<Utc>) -> Result<usize, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare("SELECT event_id, file_path, expires_at FROM managed_camera_photos")
            .map_err(|e| format!("Lỗi truy vấn ảnh hết hạn: {e}"))?;

        let expired: Vec<(String, String)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| format!("Lỗi đọc danh sách ảnh hết hạn: {e}"))?
            .flatten()
            .filter_map(|(event_id, file_path, expires_at)| {
                let is_expired = DateTime::parse_from_rfc3339(&expires_at)
                    .is_ok_and(|dt| dt.with_timezone(&Utc) <= now);
                is_expired.then_some((event_id, file_path))
            })
            .collect();

        let mut deleted_count = 0;
        for (event_id, file_path) in expired {
            let p = PathBuf::from(&file_path);
            if !p.starts_with(&self.root) || !safe_photo_path(&p) {
                continue;
            }
            if let Err(err) = fs::remove_file(&p)
                && err.kind() != ErrorKind::NotFound
            {
                continue;
            }
            deleted_count += conn.execute(
                "DELETE FROM managed_camera_photos WHERE event_id = ?1",
                params![event_id],
            ).map_err(|e| format!("Lỗi cập nhật danh sách ảnh hết hạn: {e}"))?;
        }

        Ok(deleted_count)
    }
}

fn valid_event_key(event_id: &str) -> bool {
    !event_id.is_empty()
        && event_id.len() <= 80
        && event_id.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn claim_photo_directory(conn: &Connection, name: &str, scope: &str) -> Result<String, String> {
    for slug in [slugify(name, None), slugify(name, Some(scope))] {
        conn.execute(
            "INSERT INTO managed_photo_directories (slug, scope) VALUES (?1, ?2) ON CONFLICT (slug) DO NOTHING",
            params![slug, scope],
        ).map_err(|e| e.to_string())?;
        let owner: String = conn.query_row(
            "SELECT scope FROM managed_photo_directories WHERE slug = ?1",
            params![slug],
            |row| row.get(0),
        ).map_err(|e| e.to_string())?;
        if owner == scope {
            return Ok(slug);
        }
    }
    Err("Tên thư mục ảnh bị trùng".to_string())
}

/// Validate that raw bytes conform to minimal JPEG SOI/EOI structure.
#[must_use]
pub fn is_valid_jpeg(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[bytes.len() - 2] == 0xFF && bytes[bytes.len() - 1] == 0xD9
}

pub struct SavePhotoJob {
    pub event_id: String,
    pub hotel_id: String,
    pub camera_id: String,
    pub room: Option<PhotoContextRoom>,
    pub camera_name: String,
    pub captured_at: DateTime<Utc>,
    pub rgb_bytes: Arc<[u8]>,
    pub width: u32,
    pub height: u32,
}

pub struct PhotoWriter {
    sender: SyncSender<SavePhotoJob>,
    stopped: Arc<AtomicBool>,
}

impl PhotoWriter {
    pub fn new(store: Arc<PhotoStore>) -> Self {
        let (tx, rx) = sync_channel::<SavePhotoJob>(MAX_PHOTO_JOBS);
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_worker = Arc::clone(&stopped);

        thread::spawn(move || {
            let mut last_cleanup = Instant::now();
            while !stopped_worker.load(Ordering::Relaxed) {
                if last_cleanup.elapsed() >= CLEANUP_INTERVAL {
                    let _ = store.cleanup_expired_photos(Utc::now());
                    last_cleanup = Instant::now();
                }
                let job = match rx.recv_timeout(CLEANUP_INTERVAL.saturating_sub(last_cleanup.elapsed())) {
                    Ok(job) => job,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                let _ = store.save_count_photo(
                    &job.event_id,
                    &job.hotel_id,
                    &job.camera_id,
                    job.room.as_ref().map(|room| (room.id.as_str(), room.name.as_str())),
                    &job.camera_name,
                    job.captured_at,
                    &job.rgb_bytes,
                    job.width,
                    job.height,
                );
            }
        });

        Self {
            sender: tx,
            stopped,
        }
    }

    /// Submit a photo save job to the bounded background queue.
    /// Non-blocking: drops the frame write gracefully if the queue is saturated.
    pub fn submit(&self, job: SavePhotoJob) -> bool {
        if self.stopped.load(Ordering::Relaxed) {
            return false;
        }
        self.sender.try_send(job).is_ok()
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
    }
}
