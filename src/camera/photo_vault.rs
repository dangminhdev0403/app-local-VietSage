//! Encrypted camera photo vault (AES-256-GCM + PBKDF2 + DPAPI) and optional
//! Windows `SYSTEM` service / NTFS ACL folder locking with explicit UAC elevation.

use std::fs;
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::camera::photos::safe_photo_path;
use crate::scanner::local_secrets::{DpapiAdapter, RealDpapiAdapter};
use crate::scanner::local_storage::atomic_write_text;

pub const PHOTO_VAULT_MAGIC: &[u8; 8] = b"VSIMG1\0\0";
pub const VAULT_SERVICE_NAME: &str = "VietSagePhotoVault";
pub const VAULT_PIPE_NAME: &str = r"\\.\pipe\VietSagePhotoVault";
const DEFAULT_KDF_ITERATIONS: u32 = 210_000;
const DEK_AAD: &[u8] = b"vietsage-photo-vault-dek-v1";
const MAX_PIPE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const fn default_kdf_iterations() -> u32 {
    DEFAULT_KDF_ITERATIONS
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PhotoVaultConfig {
    pub custom_root: Option<String>,
    #[serde(default)]
    pub allowed_roots: Vec<String>,
    #[serde(default)]
    pub encryption_enabled: bool,
    pub kdf_salt_hex: Option<String>,
    #[serde(default = "default_kdf_iterations")]
    pub kdf_iterations: u32,
    pub password_wrapped_dek_hex: Option<String>,
    pub dpapi_wrapped_dek_b64: Option<String>,
    #[serde(default)]
    pub ntfs_locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatusSnapshot {
    pub active_root: PathBuf,
    pub is_custom_root: bool,
    pub encryption_enabled: bool,
    pub has_password: bool,
    pub ntfs_locked: bool,
    pub service_running: bool,
}

pub struct PhotoVaultManager {
    config_path: PathBuf,
    adapter: Arc<dyn DpapiAdapter>,
    default_root: PathBuf,
    config: Mutex<PhotoVaultConfig>,
    dek_cache: Mutex<Option<[u8; 32]>>,
}

impl PhotoVaultManager {
    pub fn new(
        config_path: PathBuf,
        default_root: PathBuf,
        legacy_roots: &[PathBuf],
        adapter: Option<Arc<dyn DpapiAdapter>>,
    ) -> Self {
        let mut cfg = fs::read_to_string(&config_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<PhotoVaultConfig>(&raw).ok())
            .unwrap_or_default();

        let mut changed = false;
        if cfg.kdf_iterations == 0 {
            cfg.kdf_iterations = DEFAULT_KDF_ITERATIONS;
            changed = true;
        }
        for root in std::iter::once(&default_root).chain(legacy_roots.iter()) {
            let s = root.to_string_lossy().to_string();
            if !s.is_empty() && !cfg.allowed_roots.iter().any(|r| r.eq_ignore_ascii_case(&s)) {
                cfg.allowed_roots.push(s);
                changed = true;
            }
        }
        if let Some(ref custom) = cfg.custom_root
            && !cfg
                .allowed_roots
                .iter()
                .any(|r| r.eq_ignore_ascii_case(custom))
        {
            cfg.allowed_roots.push(custom.clone());
            changed = true;
        }

        let mgr = Self {
            config_path,
            adapter: adapter.unwrap_or_else(|| Arc::new(RealDpapiAdapter)),
            default_root,
            config: Mutex::new(cfg),
            dek_cache: Mutex::new(None),
        };
        if changed {
            let _ = mgr.save_locked_config();
        }
        mgr
    }

    fn save_locked_config(&self) -> Result<(), String> {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let text = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        atomic_write_text(&self.config_path, &text).map_err(|e| e.to_string())
    }

    #[must_use]
    pub fn active_root(&self) -> PathBuf {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ref custom) = cfg.custom_root {
            let candidate = PathBuf::from(custom);
            if safe_photo_path(&candidate) {
                return candidate;
            }
        }
        self.default_root.clone()
    }

    #[must_use]
    pub fn allowed_roots(&self) -> Vec<PathBuf> {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = vec![self.default_root.clone()];
        if let Some(ref custom) = cfg.custom_root {
            let p = PathBuf::from(custom);
            if !out.iter().any(|x| x == &p) {
                out.push(p);
            }
        }
        for r in &cfg.allowed_roots {
            let p = PathBuf::from(r);
            if !out.iter().any(|x| x == &p) {
                out.push(p);
            }
        }
        out
    }

    #[must_use]
    pub fn snapshot(&self) -> VaultStatusSnapshot {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let active_root = if let Some(ref custom) = cfg.custom_root {
            let p = PathBuf::from(custom);
            if safe_photo_path(&p) {
                p
            } else {
                self.default_root.clone()
            }
        } else {
            self.default_root.clone()
        };
        VaultStatusSnapshot {
            active_root,
            is_custom_root: cfg.custom_root.is_some(),
            encryption_enabled: cfg.encryption_enabled,
            has_password: cfg.password_wrapped_dek_hex.is_some(),
            ntfs_locked: cfg.ntfs_locked,
            service_running: cfg.ntfs_locked && ping_vault_service(),
        }
    }

    #[must_use]
    pub fn is_ntfs_locked(&self) -> bool {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ntfs_locked
    }

    #[must_use]
    pub fn has_password(&self) -> bool {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .password_wrapped_dek_hex
            .is_some()
    }

    #[must_use]
    pub fn is_encryption_enabled(&self) -> bool {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .encryption_enabled
    }

    fn require_password_if_set(&self, password: Option<&str>) -> Result<Option<[u8; 32]>, String> {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if cfg.password_wrapped_dek_hex.is_none() {
            return Ok(None);
        }
        let pw = password
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Vui lòng nhập mật khẩu kho ảnh để thực hiện thao tác này.".to_string())?;
        let dek = Self::unwrap_dek_with_password(&cfg, pw)?;
        Ok(Some(dek))
    }

    pub fn verify_password(&self, password: &str) -> Result<[u8; 32], String> {
        let cfg = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        Self::unwrap_dek_with_password(&cfg, password)
    }

    pub fn set_custom_root(
        &self,
        new_root: Option<&Path>,
        password: Option<&str>,
    ) -> Result<PathBuf, String> {
        let _ = self.require_password_if_set(password)?;
        if self.is_ntfs_locked() {
            return Err(
                "Thư mục hiện tại đang được khóa quyền Windows. Hãy mở khóa thư mục trước khi đổi đường dẫn."
                    .to_string(),
            );
        }
        let next = match new_root {
            Some(path) => {
                let raw = path.to_string_lossy().trim().to_string();
                let candidate = PathBuf::from(raw);
                if !safe_photo_path(&candidate) {
                    return Err(
                        "Đường dẫn phải nằm trên ổ đĩa cục bộ (không dùng OneDrive, Google Drive, thư mục mạng hoặc symlink)."
                            .to_string(),
                    );
                }
                fs::create_dir_all(&candidate)
                    .map_err(|e| format!("Không tạo được thư mục lưu ảnh: {e}"))?;
                Some(candidate)
            }
            None => None,
        };

        {
            let mut cfg = self
                .config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(ref path) = next {
                let s = path.to_string_lossy().to_string();
                cfg.custom_root = Some(s.clone());
                if !cfg
                    .allowed_roots
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&s))
                {
                    cfg.allowed_roots.push(s);
                }
            } else {
                cfg.custom_root = None;
            }
        }
        self.save_locked_config()?;
        Ok(self.active_root())
    }

    pub fn set_password(
        &self,
        new_password: &str,
        current_password: Option<&str>,
    ) -> Result<(), String> {
        if new_password.chars().count() < 6 {
            return Err("Mật khẩu kho ảnh phải có ít nhất 6 ký tự.".to_string());
        }
        let existing_dek = self.require_password_if_set(current_password)?;
        let dek = match existing_dek {
            Some(d) => d,
            None => self.resolve_or_generate_dek()?,
        };

        let rng = SystemRandom::new();
        let mut salt = [0u8; 16];
        rng.fill(&mut salt)
            .map_err(|_| "Không tạo được salt bảo mật.".to_string())?;
        let iterations = DEFAULT_KDF_ITERATIONS;
        let kek = derive_kek(new_password, &salt, iterations)?;
        let wrapped = aead_seal(&kek, DEK_AAD, &dek)?;
        let dpapi_wrapped = self
            .adapter
            .protect(&dek)
            .map_err(|e| format!("Không bảo vệ được khóa DPAPI: {e}"))?;

        {
            let mut cfg = self
                .config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cfg.encryption_enabled = true;
            cfg.kdf_salt_hex = Some(hex::encode(salt));
            cfg.kdf_iterations = iterations;
            cfg.password_wrapped_dek_hex = Some(hex::encode(wrapped));
            cfg.dpapi_wrapped_dek_b64 = Some(STANDARD.encode(dpapi_wrapped));
        }
        *self
            .dek_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(dek);
        self.save_locked_config()
    }

    pub fn set_encryption_enabled(
        &self,
        enabled: bool,
        password: Option<&str>,
    ) -> Result<(), String> {
        if !enabled {
            let _ = self.require_password_if_set(password)?;
            self.config
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .encryption_enabled = false;
            return self.save_locked_config();
        }

        if !self.has_password() {
            let pw = password
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Vui lòng đặt mật khẩu kho ảnh trước khi bật mã hóa.".to_string())?;
            return self.set_password(pw, None);
        }

        let dek = self
            .require_password_if_set(password)?
            .ok_or_else(|| "Thiếu khóa kho ảnh.".to_string())?;
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .encryption_enabled = true;
        *self
            .dek_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(dek);
        self.save_locked_config()
    }

    pub fn set_ntfs_locked_state(&self, locked: bool) -> Result<(), String> {
        self.config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ntfs_locked = locked;
        self.save_locked_config()
    }

    fn resolve_or_generate_dek(&self) -> Result<[u8; 32], String> {
        if let Some(dek) = self.load_dek_for_runtime() {
            return Ok(dek);
        }
        let rng = SystemRandom::new();
        let mut dek = [0u8; 32];
        rng.fill(&mut dek)
            .map_err(|_| "Không tạo được khóa mã hóa ngẫu nhiên.".to_string())?;
        Ok(dek)
    }

    fn unwrap_dek_with_password(cfg: &PhotoVaultConfig, password: &str) -> Result<[u8; 32], String> {
        let salt_hex = cfg
            .kdf_salt_hex
            .as_deref()
            .ok_or_else(|| "Kho ảnh chưa được thiết lập mật khẩu.".to_string())?;
        let wrapped_hex = cfg
            .password_wrapped_dek_hex
            .as_deref()
            .ok_or_else(|| "Kho ảnh chưa có khóa bảo vệ.".to_string())?;
        let salt = hex::decode(salt_hex).map_err(|_| "Dữ liệu salt không hợp lệ.".to_string())?;
        let wrapped =
            hex::decode(wrapped_hex).map_err(|_| "Dữ liệu khóa kho ảnh không hợp lệ.".to_string())?;
        let iterations = if cfg.kdf_iterations == 0 {
            DEFAULT_KDF_ITERATIONS
        } else {
            cfg.kdf_iterations
        };
        let kek = derive_kek(password, &salt, iterations)?;
        let raw = aead_open(&kek, DEK_AAD, &wrapped)
            .map_err(|_| "Mật khẩu kho ảnh không chính xác.".to_string())?;
        let dek: [u8; 32] = raw
            .try_into()
            .map_err(|_| "Khóa giải mã kho ảnh không hợp lệ.".to_string())?;
        Ok(dek)
    }

    #[must_use]
    pub fn load_dek_for_runtime(&self) -> Option<[u8; 32]> {
        if let Some(cached) = *self
            .dek_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            return Some(cached);
        }
        let b64 = self
            .config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .dpapi_wrapped_dek_b64
            .clone()?;
        let blob = STANDARD.decode(b64.as_bytes()).ok()?;
        let raw = self.adapter.unprotect(&blob).ok()?;
        let dek: [u8; 32] = raw.try_into().ok()?;
        *self
            .dek_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(dek);
        Some(dek)
    }

    pub fn seal_photo_bytes(&self, event_id: &str, jpeg_bytes: &[u8]) -> Result<(Vec<u8>, bool), String> {
        if !self.is_encryption_enabled() {
            return Ok((jpeg_bytes.to_vec(), false));
        }
        let dek = self
            .load_dek_for_runtime()
            .ok_or_else(|| "Không giải khóa được khóa DPAPI của kho ảnh.".to_string())?;
        let payload = aead_seal(&dek, event_id.as_bytes(), jpeg_bytes)?;
        let mut out = Vec::with_capacity(PHOTO_VAULT_MAGIC.len() + payload.len());
        out.extend_from_slice(PHOTO_VAULT_MAGIC);
        out.extend_from_slice(&payload);
        Ok((out, true))
    }

    pub fn unseal_photo_bytes(&self, event_id: &str, raw_bytes: &[u8]) -> Result<Vec<u8>, String> {
        if !raw_bytes.starts_with(PHOTO_VAULT_MAGIC) {
            return Ok(raw_bytes.to_vec());
        }
        let dek = self
            .load_dek_for_runtime()
            .ok_or_else(|| "Chưa có khóa giải mã ảnh bảo mật.".to_string())?;
        aead_open(&dek, event_id.as_bytes(), &raw_bytes[PHOTO_VAULT_MAGIC.len()..])
    }

    pub fn unseal_photo_bytes_with_password(
        &self,
        event_id: &str,
        raw_bytes: &[u8],
        password: &str,
    ) -> Result<Vec<u8>, String> {
        if !raw_bytes.starts_with(PHOTO_VAULT_MAGIC) {
            return Ok(raw_bytes.to_vec());
        }
        let dek = self.verify_password(password)?;
        aead_open(&dek, event_id.as_bytes(), &raw_bytes[PHOTO_VAULT_MAGIC.len()..])
    }
}

fn derive_kek(password: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    let iter = NonZeroU32::new(iterations).ok_or_else(|| "KDF iterations invalid".to_string())?;
    let mut kek = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        salt,
        password.as_bytes(),
        &mut kek,
    );
    Ok(kek)
}

fn aead_seal(key_bytes: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "Không khởi tạo được khóa AES-256-GCM.".to_string())?;
    let key = LessSafeKey::new(unbound);
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "Không tạo được nonce ngẫu nhiên.".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| "Mã hóa ảnh thất bại.".to_string())?;

    let mut out = Vec::with_capacity(nonce_bytes.len() + in_out.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn aead_open(key_bytes: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.len() < 12 + 16 {
        return Err("Tệp ảnh mã hóa bị hỏng hoặc không hợp lệ.".to_string());
    }
    let (nonce_bytes, ciphertext) = sealed.split_at(12);
    let nonce_arr: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| "Nonce mã hóa không hợp lệ.".to_string())?;
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|_| "Không khởi tạo được khóa giải mã.".to_string())?;
    let key = LessSafeKey::new(unbound);
    let mut buf = ciphertext.to_vec();
    let plain_len = key
        .open_in_place(Nonce::assume_unique_for_key(nonce_arr), Aad::from(aad), &mut buf)
        .map_err(|_| "Không giải mã được tệp ảnh (sai khóa hoặc dữ liệu bị sửa đổi).".to_string())?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Windows Folder Picker, UAC Elevation, Named Pipe & Service Integration
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn pick_local_folder_dialog(initial_dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-STA",
        "-Command",
        r#"
Add-Type -AssemblyName System.Windows.Forms
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Chọn thư mục lưu ảnh VietSage Camera'
$dlg.ShowNewFolderButton = $true
if ($env:VIETSAGE_PICK_INIT -and (Test-Path -LiteralPath $env:VIETSAGE_PICK_INIT)) {
    $dlg.SelectedPath = $env:VIETSAGE_PICK_INIT
}
if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::Write($dlg.SelectedPath)
}
"#,
    ])
    .stdin(Stdio::null())
    .stderr(Stdio::null())
    .creation_flags(0x0800_0000);

    if let Some(dir) = initial_dir {
        cmd.env("VIETSAGE_PICK_INIT", dir);
    }
    let out = cmd.output().map_err(|e| format!("Không mở được hộp thoại chọn thư mục: {e}"))?;
    if !out.status.success() {
        return Err("Không chọn được thư mục.".to_string());
    }
    let selected = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if selected.is_empty() {
        return Ok(None);
    }
    Ok(Some(PathBuf::from(selected)))
}

#[cfg(not(windows))]
pub fn pick_local_folder_dialog(_initial_dir: Option<&Path>) -> Result<Option<PathBuf>, String> {
    Err("Chọn thư mục chỉ hỗ trợ trên Windows.".to_string())
}

#[cfg(windows)]
fn programdata_vault_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("VietSage").join("PhotoVault")
}

#[cfg(windows)]
fn programdata_vault_config_path() -> PathBuf {
    programdata_vault_dir().join("config.json")
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServiceVaultConfig {
    #[serde(default)]
    allowed_roots: Vec<String>,
}

#[cfg(windows)]
fn load_service_vault_config() -> ServiceVaultConfig {
    fs::read_to_string(programdata_vault_config_path())
        .ok()
        .and_then(|raw| serde_json::from_str::<ServiceVaultConfig>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(windows)]
fn is_path_in_service_roots(path: &Path, roots: &[String]) -> bool {
    if !safe_photo_path(path) {
        return false;
    }
    let candidate = path.to_string_lossy().to_ascii_lowercase();
    roots.iter().any(|r| {
        let root_path = Path::new(r);
        let root_lower = root_path.to_string_lossy().to_ascii_lowercase();
        !root_lower.is_empty() && Path::new(&candidate).starts_with(Path::new(&root_lower))
    })
}

fn pipe_request(req: &Value) -> Result<Value, String> {
    #[cfg(not(windows))]
    {
        let _ = req;
        Err("Named Pipe vault service chỉ hỗ trợ trên Windows.".to_string())
    }
    #[cfg(windows)]
    {
        let line = format!("{}\n", serde_json::to_string(req).map_err(|e| e.to_string())?);
        let mut last_err = String::new();
        for _attempt in 0..5 {
            match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(VAULT_PIPE_NAME)
            {
                Ok(mut file) => {
                    file.write_all(line.as_bytes())
                        .map_err(|e| format!("Lỗi gửi yêu cầu tới dịch vụ khóa ảnh: {e}"))?;
                    file.flush()
                        .map_err(|e| format!("Lỗi đồng bộ tới dịch vụ khóa ảnh: {e}"))?;
                    let mut resp_buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = file
                            .read(&mut chunk)
                            .map_err(|e| format!("Lỗi đọc phản hồi dịch vụ khóa ảnh: {e}"))?;
                        if n == 0 {
                            break;
                        }
                        resp_buf.extend_from_slice(&chunk[..n]);
                        if resp_buf.contains(&b'\n') || resp_buf.len() >= MAX_PIPE_PAYLOAD_BYTES {
                            break;
                        }
                    }
                    let resp_str = String::from_utf8_lossy(&resp_buf);
                    let parsed: Value = serde_json::from_str(resp_str.trim())
                        .map_err(|e| format!("Phản hồi dịch vụ khóa ảnh không hợp lệ: {e}"))?;
                    return Ok(parsed);
                }
                Err(e) => {
                    last_err = e.to_string();
                    std::thread::sleep(std::time::Duration::from_millis(80));
                }
            }
        }
        Err(format!("Không kết nối được dịch vụ VietSagePhotoVault: {last_err}"))
    }
}

#[must_use]
pub fn ping_vault_service() -> bool {
    pipe_request(&json!({ "op": "ping" }))
        .is_ok_and(|v| v.get("ok") == Some(&Value::Bool(true)))
}

pub fn service_write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let resp = pipe_request(&json!({
        "op": "write",
        "path": path.to_string_lossy(),
        "b64": STANDARD.encode(bytes),
    }))?;
    if resp.get("ok") == Some(&Value::Bool(true)) {
        Ok(())
    } else {
        Err(resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Không ghi được tệp qua dịch vụ khóa ảnh.")
            .to_string())
    }
}

pub fn service_read_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let resp = pipe_request(&json!({
        "op": "read",
        "path": path.to_string_lossy(),
    }))?;
    if resp.get("notFound") == Some(&Value::Bool(true)) {
        return Ok(None);
    }
    if resp.get("ok") == Some(&Value::Bool(true)) {
        let b64 = resp
            .get("b64")
            .and_then(Value::as_str)
            .ok_or_else(|| "Thiếu dữ liệu ảnh từ dịch vụ.".to_string())?;
        let bytes = STANDARD
            .decode(b64.as_bytes())
            .map_err(|e| format!("Giải mã dữ liệu ảnh lỗi: {e}"))?;
        return Ok(Some(bytes));
    }
    Err(resp
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("Không đọc được tệp từ dịch vụ khóa ảnh.")
        .to_string())
}

pub fn service_delete_file(path: &Path) -> Result<(), String> {
    let resp = pipe_request(&json!({
        "op": "delete",
        "path": path.to_string_lossy(),
    }))?;
    if resp.get("ok") == Some(&Value::Bool(true)) {
        Ok(())
    } else {
        Err(resp
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("Không xóa được tệp quá hạn qua dịch vụ.")
            .to_string())
    }
}

#[cfg(windows)]
pub fn launch_uac_vault_action(
    lock: bool,
    root: &Path,
    allowed_roots: &[PathBuf],
) -> Result<(), String> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe()
        .map_err(|e| format!("Không xác định được đường dẫn ứng dụng: {e}"))?;
    let result_path = std::env::temp_dir().join(format!(
        "vietsage-vault-uac-{}.json",
        uuid::Uuid::new_v4()
    ));
    let roots_file = std::env::temp_dir().join(format!(
        "vietsage-vault-roots-{}.json",
        uuid::Uuid::new_v4()
    ));
    let roots_strings: Vec<String> = allowed_roots
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    let _ = fs::write(
        &roots_file,
        serde_json::to_string(&json!({ "allowedRoots": roots_strings })).unwrap_or_default(),
    );

    let flag = if lock {
        "--vault-admin-lock"
    } else {
        "--vault-admin-unlock"
    };
    let params = format!(
        "{flag} --root \"{}\" --roots-file \"{}\" --result \"{}\"",
        root.to_string_lossy(),
        roots_file.to_string_lossy(),
        result_path.to_string_lossy(),
    );

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        hwnd: ptr::null_mut(),
        lpVerb: verb_w.as_ptr(),
        lpFile: file_w.as_ptr(),
        lpParameters: params_w.as_ptr(),
        lpDirectory: ptr::null(),
        nShow: SW_HIDE,
        hInstApp: ptr::null_mut(),
        lpIDList: ptr::null_mut(),
        lpClass: ptr::null(),
        hkeyClass: ptr::null_mut(),
        dwHotKey: 0,
        // SAFETY: Zero-initializing the anonymous Win32 union (`hMonitor` = null) is valid for `SEE_MASK_NOCLOSEPROCESS`.
        Anonymous: unsafe { std::mem::zeroed() },
        hProcess: ptr::null_mut(),
    };

    // SAFETY: `sei` and all UTF-16 string buffers live for the duration of `ShellExecuteExW`.
    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched == 0 {
        let _ = fs::remove_file(&roots_file);
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            return Err(
                "Bạn đã hủy hộp thoại cấp quyền Quản trị viên (UAC). Chế độ khóa NTFS chưa được áp dụng."
                    .to_string(),
            );
        }
        return Err(format!("Không thể yêu cầu quyền Quản trị viên (mã Win32: {code})."));
    }

    if !sei.hProcess.is_null() {
        // SAFETY: `sei.hProcess` is a valid process handle returned by `ShellExecuteExW`.
        let wait_rc = unsafe { WaitForSingleObject(sei.hProcess, 60_000) };
        let mut exit_code: u32 = 1;
        // SAFETY: `sei.hProcess` is still open until `CloseHandle` below.
        unsafe {
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
        }
        let _ = fs::remove_file(&roots_file);
        if wait_rc != WAIT_OBJECT_0 {
            let _ = fs::remove_file(&result_path);
            return Err("Quá thời gian chờ thao tác cấp quyền hệ thống.".to_string());
        }
    } else {
        let _ = fs::remove_file(&roots_file);
    }

    let outcome = fs::read_to_string(&result_path).ok();
    let _ = fs::remove_file(&result_path);
    if let Some(raw) = outcome
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
    {
        if val.get("ok") == Some(&Value::Bool(true)) {
            return Ok(());
        }
        if let Some(err) = val.get("error").and_then(Value::as_str) {
            return Err(err.to_string());
        }
    }
    Err("Thao tác cấp quyền quản trị không hoàn tất thành công.".to_string())
}

#[cfg(not(windows))]
pub fn launch_uac_vault_action(
    _lock: bool,
    _root: &Path,
    _allowed_roots: &[PathBuf],
) -> Result<(), String> {
    Err("Khóa quyền thư mục NTFS chỉ hỗ trợ trên Windows.".to_string())
}

#[cfg(windows)]
fn run_hidden_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| format!("Lỗi chạy {program}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(format!("{program} thất bại: {detail}"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

#[cfg(windows)]
pub fn run_vault_admin_cli(args: &[String]) -> i32 {
    let lock = args.iter().any(|a| a == "--vault-admin-lock");
    let mut root: Option<PathBuf> = None;
    let mut roots_file: Option<PathBuf> = None;
    let mut result_file: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--roots-file" if i + 1 < args.len() => {
                roots_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--result" if i + 1 < args.len() => {
                result_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }

    let res = (|| -> Result<(), String> {
        let target_root = root.ok_or_else(|| "Thiếu đường dẫn thư mục cần cấu hình.".to_string())?;
        if !safe_photo_path(&target_root) {
            return Err("Đường dẫn thư mục không hợp lệ hoặc không phải ổ đĩa cục bộ.".to_string());
        }

        let pd_dir = programdata_vault_dir();
        fs::create_dir_all(&pd_dir)
            .map_err(|e| format!("Không tạo được thư mục cấu hình hệ thống: {e}"))?;
        let pd_str = pd_dir.to_string_lossy().to_string();
        let _ = run_hidden_cmd(
            "icacls",
            &[
                &pd_str,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        );

        let mut merged_roots = load_service_vault_config().allowed_roots;
        if let Some(ref rf) = roots_file
            && let Ok(raw) = fs::read_to_string(rf)
            && let Ok(parsed) = serde_json::from_str::<ServiceVaultConfig>(&raw)
        {
            for r in parsed.allowed_roots {
                if !merged_roots.iter().any(|x| x.eq_ignore_ascii_case(&r)) {
                    merged_roots.push(r);
                }
            }
        }
        let target_str = target_root.to_string_lossy().to_string();
        if !merged_roots.iter().any(|x| x.eq_ignore_ascii_case(&target_str)) {
            merged_roots.push(target_str.clone());
        }
        atomic_write_text(
            &programdata_vault_config_path(),
            &serde_json::to_string_pretty(&ServiceVaultConfig {
                allowed_roots: merged_roots,
            })
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("Không lưu được cấu hình dịch vụ khóa ảnh: {e}"))?;

        if lock {
            fs::create_dir_all(&target_root)
                .map_err(|e| format!("Không tạo được thư mục lưu ảnh: {e}"))?;
            ensure_vault_service_running()?;
            // Grant only SYSTEM full control, remove inherited user permissions, set owner = SYSTEM.
            run_hidden_cmd(
                "icacls",
                &[
                    &target_str,
                    "/inheritance:r",
                    "/grant:r",
                    "*S-1-5-18:(OI)(CI)F",
                    "/T",
                    "/C",
                    "/Q",
                ],
            )?;
            let _ = run_hidden_cmd("icacls", &[&target_str, "/setowner", "*S-1-5-18", "/T", "/C", "/Q"]);
            for _ in 0..25 {
                if ping_vault_service() {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Err("Đã khóa quyền NTFS nhưng dịch vụ nền chưa phản hồi kịp. Vui lòng thử kiểm tra lại.".to_string())
        } else {
            // Reclaim ownership and restore Users + Administrators access.
            let _ = run_hidden_cmd("takeown", &["/F", &target_str, "/R", "/D", "Y"]);
            run_hidden_cmd(
                "icacls",
                &[
                    &target_str,
                    "/inheritance:e",
                    "/grant:r",
                    "*S-1-5-18:(OI)(CI)F",
                    "*S-1-5-32-544:(OI)(CI)F",
                    "*S-1-5-32-545:(OI)(CI)F",
                    "/T",
                    "/C",
                    "/Q",
                ],
            )?;
            Ok(())
        }
    })();

    if let Some(rf) = result_file {
        let payload = match &res {
            Ok(()) => json!({ "ok": true }),
            Err(e) => json!({ "ok": false, "error": e }),
        };
        let _ = fs::write(rf, payload.to_string());
    }
    if res.is_ok() { 0 } else { 1 }
}

#[cfg(not(windows))]
pub fn run_vault_admin_cli(_args: &[String]) -> i32 {
    1
}

#[cfg(windows)]
fn ensure_vault_service_running() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bin_path = format!("\"{}\" --photo-vault-service", exe.to_string_lossy());
    if run_hidden_cmd("sc.exe", &["query", VAULT_SERVICE_NAME]).is_err() {
        run_hidden_cmd(
            "sc.exe",
            &[
                "create",
                VAULT_SERVICE_NAME,
                &format!("binPath= {bin_path}"),
                "start=",
                "auto",
                "obj=",
                "LocalSystem",
                "DisplayName=",
                "VietSage Photo Vault",
            ],
        )?;
    } else {
        let _ = run_hidden_cmd(
            "sc.exe",
            &[
                "config",
                VAULT_SERVICE_NAME,
                &format!("binPath= {bin_path}"),
                "start=",
                "auto",
                "obj=",
                "LocalSystem",
            ],
        );
    }
    let _ = run_hidden_cmd("sc.exe", &["start", VAULT_SERVICE_NAME]);
    Ok(())
}

#[cfg(windows)]
mod win_service {
    use super::*;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_STOP, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    static STOP_EVENT: AtomicBool = AtomicBool::new(false);
    static mut SERVICE_STATUS_H: SERVICE_STATUS_HANDLE = ptr::null_mut();

    unsafe extern "system" fn service_ctrl_handler(ctrl: u32) {
        if ctrl == SERVICE_CONTROL_STOP {
            STOP_EVENT.store(true, Ordering::Release);
            // Unblock ConnectNamedPipe by performing a self-connect wake.
            let _ = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(VAULT_PIPE_NAME);
            // SAFETY: `SERVICE_STATUS_H` is initialized by `RegisterServiceCtrlHandlerW` on startup.
            unsafe {
                if !SERVICE_STATUS_H.is_null() {
                    let status = SERVICE_STATUS {
                        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                        dwCurrentState: SERVICE_STOPPED,
                        dwControlsAccepted: 0,
                        dwWin32ExitCode: 0,
                        dwServiceSpecificExitCode: 0,
                        dwCheckPoint: 0,
                        dwWaitHint: 0,
                    };
                    SetServiceStatus(SERVICE_STATUS_H, &status);
                }
            }
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name_w: Vec<u16> = VAULT_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Called from Windows SCM on service startup with valid handler and name.
        let handle = unsafe { RegisterServiceCtrlHandlerW(name_w.as_ptr(), Some(service_ctrl_handler)) };
        if handle.is_null() {
            return;
        }
        // SAFETY: Written once on service entry before any stop control fires.
        unsafe {
            SERVICE_STATUS_H = handle;
            let pending = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_START_PENDING,
                dwControlsAccepted: 0,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 1000,
            };
            SetServiceStatus(handle, &pending);
            let running = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_RUNNING,
                dwControlsAccepted: SERVICE_ACCEPT_STOP,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            SetServiceStatus(handle, &running);
        }

        serve_pipe_loop();

        // SAFETY: `handle` remains valid until `SERVICE_STOPPED` is reported.
        unsafe {
            let stopped = SERVICE_STATUS {
                dwServiceType: SERVICE_WIN32_OWN_PROCESS,
                dwCurrentState: SERVICE_STOPPED,
                dwControlsAccepted: 0,
                dwWin32ExitCode: 0,
                dwServiceSpecificExitCode: 0,
                dwCheckPoint: 0,
                dwWaitHint: 0,
            };
            SetServiceStatus(handle, &stopped);
        }
    }

    fn serve_pipe_loop() {
        let pipe_w: Vec<u16> = VAULT_PIPE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // Allow SYSTEM, Administrators, and Authenticated Users read/write access to the pipe.
        let sddl_w: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)\0"
            .encode_utf16()
            .collect();

        while !STOP_EVENT.load(Ordering::Acquire) {
            let mut sd: *mut core::ffi::c_void = ptr::null_mut();
            // SAFETY: `sddl_w` is valid null-terminated UTF-16; `sd` is freed with `LocalFree`.
            let ok_sd = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl_w.as_ptr(),
                    1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: if ok_sd != 0 { sd } else { ptr::null_mut() },
                bInheritHandle: 0,
            };

            // SAFETY: `pipe_w` and `sa` are valid across `CreateNamedPipeW`.
            let pipe: HANDLE = unsafe {
                CreateNamedPipeW(
                    pipe_w.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    8,
                    65536,
                    65536,
                    0,
                    if ok_sd != 0 { &mut sa } else { ptr::null_mut() },
                )
            };
            if !sd.is_null() {
                // SAFETY: Allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
                unsafe {
                    LocalFree(sd as _);
                }
            }
            if pipe == INVALID_HANDLE_VALUE {
                std::thread::sleep(std::time::Duration::from_millis(200));
                continue;
            }

            // SAFETY: `pipe` is a valid named pipe handle created above.
            let connected = unsafe { ConnectNamedPipe(pipe, ptr::null_mut()) };
            if connected != 0 || !STOP_EVENT.load(Ordering::Acquire) {
                handle_pipe_client(pipe);
            }
            // SAFETY: Disconnect and close the instance handle when finished.
            unsafe {
                let _ = FlushFileBuffers(pipe);
                let _ = DisconnectNamedPipe(pipe);
                CloseHandle(pipe);
            }
        }
    }

    fn handle_pipe_client(pipe: HANDLE) {
        let mut req_buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let mut read_bytes: u32 = 0;
            // SAFETY: `chunk` is valid for `chunk.len()` bytes.
            let ok = unsafe {
                ReadFile(
                    pipe,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read_bytes,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || read_bytes == 0 {
                break;
            }
            req_buf.extend_from_slice(&chunk[..read_bytes as usize]);
            if req_buf.contains(&b'\n') || req_buf.len() >= MAX_PIPE_PAYLOAD_BYTES {
                break;
            }
        }

        let resp = process_pipe_message(&String::from_utf8_lossy(&req_buf));
        let line = format!("{resp}\n");
        let mut written: u32 = 0;
        // SAFETY: `line` remains valid during `WriteFile`.
        unsafe {
            let _ = WriteFile(
                pipe,
                line.as_ptr(),
                line.len() as u32,
                &mut written,
                ptr::null_mut(),
            );
        }
    }

    fn process_pipe_message(raw: &str) -> Value {
        let Ok(req) = serde_json::from_str::<Value>(raw.trim()) else {
            return json!({ "ok": false, "error": "Yêu cầu không hợp lệ" });
        };
        let op = req.get("op").and_then(Value::as_str).unwrap_or("");
        if op == "ping" {
            return json!({ "ok": true });
        }

        let cfg = load_service_vault_config();
        let Some(path_str) = req.get("path").and_then(Value::as_str) else {
            return json!({ "ok": false, "error": "Thiếu đường dẫn tệp" });
        };
        let path = PathBuf::from(path_str);
        if !is_path_in_service_roots(&path, &cfg.allowed_roots) {
            return json!({ "ok": false, "error": "Đường dẫn ngoài phạm vi kho ảnh được cấp phép" });
        }

        match op {
            "write" => {
                let Some(b64) = req.get("b64").and_then(Value::as_str) else {
                    return json!({ "ok": false, "error": "Thiếu dữ liệu ảnh" });
                };
                let Ok(bytes) = STANDARD.decode(b64.as_bytes()) else {
                    return json!({ "ok": false, "error": "Dữ liệu base64 không hợp lệ" });
                };
                if let Err(e) = crate::scanner::local_storage::atomic_write_bytes(&path, &bytes) {
                    return json!({ "ok": false, "error": format!("Không ghi được tệp: {e}") });
                }
                json!({ "ok": true })
            }
            "read" => {
                if !path.is_file() {
                    return json!({ "ok": false, "notFound": true });
                }
                match fs::read(&path) {
                    Ok(bytes) => json!({ "ok": true, "b64": STANDARD.encode(bytes) }),
                    Err(e) => json!({ "ok": false, "error": format!("Không đọc được tệp: {e}") }),
                }
            }
            "delete" => match fs::remove_file(&path) {
                Ok(()) => json!({ "ok": true }),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({ "ok": true }),
                Err(e) => json!({ "ok": false, "error": format!("Không xóa được tệp: {e}") }),
            },
            _ => json!({ "ok": false, "error": "Lệnh không được hỗ trợ" }),
        }
    }

    pub fn run_service_dispatcher() -> i32 {
        let mut name_w: Vec<u16> = VAULT_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name_w.as_mut_ptr(),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        // SAFETY: `table` is null-terminated and `name_w` outlives `StartServiceCtrlDispatcherW`.
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 { 1 } else { 0 }
    }
}

pub fn run_photo_vault_service_cli() -> i32 {
    #[cfg(windows)]
    {
        win_service::run_service_dispatcher()
    }
    #[cfg(not(windows))]
    {
        1
    }
}
