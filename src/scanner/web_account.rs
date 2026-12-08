//! DPAPI-protected web portal login credentials and isolated WebView2 data directory.
//!
//! Stores credentials and WebView2 browser profile inside `<app_root>/data/web_portal`
//! when the application directory is writable (so deleting the app folder removes all
//! saved credentials and browser cookies), falling back to `%APPDATA%\VietSage\Scanner\web_portal`
//! only when the executable directory is read-only.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::camera::geometry::app_root_dir;
use crate::scanner::local_secrets::{DpapiAdapter, RealDpapiAdapter};
use crate::scanner::local_storage::{atomic_write_bytes, get_appdata_dir};

const CREDENTIALS_FILE_NAME: &str = "web_account.dpapi";
const WEBVIEW_PROFILE_DIR_NAME: &str = "webview2_data";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAccountCredentials {
    pub email: String,
    pub password: String,
}

fn is_dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".write_probe_{}", std::process::id()));
    match fs::write(&probe, b"1") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Returns the root folder for web portal data (credentials + WebView2 profile).
/// Prefers `<app_root>/data/web_portal` so deleting the app removes all saved data.
pub fn web_portal_data_dir() -> PathBuf {
    let app_local = app_root_dir().join("data").join("web_portal");
    if is_dir_writable(&app_local) {
        return app_local;
    }
    let fallback = get_appdata_dir().join("web_portal");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

pub fn webview_profile_dir() -> PathBuf {
    let dir = web_portal_data_dir().join(WEBVIEW_PROFILE_DIR_NAME);
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn save_web_account_with_adapter(
    dir: &Path,
    creds: &WebAccountCredentials,
    adapter: &Arc<dyn DpapiAdapter>,
) -> Result<(), String> {
    let email = creds.email.trim();
    if email.is_empty() {
        return Err("Vui lòng nhập email hoặc tài khoản.".to_string());
    }
    if creds.password.is_empty() {
        return Err("Vui lòng nhập mật khẩu.".to_string());
    }

    let normalized = WebAccountCredentials {
        email: email.to_string(),
        password: creds.password.clone(),
    };
    let json = serde_json::to_vec(&normalized)
        .map_err(|e| format!("Không thể đóng gói thông tin đăng nhập: {e}"))?;
    let protected = adapter
        .protect(&json)
        .map_err(|e| format!("Không thể mã hóa thông tin bằng DPAPI: {e}"))?;

    fs::create_dir_all(dir).map_err(|e| format!("Không thể tạo thư mục lưu trữ: {e}"))?;
    atomic_write_bytes(&dir.join(CREDENTIALS_FILE_NAME), &protected)
        .map_err(|e| format!("Không thể ghi tệp thông tin đăng nhập: {e}"))?;
    Ok(())
}

pub fn load_web_account_with_adapter(
    dir: &Path,
    adapter: &Arc<dyn DpapiAdapter>,
) -> Result<Option<WebAccountCredentials>, String> {
    let path = dir.join(CREDENTIALS_FILE_NAME);
    if !path.exists() {
        return Ok(None);
    }
    let protected =
        fs::read(&path).map_err(|e| format!("Không thể đọc tệp thông tin đăng nhập: {e}"))?;
    if protected.is_empty() {
        return Ok(None);
    }
    let plaintext = adapter
        .unprotect(&protected)
        .map_err(|e| format!("Không thể giải mã thông tin đăng nhập: {e}"))?;
    let creds: WebAccountCredentials = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("Dữ liệu tài khoản đã lưu không hợp lệ: {e}"))?;
    Ok(Some(creds))
}

pub fn delete_web_account_in_dir(dir: &Path) -> Result<(), String> {
    let path = dir.join(CREDENTIALS_FILE_NAME);
    if path.exists() {
        fs::remove_file(&path)
            .map_err(|e| format!("Không thể xóa thông tin tài khoản đã lưu: {e}"))?;
    }
    Ok(())
}

pub fn save_web_account(creds: &WebAccountCredentials) -> Result<(), String> {
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(RealDpapiAdapter);
    save_web_account_with_adapter(&web_portal_data_dir(), creds, &adapter)
}

pub fn load_web_account() -> Result<Option<WebAccountCredentials>, String> {
    let adapter: Arc<dyn DpapiAdapter> = Arc::new(RealDpapiAdapter);
    load_web_account_with_adapter(&web_portal_data_dir(), &adapter)
}

pub fn delete_web_account() -> Result<(), String> {
    delete_web_account_in_dir(&web_portal_data_dir())
}

pub fn clear_webview_session() -> Result<(), String> {
    let profile_dir = web_portal_data_dir().join(WEBVIEW_PROFILE_DIR_NAME);
    if profile_dir.exists() {
        fs::remove_dir_all(&profile_dir).map_err(|e| {
            format!(
                "Không thể xóa phiên đăng nhập trình duyệt (hãy đóng cửa sổ VietSage trước): {e}"
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::local_secrets::SecretStoreError;
    use tempfile::tempdir;

    struct XorTestDpapi;

    impl DpapiAdapter for XorTestDpapi {
        fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
            Ok(plaintext.iter().map(|b| b ^ 0x5A).collect())
        }

        fn unprotect(&self, blob: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
            Ok(blob.iter().map(|b| b ^ 0x5A).collect())
        }
    }

    #[test]
    fn roundtrip_save_load_delete_web_account() {
        let dir = tempdir().expect("tempdir");
        let adapter: Arc<dyn DpapiAdapter> = Arc::new(XorTestDpapi);

        assert_eq!(
            load_web_account_with_adapter(dir.path(), &adapter).expect("empty load"),
            None
        );

        let creds = WebAccountCredentials {
            email: "reception@vietsage.com".to_string(),
            password: "SecretPassword123!".to_string(),
        };
        save_web_account_with_adapter(dir.path(), &creds, &adapter).expect("save");

        let raw = fs::read(dir.path().join(CREDENTIALS_FILE_NAME)).expect("read raw");
        assert!(!String::from_utf8_lossy(&raw).contains("SecretPassword123!"));

        let loaded = load_web_account_with_adapter(dir.path(), &adapter)
            .expect("load")
            .expect("present");
        assert_eq!(loaded, creds);

        delete_web_account_in_dir(dir.path()).expect("delete");
        assert_eq!(
            load_web_account_with_adapter(dir.path(), &adapter).expect("after delete"),
            None
        );
    }
}
