//! Account DPAPI credential store, account settings, and PKCE/web-ticket client.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

#[expect(clippy::expect_used, reason = "compile-time constant regex literal")]
static TICKET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{16,255}$").expect("valid ticket regex"));

use crate::scanner::local_secrets::{DpapiAdapter, RealDpapiAdapter};
use crate::scanner::local_storage::{atomic_write_bytes, atomic_write_text};
use crate::scanner::workstation_client::{
    is_local_dev_host, is_local_dev_mode, request_json, ApiError,
};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountCredentials {
    pub base_url: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token_expires_at: Option<f64>,
    pub email: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub pending_logout: bool,
    pub pending_refresh_idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountInfo {
    pub email: Option<String>,
    pub access_token_expires_at: Option<f64>,
    pub is_logged_in: bool,
    pub disabled: bool,
    pub pending_logout: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountSettings {
    #[serde(default)]
    pub auto_open_on_foreground: bool,
}

pub struct AccountCredentialStore {
    pub path: PathBuf,
    adapter: Arc<dyn DpapiAdapter>,
}

impl AccountCredentialStore {
    pub fn new(path: PathBuf, adapter: Option<Arc<dyn DpapiAdapter>>) -> Self {
        Self {
            path,
            adapter: adapter.unwrap_or_else(|| Arc::new(RealDpapiAdapter)),
        }
    }

    pub fn save(&self, credentials: &AccountCredentials) -> Result<(), ApiError> {
        let raw = serde_json::to_vec(credentials)
            .map_err(|e| ApiError::value(format!("Lỗi mã hóa phiên tài khoản: {e}")))?;
        let encrypted = self
            .adapter
            .protect(&raw)
            .map_err(|e| ApiError::value(e.to_string()))?;
        atomic_write_bytes(&self.path, &encrypted)
            .map_err(|e| ApiError::value(format!("Không ghi được phiên tài khoản: {e}")))
    }

    pub fn load(&self) -> Option<AccountCredentials> {
        if !self.path.exists() {
            return None;
        }
        let encrypted = fs::read(&self.path).ok()?;
        let decrypted = self.adapter.unprotect(&encrypted).ok()?;
        serde_json::from_slice(&decrypted).ok()
    }

    pub fn clear(&self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub struct AccountSettingsStore {
    pub path: PathBuf,
}

impl AccountSettingsStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn save(&self, settings: &AccountSettings) -> Result<(), String> {
        let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
        atomic_write_text(&self.path, &text).map_err(|e| e.to_string())
    }

    pub fn load(&self) -> AccountSettings {
        if !self.path.exists() {
            return AccountSettings::default();
        }
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }
}

fn now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64() * 1000.0)
        .unwrap_or(0.0)
}

pub struct AccountClient {
    pub base_url: String,
    pub credential_store: Arc<AccountCredentialStore>,
    pub settings_store: Option<Arc<AccountSettingsStore>>,
    session_lock: Mutex<()>,
}

impl AccountClient {
    pub fn new(
        base_url: &str,
        credential_store: Arc<AccountCredentialStore>,
        settings_store: Option<Arc<AccountSettingsStore>>,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            credential_store,
            settings_store,
            session_lock: Mutex::new(()),
        }
    }

    fn load_credentials(&self) -> Option<AccountCredentials> {
        let creds = self.credential_store.load()?;
        let stored_base = creds
            .base_url
            .as_deref()
            .unwrap_or(&self.base_url)
            .trim_end_matches('/');
        if stored_base == self.base_url {
            Some(creds)
        } else {
            None
        }
    }

    fn is_logged_in_creds(creds: &AccountCredentials) -> bool {
        if creds.disabled || creds.pending_logout {
            return false;
        }
        creds
            .access_token
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || creds
                .refresh_token
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
    }

    pub fn is_logged_in(&self) -> bool {
        self.load_credentials()
            .map(|c| Self::is_logged_in_creds(&c))
            .unwrap_or(false)
    }

    pub fn get_account_info(&self) -> Option<AccountInfo> {
        let creds = self.load_credentials()?;
        Some(AccountInfo {
            email: creds.email.clone(),
            access_token_expires_at: creds.access_token_expires_at,
            is_logged_in: Self::is_logged_in_creds(&creds),
            disabled: creds.disabled,
            pending_logout: creds.pending_logout,
        })
    }

    pub fn exchange(&self, code: &str, verifier: &str) -> Result<Value, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = self.load_credentials() {
            if existing.pending_logout {
                return Err(ApiError::value("Đang chờ VietSage xác nhận đăng xuất."));
            }
            if Self::is_logged_in_creds(&existing) {
                return Err(ApiError::value(
                    "Hãy đăng xuất tài khoản hiện tại trước khi đăng nhập lại.",
                ));
            }
        }
        let result = request_json(
            &format!("{}/api/auth/scanner/account/exchange", self.base_url),
            "POST",
            None,
            Some(&json!({ "code": code, "verifier": verifier })),
            10.0,
        )?;
        let creds = AccountCredentials {
            base_url: Some(self.base_url.clone()),
            access_token: result.get("accessToken").and_then(|v| v.as_str()).map(String::from),
            refresh_token: result.get("refreshToken").and_then(|v| v.as_str()).map(String::from),
            access_token_expires_at: result.get("accessTokenExpiresAt").and_then(|v| v.as_f64()),
            email: result.get("email").and_then(|v| v.as_str()).map(String::from),
            disabled: false,
            pending_logout: false,
            pending_refresh_idempotency_key: None,
        };
        self.credential_store.save(&creds)?;
        Ok(result)
    }

    pub fn refresh(&self) -> Result<Value, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.refresh_locked()
    }

    fn refresh_locked(&self) -> Result<Value, ApiError> {
        let mut creds = self
            .load_credentials()
            .ok_or_else(|| ApiError::value("Không có refreshToken để làm mới phiên"))?;
        let refresh_token = creds
            .refresh_token
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::value("Không có refreshToken để làm mới phiên"))?;

        let idempotency_key = match creds.pending_refresh_idempotency_key.clone() {
            Some(k) if !k.is_empty() => k,
            _ => {
                let k = Uuid::new_v4().to_string();
                creds.pending_refresh_idempotency_key = Some(k.clone());
                self.credential_store.save(&creds)?;
                k
            }
        };

        match request_json(
            &format!("{}/api/auth/scanner/account/refresh", self.base_url),
            "POST",
            None,
            Some(&json!({
                "refreshToken": refresh_token,
                "idempotencyKey": idempotency_key,
            })),
            10.0,
        ) {
            Ok(result) => {
                creds.base_url = Some(self.base_url.clone());
                creds.access_token = result
                    .get("accessToken")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                if let Some(rt) = result.get("refreshToken").and_then(|v| v.as_str()) {
                    creds.refresh_token = Some(rt.to_string());
                }
                creds.access_token_expires_at =
                    result.get("accessTokenExpiresAt").and_then(|v| v.as_f64());
                if let Some(em) = result.get("email").and_then(|v| v.as_str()) {
                    creds.email = Some(em.to_string());
                }
                creds.pending_refresh_idempotency_key = None;
                self.credential_store.save(&creds)?;
                Ok(result)
            }
            Err(err) => {
                if matches!(err.status, Some(401 | 403)) {
                    self.credential_store.clear();
                }
                Err(err)
            }
        }
    }

    pub fn logout(&self) -> bool {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.logout_locked()
    }

    fn logout_locked(&self) -> bool {
        let Some(mut creds) = self.load_credentials() else {
            return true;
        };
        if !creds.pending_logout {
            creds.disabled = true;
            creds.pending_logout = true;
            let _ = self.credential_store.save(&creds);
        }

        if let Some(ref token) = creds.access_token {
            match self.revoke_session(token) {
                Ok(_) => {
                    self.credential_store.clear();
                    return true;
                }
                Err(err) if err.status != Some(401) => return false,
                Err(_) => {}
            }
        }

        if creds.refresh_token.as_deref().map(|s| !s.is_empty()).unwrap_or(false) {
            match self.refresh_locked() {
                Ok(refreshed) => {
                    if let Some(tok) = refreshed.get("accessToken").and_then(|v| v.as_str()) {
                        if self.revoke_session(tok).is_err() {
                            return self.credential_store.load().is_none();
                        }
                    }
                }
                Err(_) => return self.credential_store.load().is_none(),
            }
        }

        self.credential_store.clear();
        true
    }

    fn revoke_session(&self, access_token: &str) -> Result<(), ApiError> {
        let resp = request_json(
            &format!("{}/api/auth/scanner/account", self.base_url),
            "DELETE",
            Some(access_token),
            None,
            10.0,
        )?;
        if resp.get("success") != Some(&Value::Bool(true)) {
            return Err(ApiError::value("VietSage chưa xác nhận đăng xuất."));
        }
        Ok(())
    }

    pub fn maintain_session(&self) {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(creds) = self.load_credentials() else {
            return;
        };
        if creds.pending_logout {
            let _ = self.logout_locked();
        } else if Self::is_logged_in_creds(&creds)
            && creds.refresh_token.is_some()
            && Self::access_expiring(&creds)
        {
            let _ = self.refresh_locked();
        }
    }

    fn access_expiring(creds: &AccountCredentials) -> bool {
        match creds.access_token_expires_at {
            Some(exp) => exp <= now_ms() + 60_000.0,
            None => true,
        }
    }

    pub fn get_web_ticket(&self) -> Result<String, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let creds = self
            .load_credentials()
            .filter(Self::is_logged_in_creds)
            .ok_or_else(|| ApiError::value("Tài khoản chưa đăng nhập hoặc đã đăng xuất"))?;
        let mut token = creds.access_token.clone().unwrap_or_default();
        let mut refreshed = false;
        if creds.refresh_token.is_some() && (token.is_empty() || Self::access_expiring(&creds)) {
            let r = self.refresh_locked()?;
            token = r
                .get("accessToken")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            refreshed = true;
        }
        let result = match request_json(
            &format!("{}/api/auth/scanner/account/web-ticket", self.base_url),
            "POST",
            Some(&token),
            None,
            10.0,
        ) {
            Ok(v) => v,
            Err(err) => {
                if refreshed || creds.refresh_token.is_none() || err.status != Some(401) {
                    return Err(err);
                }
                let r = self.refresh_locked()?;
                let next_tok = r.get("accessToken").and_then(|v| v.as_str()).unwrap_or("");
                request_json(
                    &format!("{}/api/auth/scanner/account/web-ticket", self.base_url),
                    "POST",
                    Some(next_tok),
                    None,
                    10.0,
                )?
            }
        };
        let url = result
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::value("Liên kết đăng nhập không hợp lệ"))?;
        self.validate_web_ticket_url(url)?;
        Ok(url.to_string())
    }

    pub fn validate_web_ticket_url(&self, raw_url: &str) -> Result<(), ApiError> {
        self.validate_web_ticket_url_with_dev(raw_url, is_local_dev_mode())
    }

    pub fn validate_web_ticket_url_with_dev(
        &self,
        raw_url: &str,
        local_dev: bool,
    ) -> Result<(), ApiError> {
        if raw_url != raw_url.trim() || raw_url.chars().any(|c| c.is_whitespace()) {
            return Err(ApiError::value("Liên kết đăng nhập không hợp lệ"));
        }
        let parsed = Url::parse(raw_url)
            .map_err(|_| ApiError::value("Liên kết đăng nhập không hợp lệ"))?;
        let base_parsed = Url::parse(&self.base_url)
            .map_err(|_| ApiError::value("Cấu hình máy chủ không hợp lệ"))?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(ApiError::value(
                "URL web-ticket không được chứa username hoặc password",
            ));
        }
        let parsed_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let expected_host = base_parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let scheme_allowed = parsed.scheme() == "https"
            || (local_dev && parsed.scheme() == "http" && is_local_dev_host(&parsed_host));
        if !scheme_allowed {
            return Err(ApiError::value("URL web-ticket phải sử dụng HTTPS"));
        }
        if parsed.scheme() != base_parsed.scheme() {
            return Err(ApiError::value(format!(
                "Giao thức URL ({}) không khớp với cấu hình trạm ({})",
                parsed.scheme(),
                base_parsed.scheme()
            )));
        }
        if parsed_host != expected_host {
            return Err(ApiError::value(format!(
                "Tên miền web-ticket '{parsed_host}' không khớp với máy chủ cấu hình '{expected_host}'"
            )));
        }
        if parsed.port() != base_parsed.port() {
            return Err(ApiError::value(format!(
                "Cổng web-ticket ({:?}) không khớp với máy chủ cấu hình ({:?})",
                parsed.port(),
                base_parsed.port()
            )));
        }

        let frag = parsed.fragment().unwrap_or("");
        let mut frag_map: HashMap<String, Vec<String>> = HashMap::new();
        for (k, v) in url::form_urlencoded::parse(frag.as_bytes()) {
            frag_map
                .entry(k.into_owned())
                .or_default()
                .push(v.into_owned());
        }
        let valid_frag = frag_map.len() == 1
            && frag_map
                .get("ticket")
                .is_some_and(|vals| vals.len() == 1 && TICKET_RE.is_match(&vals[0]));

        if parsed.path() != "/scanner/account/restore" || parsed.query().is_some() || !valid_frag {
            return Err(ApiError::value("Liên kết đăng nhập không hợp lệ"));
        }
        Ok(())
    }

    pub fn should_auto_open_on_foreground(&self, is_silent_boot: bool) -> bool {
        if is_silent_boot {
            return false;
        }
        self.settings_store
            .as_ref()
            .map(|s| s.load().auto_open_on_foreground)
            .unwrap_or(false)
    }
}
