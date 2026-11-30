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

pub const FEATURE_CCCD_SCANNER: &str = "frontdesk.hn2n_cccd_scanner";
pub const FEATURE_CAMERA_INTEGRATION: &str = "frontdesk.camera_integration";

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountHotelInfo {
    pub id: String,
    pub code: Option<String>,
    pub name: String,
    #[serde(default)]
    pub enabled_features: Vec<String>,
    #[serde(default)]
    pub can_use_scanner: bool,
    #[serde(default)]
    pub can_use_camera: bool,
    #[serde(default)]
    pub bound: bool,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub bound_by_current_session: bool,
    pub bound_by_email: Option<String>,
    pub bound_by_role_name: Option<String>,
}

impl AccountHotelInfo {
    pub fn has_scanner(&self) -> bool {
        self.can_use_scanner || self.enabled_features.iter().any(|f| f == FEATURE_CCCD_SCANNER)
    }

    pub fn has_camera(&self) -> bool {
        self.can_use_camera
            || self
                .enabled_features
                .iter()
                .any(|f| f == FEATURE_CAMERA_INTEGRATION)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BindWorkstationResult {
    pub token: String,
    pub hotel_id: String,
    pub hotel_name: Option<String>,
    pub workstation_id: String,
    #[serde(default)]
    pub enabled_features: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccountCredentials {
    pub base_url: Option<String>,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub access_token_expires_at: Option<f64>,
    pub email: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub role_code: Option<String>,
    #[serde(default)]
    pub role_name: Option<String>,
    #[serde(default)]
    pub trusted_web_handoff: bool,
    #[serde(default)]
    pub selected_hotel_id: Option<String>,
    #[serde(default)]
    pub hotels: Vec<AccountHotelInfo>,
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
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub full_name: Option<String>,
    pub role_code: Option<String>,
    pub role_name: Option<String>,
    pub trusted_web_handoff: bool,
    pub selected_hotel_id: Option<String>,
    pub hotels: Vec<AccountHotelInfo>,
}

impl AccountInfo {
    pub fn hotel_for(&self, preferred_hotel_id: Option<&str>) -> Option<&AccountHotelInfo> {
        if let Some(id) = preferred_hotel_id {
            if let Some(found) = self.hotels.iter().find(|h| h.id == id) {
                return Some(found);
            }
        }
        if let Some(id) = self.selected_hotel_id.as_deref() {
            if let Some(found) = self.hotels.iter().find(|h| h.id == id) {
                return Some(found);
            }
        }
        self.hotels.first()
    }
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
    local_dev_override: Option<bool>,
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
            local_dev_override: None,
            session_lock: Mutex::new(()),
        }
    }

    pub fn new_with_local_dev(
        base_url: &str,
        credential_store: Arc<AccountCredentialStore>,
        settings_store: Option<Arc<AccountSettingsStore>>,
        local_dev: bool,
    ) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            credential_store,
            settings_store,
            local_dev_override: Some(local_dev),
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

    fn to_account_info(creds: &AccountCredentials) -> AccountInfo {
        AccountInfo {
            email: creds.email.clone(),
            access_token_expires_at: creds.access_token_expires_at,
            is_logged_in: Self::is_logged_in_creds(creds),
            disabled: creds.disabled,
            pending_logout: creds.pending_logout,
            user_id: creds.user_id.clone(),
            session_id: creds.session_id.clone(),
            full_name: creds.full_name.clone(),
            role_code: creds.role_code.clone(),
            role_name: creds.role_name.clone(),
            trusted_web_handoff: creds.trusted_web_handoff,
            selected_hotel_id: creds.selected_hotel_id.clone(),
            hotels: creds.hotels.clone(),
        }
    }

    fn apply_context_fields(creds: &mut AccountCredentials, result: &Value) {
        if let Some(v) = result.get("email").and_then(|v| v.as_str()) {
            creds.email = Some(v.to_string());
        }
        if let Some(v) = result.get("userId").and_then(|v| v.as_str()) {
            creds.user_id = Some(v.to_string());
        }
        if let Some(v) = result.get("sessionId").and_then(|v| v.as_str()) {
            creds.session_id = Some(v.to_string());
        }
        if let Some(v) = result.get("fullName") {
            creds.full_name = v.as_str().map(String::from);
        }
        if let Some(v) = result.get("roleCode").and_then(|v| v.as_str()) {
            creds.role_code = Some(v.to_string());
        }
        if let Some(v) = result.get("roleName").and_then(|v| v.as_str()) {
            creds.role_name = Some(v.to_string());
        }
        if let Some(v) = result.get("trustedWebHandoff").and_then(|v| v.as_bool()) {
            creds.trusted_web_handoff = v;
        }
        if let Some(hotels_val) = result.get("hotels") {
            if let Ok(hotels) = serde_json::from_value::<Vec<AccountHotelInfo>>(hotels_val.clone())
            {
                creds.hotels = hotels;
                Self::reconcile_selected_hotel(creds);
            }
        }
    }

    fn reconcile_selected_hotel(creds: &mut AccountCredentials) {
        let valid_current = creds
            .selected_hotel_id
            .as_deref()
            .is_some_and(|sel| creds.hotels.iter().any(|h| h.id == sel));
        if !valid_current {
            creds.selected_hotel_id = creds
                .hotels
                .iter()
                .find(|h| h.bound_by_current_session)
                .or_else(|| creds.hotels.iter().find(|h| h.bound))
                .or_else(|| creds.hotels.first())
                .map(|h| h.id.clone());
        }
    }

    pub fn get_account_info(&self) -> Option<AccountInfo> {
        let creds = self.load_credentials()?;
        Some(Self::to_account_info(&creds))
    }

    fn prepare_fresh_login_locked(&self) -> Result<(), ApiError> {
        if let Some(existing) = self.load_credentials() {
            if Self::is_logged_in_creds(&existing) {
                return Err(ApiError::value(
                    "Vui lòng đăng xuất tài khoản hiện tại trước khi đăng nhập tài khoản khác.",
                ));
            }
            if existing.pending_logout || existing.disabled {
                // Best-effort revoke old session if server is reachable now, then always allow new login.
                let _ = self.logout_locked();
                self.credential_store.clear();
            }
        }
        Ok(())
    }

    pub fn login_with_password(&self, email: &str, password: &str) -> Result<AccountInfo, ApiError> {
        self.login_with_password_with_consent(email, password, true)
    }

    pub fn login_with_password_with_consent(
        &self,
        email: &str,
        password: &str,
        trusted_consent: bool,
    ) -> Result<AccountInfo, ApiError> {
        let trimmed_email = email.trim();
        if trimmed_email.is_empty() {
            return Err(ApiError::value("Vui lòng nhập email VietSage."));
        }
        if password.is_empty() {
            return Err(ApiError::value("Vui lòng nhập mật khẩu."));
        }
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.prepare_fresh_login_locked()?;
        let result = request_json(
            &format!("{}/api/auth/scanner/account/login", self.base_url),
            "POST",
            None,
            Some(&json!({
                "email": trimmed_email,
                "password": password,
                "trustedConsent": trusted_consent,
            })),
            10.0,
        )?;
        let mut creds = AccountCredentials {
            base_url: Some(self.base_url.clone()),
            access_token: result
                .get("accessToken")
                .and_then(|v| v.as_str())
                .map(String::from),
            refresh_token: result
                .get("refreshToken")
                .and_then(|v| v.as_str())
                .map(String::from),
            access_token_expires_at: result.get("accessTokenExpiresAt").and_then(|v| v.as_f64()),
            disabled: false,
            pending_logout: false,
            pending_refresh_idempotency_key: None,
            ..Default::default()
        };
        Self::apply_context_fields(&mut creds, &result);
        self.credential_store.save(&creds)?;
        Ok(Self::to_account_info(&creds))
    }

    pub fn exchange(&self, code: &str, verifier: &str) -> Result<Value, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.prepare_fresh_login_locked()?;
        let result = request_json(
            &format!("{}/api/auth/scanner/account/exchange", self.base_url),
            "POST",
            None,
            Some(&json!({ "code": code, "verifier": verifier })),
            10.0,
        )?;
        let mut creds = AccountCredentials {
            base_url: Some(self.base_url.clone()),
            access_token: result
                .get("accessToken")
                .and_then(|v| v.as_str())
                .map(String::from),
            refresh_token: result
                .get("refreshToken")
                .and_then(|v| v.as_str())
                .map(String::from),
            access_token_expires_at: result.get("accessTokenExpiresAt").and_then(|v| v.as_f64()),
            trusted_web_handoff: true,
            disabled: false,
            pending_logout: false,
            pending_refresh_idempotency_key: None,
            ..Default::default()
        };
        Self::apply_context_fields(&mut creds, &result);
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
                if matches!(err.status, Some(400 | 401 | 403 | 404)) {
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
                Err(err) if matches!(err.status, Some(400 | 403 | 404)) => {
                    self.credential_store.clear();
                    return true;
                }
                Err(err) if err.status != Some(401) => return false,
                Err(_) => {}
            }
        }

        if creds
            .refresh_token
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false)
        {
            match self.refresh_locked() {
                Ok(refreshed) => {
                    if let Some(tok) = refreshed.get("accessToken").and_then(|v| v.as_str())
                        && let Err(err) = self.revoke_session(tok)
                    {
                        if matches!(err.status, Some(400 | 401 | 403 | 404)) {
                            self.credential_store.clear();
                            return true;
                        }
                        return self.credential_store.load().is_none();
                    }
                }
                Err(err) => {
                    if matches!(err.status, Some(400..=499)) {
                        self.credential_store.clear();
                        return true;
                    }
                    return self.credential_store.load().is_none();
                }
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
            return Err(ApiError::value(
                "Máy chủ VietSage chưa xác nhận thu hồi phiên đăng nhập.",
            ));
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

    fn with_valid_access_token_locked<F>(
        &self,
        op: F,
    ) -> Result<(AccountCredentials, Value), ApiError>
    where
        F: Fn(&str) -> Result<Value, ApiError>,
    {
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
        let result = match op(&token) {
            Ok(v) => v,
            Err(err) => {
                if refreshed || creds.refresh_token.is_none() || err.status != Some(401) {
                    if err.status == Some(401) {
                        self.credential_store.clear();
                    }
                    return Err(err);
                }
                let r = self.refresh_locked()?;
                let next_tok = r.get("accessToken").and_then(|v| v.as_str()).unwrap_or("");
                match op(next_tok) {
                    Ok(v) => v,
                    Err(retry_err) => {
                        if retry_err.status == Some(401) {
                            self.credential_store.clear();
                        }
                        return Err(retry_err);
                    }
                }
            }
        };
        let latest = self
            .load_credentials()
            .filter(Self::is_logged_in_creds)
            .unwrap_or(creds);
        Ok((latest, result))
    }

    pub fn fetch_account_context(&self) -> Result<AccountInfo, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let url = format!("{}/api/auth/scanner/account/context", self.base_url);
        let (mut creds, result) =
            self.with_valid_access_token_locked(|tok| request_json(&url, "GET", Some(tok), None, 10.0))?;
        Self::apply_context_fields(&mut creds, &result);
        self.credential_store.save(&creds)?;
        Ok(Self::to_account_info(&creds))
    }

    pub fn bind_workstation(
        &self,
        hotel_id: &str,
        replace_existing: bool,
    ) -> Result<BindWorkstationResult, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let url = format!("{}/api/auth/scanner/account/workstation/bind", self.base_url);
        let body = json!({
            "hotelId": hotel_id,
            "replaceExisting": replace_existing,
        });
        let (mut creds, result) = self.with_valid_access_token_locked(|tok| {
            request_json(&url, "POST", Some(tok), Some(&body), 10.0)
        })?;
        let bound: BindWorkstationResult = serde_json::from_value(result).map_err(|e| {
            ApiError::value(format!("Phản hồi kết nối trạm từ VietSage không hợp lệ: {e}"))
        })?;
        creds.selected_hotel_id = Some(bound.hotel_id.clone());
        let has_scanner = bound
            .enabled_features
            .iter()
            .any(|f| f == FEATURE_CCCD_SCANNER);
        let has_camera = bound
            .enabled_features
            .iter()
            .any(|f| f == FEATURE_CAMERA_INTEGRATION);
        if let Some(hotel) = creds.hotels.iter_mut().find(|h| h.id == bound.hotel_id) {
            hotel.enabled_features.clone_from(&bound.enabled_features);
            hotel.can_use_scanner = has_scanner;
            hotel.can_use_camera = has_camera;
            hotel.bound = true;
            hotel.online = true;
            hotel.bound_by_current_session = true;
            hotel.bound_by_email.clone_from(&creds.email);
            hotel.bound_by_role_name.clone_from(&creds.role_name);
        } else {
            creds.hotels.push(AccountHotelInfo {
                id: bound.hotel_id.clone(),
                code: None,
                name: bound
                    .hotel_name
                    .clone()
                    .unwrap_or_else(|| bound.hotel_id.clone()),
                enabled_features: bound.enabled_features.clone(),
                can_use_scanner: has_scanner,
                can_use_camera: has_camera,
                bound: true,
                online: true,
                bound_by_current_session: true,
                bound_by_email: creds.email.clone(),
                bound_by_role_name: creds.role_name.clone(),
            });
        }
        self.credential_store.save(&creds)?;
        Ok(bound)
    }

    pub fn set_selected_hotel_id(&self, hotel_id: &str) -> Result<AccountInfo, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut creds = self
            .load_credentials()
            .filter(Self::is_logged_in_creds)
            .ok_or_else(|| ApiError::value("Tài khoản chưa đăng nhập hoặc đã đăng xuất"))?;
        if !creds.hotels.iter().any(|h| h.id == hotel_id) {
            return Err(ApiError::value("Khách sạn không thuộc phạm vi tài khoản hiện tại."));
        }
        creds.selected_hotel_id = Some(hotel_id.to_string());
        self.credential_store.save(&creds)?;
        Ok(Self::to_account_info(&creds))
    }

    pub fn update_hotel_features(&self, hotel_id: &str, features: &[String]) {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut creds) = self.load_credentials() else {
            return;
        };
        if let Some(hotel) = creds.hotels.iter_mut().find(|h| h.id == hotel_id) {
            let next_scanner = features.iter().any(|f| f == FEATURE_CCCD_SCANNER);
            let next_camera = features.iter().any(|f| f == FEATURE_CAMERA_INTEGRATION);
            if hotel.enabled_features == features
                && hotel.can_use_scanner == next_scanner
                && hotel.can_use_camera == next_camera
            {
                return;
            }
            hotel.enabled_features = features.to_vec();
            hotel.can_use_scanner = next_scanner;
            hotel.can_use_camera = next_camera;
            let _ = self.credential_store.save(&creds);
        }
    }

    pub fn get_web_ticket(&self) -> Result<String, ApiError> {
        let _guard = self
            .session_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let url = format!("{}/api/auth/scanner/account/web-ticket", self.base_url);
        let (_creds, result) = self.with_valid_access_token_locked(|tok| {
            request_json(&url, "POST", Some(tok), None, 10.0)
        })?;
        let ticket_url = result
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ApiError::value("Liên kết đăng nhập không hợp lệ"))?;
        self.validate_web_ticket_url(ticket_url)?;
        Ok(ticket_url.to_string())
    }

    pub fn validate_web_ticket_url(&self, raw_url: &str) -> Result<(), ApiError> {
        let local_dev = self.local_dev_override.unwrap_or_else(is_local_dev_mode);
        self.validate_web_ticket_url_with_dev(raw_url, local_dev)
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
