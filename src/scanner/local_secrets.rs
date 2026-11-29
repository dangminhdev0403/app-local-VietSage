//! Windows user-scoped DPAPI secret adapter.
//!
//! Rules:
//! - Windows only, user scope (`CRYPTPROTECT_UI_FORBIDDEN = 0x1`).
//! - No plaintext fallback under any circumstance.
//! - Never log, print, or return plaintext secrets in errors.
//! - Injectable `DpapiAdapter` trait for deterministic unit testing.

use std::fmt;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct SecretStoreError(pub String);

impl fmt::Display for SecretStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for SecretStoreError {}

pub trait DpapiAdapter: Send + Sync {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecretStoreError>;
    fn unprotect(&self, blob: &[u8]) -> Result<Vec<u8>, SecretStoreError>;
}

pub fn dpapi_available() -> bool {
    cfg!(windows)
}

#[cfg(windows)]
pub fn dpapi_protect(plaintext: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    let mut input_buf = plaintext.to_vec();
    let src = CRYPT_INTEGER_BLOB {
        cbData: input_buf.len() as u32,
        pbData: input_buf.as_mut_ptr(),
    };
    let mut dst = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `src` points to `input_buf` which remains valid for the duration of the call,
    // and `dst` is a stack-allocated output `CRYPT_INTEGER_BLOB` filled by `CryptProtectData`.
    let ok = unsafe {
        CryptProtectData(
            &src,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut dst,
        )
    };

    // Wipe input plaintext buffer
    for b in &mut input_buf {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8` inside `input_buf`.
        unsafe { ptr::write_volatile(b, 0) };
    }

    if ok == 0 {
        return Err(SecretStoreError("CryptProtectData failed".to_string()));
    }

    // SAFETY: `CryptProtectData` succeeded and returned a valid heap buffer of `dst.cbData` bytes.
    let result = unsafe { std::slice::from_raw_parts(dst.pbData, dst.cbData as usize).to_vec() };
    if !dst.pbData.is_null() {
        // SAFETY: `dst.pbData` was allocated by `CryptProtectData` with `dst.cbData` bytes and must
        // be zeroed and released with `LocalFree`.
        unsafe {
            ptr::write_bytes(dst.pbData, 0, dst.cbData as usize);
            LocalFree(dst.pbData as _);
        }
    }
    Ok(result)
}

#[cfg(not(windows))]
pub fn dpapi_protect(_plaintext: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
    Err(SecretStoreError(
        "DPAPI not available: running on non-Windows platform".to_string(),
    ))
}

#[cfg(windows)]
pub fn dpapi_unprotect(blob: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
    use std::ptr;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows_sys::Win32::Foundation::LocalFree;

    let mut input_buf = blob.to_vec();
    let src = CRYPT_INTEGER_BLOB {
        cbData: input_buf.len() as u32,
        pbData: input_buf.as_mut_ptr(),
    };
    let mut dst = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    // SAFETY: `src` points to `input_buf` which remains valid for the duration of the call,
    // and `dst` is a stack-allocated output `CRYPT_INTEGER_BLOB` filled by `CryptUnprotectData`.
    let ok = unsafe {
        CryptUnprotectData(
            &src,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut dst,
        )
    };

    if ok == 0 {
        return Err(SecretStoreError("CryptUnprotectData failed".to_string()));
    }

    // SAFETY: `CryptUnprotectData` succeeded and returned a valid heap buffer of `dst.cbData` bytes.
    let result = unsafe { std::slice::from_raw_parts(dst.pbData, dst.cbData as usize).to_vec() };
    if !dst.pbData.is_null() {
        // SAFETY: `dst.pbData` was allocated by `CryptUnprotectData` with `dst.cbData` bytes and
        // must be zeroed and released with `LocalFree`.
        unsafe {
            ptr::write_bytes(dst.pbData, 0, dst.cbData as usize);
            LocalFree(dst.pbData as _);
        }
    }
    Ok(result)
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(_blob: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
    Err(SecretStoreError(
        "DPAPI not available: running on non-Windows platform".to_string(),
    ))
}

#[derive(Debug, Default, Clone)]
pub struct RealDpapiAdapter;

impl DpapiAdapter for RealDpapiAdapter {
    fn protect(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
        dpapi_protect(plaintext)
    }

    fn unprotect(&self, blob: &[u8]) -> Result<Vec<u8>, SecretStoreError> {
        dpapi_unprotect(blob)
    }
}

pub struct DpapiSecretStore {
    adapter: Arc<dyn DpapiAdapter>,
    blob: Mutex<Option<Vec<u8>>>,
}

impl DpapiSecretStore {
    pub fn new(adapter: Option<Arc<dyn DpapiAdapter>>) -> Result<Self, SecretStoreError> {
        let adapter = match adapter {
            Some(a) => a,
            None => {
                if !dpapi_available() {
                    return Err(SecretStoreError(
                        "DpapiSecretStore requires Windows; use a test adapter or run on Windows"
                            .to_string(),
                    ));
                }
                Arc::new(RealDpapiAdapter)
            }
        };
        Ok(Self {
            adapter,
            blob: Mutex::new(None),
        })
    }

    pub fn set_encrypted_blob(&self, blob: Vec<u8>) {
        if let Ok(mut guard) = self.blob.lock() {
            *guard = Some(blob);
        }
    }

    pub fn get_encrypted_blob(&self) -> Option<Vec<u8>> {
        self.blob.lock().ok().and_then(|g| g.clone())
    }

    pub fn protect(&self, plaintext: &str) -> Result<(), SecretStoreError> {
        let encrypted = self.adapter.protect(plaintext.as_bytes())?;
        if let Ok(mut guard) = self.blob.lock() {
            *guard = Some(encrypted);
        }
        Ok(())
    }

    pub fn unprotect(&self) -> Result<Option<Vec<u8>>, SecretStoreError> {
        let blob = self.blob.lock().ok().and_then(|g| g.clone());
        match blob {
            None => Ok(None),
            Some(b) => self.adapter.unprotect(&b).map(Some),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.blob.lock().map(|g| g.is_some()).unwrap_or(false)
    }
}
