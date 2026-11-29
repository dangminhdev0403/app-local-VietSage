//! User-scoped AppData directory, atomic writes, and safe one-time legacy migration.

use std::env;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::scanner::local_secrets::{dpapi_available, DpapiAdapter, RealDpapiAdapter};

pub const MIGRATION_MARKER: &str = ".migration_complete";
pub const DISCONNECT_MARKER: &str = ".workstation_disconnected";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn get_appdata_dir() -> PathBuf {
    if let Ok(custom) = env::var("VIETSAGE_RUNTIME_DIR") {
        if !custom.trim().is_empty() {
            let p = PathBuf::from(custom);
            let _ = fs::create_dir_all(&p);
            return p;
        }
    }
    let target = if let Ok(appdata) = env::var("APPDATA") {
        PathBuf::from(appdata).join("VietSage").join("Scanner")
    } else if let Ok(profile) = env::var("USERPROFILE") {
        PathBuf::from(profile)
            .join("AppData")
            .join("Roaming")
            .join("VietSage")
            .join("Scanner")
    } else {
        PathBuf::from(".runtime")
    };
    let _ = fs::create_dir_all(&target);
    target
}

pub fn atomic_write_bytes(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_path = path.with_file_name(format!("{file_name}.tmp_{}_{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut handle = File::create(&tmp_path)?;
        handle.write_all(data)?;
        handle.flush()?;
        handle.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // On Windows, fs::rename fails if target exists in older runtimes or when locked;
    // try rename first, fallback to remove+rename if needed.
    if let Err(first_err) = fs::rename(&tmp_path, path) {
        if path.exists() {
            let _ = fs::remove_file(path);
            if let Err(second_err) = fs::rename(&tmp_path, path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(second_err);
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(first_err);
        }
    }
    Ok(())
}

pub fn atomic_write_text(path: &Path, text: &str) -> io::Result<()> {
    atomic_write_bytes(path, text.as_bytes())
}

pub fn mark_explicit_disconnect(target_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(target_dir)?;
    atomic_write_text(&target_dir.join(DISCONNECT_MARKER), "1")
}

pub fn clear_disconnect_marker(target_dir: &Path) {
    let _ = fs::remove_file(target_dir.join(DISCONNECT_MARKER));
}

pub fn migrate_legacy_data(
    target_dir: &Path,
    adapter: Option<Arc<dyn DpapiAdapter>>,
    legacy_candidates: Option<Vec<PathBuf>>,
) -> bool {
    let _ = fs::create_dir_all(target_dir);

    if target_dir.join(DISCONNECT_MARKER).exists() {
        return false;
    }
    if target_dir.join(MIGRATION_MARKER).exists() {
        return false;
    }

    let target_dpapi = target_dir.join("workstation.dpapi");
    let target_json = target_dir.join("workstation.json");

    if target_dpapi.exists() {
        let _ = atomic_write_text(&target_dir.join(MIGRATION_MARKER), "1");
        return false;
    }

    let candidates = legacy_candidates.unwrap_or_else(|| {
        let mut list = Vec::new();
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                list.push(dir.join(".runtime"));
            }
        }
        if let Ok(cwd) = env::current_dir() {
            list.push(cwd.join(".runtime"));
        }
        list
    });

    let adapter: Option<Arc<dyn DpapiAdapter>> = adapter.or_else(|| {
        if dpapi_available() {
            Some(Arc::new(RealDpapiAdapter))
        } else {
            None
        }
    });

    let canonical_target = fs::canonicalize(target_dir).ok();

    for legacy_dir in candidates {
        if !legacy_dir.is_dir() {
            continue;
        }
        if let (Some(ct), Ok(cl)) = (&canonical_target, fs::canonicalize(&legacy_dir)) {
            if ct == &cl {
                continue;
            }
        }

        let legacy_dpapi = legacy_dir.join("workstation.dpapi");
        let legacy_json = legacy_dir.join("workstation.json");

        if !legacy_dpapi.is_file() {
            continue;
        }

        let dpapi_bytes = match fs::read(&legacy_dpapi) {
            Ok(b) if !b.is_empty() => b,
            _ => continue,
        };

        if let Some(ref ad) = adapter {
            match ad.unprotect(&dpapi_bytes) {
                Ok(decrypted) if !decrypted.is_empty() => {}
                _ => continue,
            }
        }

        let mut json_text: Option<String> = None;
        if legacy_json.is_file() {
            if let Ok(raw) = fs::read_to_string(&legacy_json) {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if parsed.as_object().and_then(|o| o.get("baseUrl")).is_some() {
                        json_text = Some(raw);
                    }
                }
            }
        }

        if atomic_write_bytes(&target_dpapi, &dpapi_bytes).is_err() {
            continue;
        }
        if let Some(ref jt) = json_text {
            let _ = atomic_write_text(&target_json, jt);
        }
        let _ = atomic_write_text(&target_dir.join(MIGRATION_MARKER), "1");
        return true;
    }

    let _ = atomic_write_text(&target_dir.join(MIGRATION_MARKER), "1");
    false
}
