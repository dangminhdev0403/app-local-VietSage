//! Atomic JSON store for face device settings + per-device DPAPI communication keys.

use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::scanner::local_secrets::{DpapiAdapter, DpapiSecretStore};
use crate::scanner::local_storage::atomic_write_bytes;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaceDeviceConfig {
    pub device_id: String,
    pub name: String,
    pub ip: String,
    pub tcp_port: u16,
    pub push_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_communication_key: Option<bool>,
}

pub struct FaceDeviceSettingsStore {
    path: PathBuf,
    runtime_dir: PathBuf,
    lock: Mutex<()>,
    adapter: Option<Arc<dyn DpapiAdapter>>,
}

impl FaceDeviceSettingsStore {
    pub fn new(json_path: PathBuf, adapter: Option<Arc<dyn DpapiAdapter>>) -> Self {
        let runtime_dir = json_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(".runtime"));
        Self {
            path: json_path,
            runtime_dir,
            lock: Mutex::new(()),
            adapter,
        }
    }

    fn key_file(&self, device_id: &str) -> PathBuf {
        let safe_id: String = device_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        self.runtime_dir.join(format!("face_device_{safe_id}.dpapi"))
    }

    fn save_secret_key(&self, device_id: &str, key_str: &str) -> Result<(), String> {
        let store = DpapiSecretStore::new(self.adapter.clone()).map_err(|e| e.to_string())?;
        store.protect(key_str).map_err(|e| e.to_string())?;
        let blob = store
            .get_encrypted_blob()
            .ok_or_else(|| "Không tạo được dữ liệu DPAPI".to_string())?;
        atomic_write_bytes(&self.key_file(device_id), &blob).map_err(|e| e.to_string())
    }

    pub fn has_communication_key(&self, device_id: &str) -> bool {
        let file = self.key_file(device_id);
        fs::metadata(file).map(|m| m.len() > 0).unwrap_or(false)
    }

    pub fn get_communication_key(&self, device_id: &str) -> String {
        if !self.has_communication_key(device_id) {
            return "0".to_string();
        }
        let Ok(bytes) = fs::read(self.key_file(device_id)) else {
            return "0".to_string();
        };
        let Ok(store) = DpapiSecretStore::new(self.adapter.clone()) else {
            return "0".to_string();
        };
        store.set_encrypted_blob(bytes);
        match store.unprotect() {
            Ok(Some(plain)) => String::from_utf8(plain).unwrap_or_else(|_| "0".to_string()),
            _ => "0".to_string(),
        }
    }

    fn validate_ip(ip: &str) -> Result<String, String> {
        let s = ip.trim();
        s.parse::<IpAddr>()
            .map(|_| s.to_string())
            .map_err(|_| format!("Địa chỉ IP không hợp lệ: '{ip}'"))
    }

    fn validate_port(port: i64, label: &str) -> Result<u16, String> {
        if (1..=65535).contains(&port) {
            Ok(port as u16)
        } else {
            Err(format!("Cổng {label} phải là số nguyên từ 1 đến 65535"))
        }
    }

    fn load_map_unlocked(&self) -> BTreeMap<String, FaceDeviceConfig> {
        if !self.path.exists() {
            return BTreeMap::new();
        }
        fs::read_to_string(&self.path)
            .ok()
            .and_then(|txt| serde_json::from_str(&txt).ok())
            .unwrap_or_default()
    }

    fn save_map_unlocked(&self, data: &BTreeMap<String, FaceDeviceConfig>) -> Result<(), String> {
        let mut clean = BTreeMap::new();
        for (k, v) in data {
            let mut copy = v.clone();
            copy.has_communication_key = None;
            clean.insert(k.clone(), copy);
        }
        let json = serde_json::to_string_pretty(&clean).map_err(|e| e.to_string())?;
        atomic_write_bytes(&self.path, json.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn save_device(
        &self,
        device_id: &str,
        name: Option<&str>,
        ip: &str,
        tcp_port: i64,
        push_port: i64,
        communication_key: Option<&str>,
    ) -> Result<FaceDeviceConfig, String> {
        let dev_id = device_id.trim();
        if dev_id.is_empty() {
            return Err("Mã/Serial thiết bị không được để trống".to_string());
        }
        let clean_name = name
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(dev_id)
            .to_string();
        let valid_ip = Self::validate_ip(ip)?;
        let valid_tcp = Self::validate_port(tcp_port, "TCP")?;
        let valid_push = Self::validate_port(push_port, "PUSH")?;

        {
            let _guard = self
                .lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut devices = self.load_map_unlocked();
            devices.insert(
                dev_id.to_string(),
                FaceDeviceConfig {
                    device_id: dev_id.to_string(),
                    name: clean_name,
                    ip: valid_ip,
                    tcp_port: valid_tcp,
                    push_port: valid_push,
                    has_communication_key: None,
                },
            );
            self.save_map_unlocked(&devices)?;
        }

        if let Some(key) = communication_key {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                self.save_secret_key(dev_id, trimmed)?;
            }
        }

        self.get_device(dev_id)
            .ok_or_else(|| "Không đọc lại được cấu hình thiết bị".to_string())
    }

    pub fn get_device(&self, device_id: &str) -> Option<FaceDeviceConfig> {
        let dev_id = device_id.trim();
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let devices = self.load_map_unlocked();
        devices.get(dev_id).map(|d| {
            let mut res = d.clone();
            res.has_communication_key = Some(self.has_communication_key(dev_id));
            res
        })
    }

    pub fn list_devices(&self) -> Vec<FaceDeviceConfig> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let devices = self.load_map_unlocked();
        devices
            .into_iter()
            .map(|(dev_id, mut d)| {
                d.has_communication_key = Some(self.has_communication_key(&dev_id));
                d
            })
            .collect()
    }
}
