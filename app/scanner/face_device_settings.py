import ipaddress
import json
import os
import threading
from pathlib import Path

from local_secrets import DpapiSecretStore, SecretStoreUnavailable


class FaceDeviceSettingsStore:
    """
    Atomic JSON store for non-secret face device settings, plus DPAPI user-scoped
    encrypted communication key per device stored under .runtime.
    """

    def __init__(self, json_path=None):
        if json_path is None:
            root = Path(__file__).resolve().parent.parent
            json_path = root / ".runtime" / "face_devices.json"
        self.path = Path(json_path)
        self.runtime_dir = self.path.parent
        self._lock = threading.Lock()

    def _get_key_file(self, device_id: str) -> Path:
        safe_id = "".join(c for c in device_id if c.isalnum() or c in ("-", "_"))
        return self.runtime_dir / f"face_device_{safe_id}.dpapi"

    def _get_secret_store(self, device_id: str) -> DpapiSecretStore:
        key_file = self._get_key_file(device_id)
        store = DpapiSecretStore()

        if key_file.exists():
            store._blob = key_file.read_bytes()
        return store

    def _save_secret_key(self, device_id: str, key_str: str) -> None:
        key_file = self._get_key_file(device_id)
        store = self._get_secret_store(device_id)
        store.protect(key_str)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        temporary = key_file.with_suffix(".tmp")
        with temporary.open("wb") as handle:
            handle.write(store._blob)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, key_file)

    def has_communication_key(self, device_id: str) -> bool:
        key_file = self._get_key_file(device_id)
        return key_file.exists() and key_file.stat().st_size > 0

    def get_communication_key(self, device_id: str) -> str:
        if not self.has_communication_key(device_id):
            return "0"
        try:
            value = self._get_secret_store(device_id).unprotect()
            return value.decode("utf-8") if value else "0"
        except Exception:
            return "0"

    def _validate_ip(self, ip: str) -> str:
        s = str(ip or "").strip()
        try:
            ipaddress.ip_address(s)
            return s
        except ValueError:
            raise ValueError(f"Địa chỉ IP không hợp lệ: {ip!r}")

    def _validate_port(self, port: int, label: str) -> int:
        try:
            p = int(port)
            if 1 <= p <= 65535:
                return p
        except (TypeError, ValueError):
            pass
        raise ValueError(f"Cổng {label} phải là số nguyên từ 1 đến 65535")

    def save_device(
        self,
        device_id: str,
        name: str,
        ip: str,
        tcp_port: int = 4370,
        push_port: int = 18081,
        communication_key: str = None,
    ) -> dict:
        dev_id = str(device_id or "").strip()
        if not dev_id:
            raise ValueError("Mã/Serial thiết bị không được để trống")

        clean_name = str(name or "").strip() or dev_id
        valid_ip = self._validate_ip(ip)
        valid_tcp = self._validate_port(tcp_port, "TCP")
        valid_push = self._validate_port(push_port, "PUSH")

        with self._lock:
            devices = self._load_json_unlocked()
            devices[dev_id] = {
                "deviceId": dev_id,
                "name": clean_name,
                "ip": valid_ip,
                "tcpPort": valid_tcp,
                "pushPort": valid_push,
            }
            self._save_json_unlocked(devices)

        if communication_key is not None and str(communication_key).strip():
            self._save_secret_key(dev_id, str(communication_key).strip())

        return self.get_device(dev_id)

    def _load_json_unlocked(self) -> dict:
        if not self.path.exists():
            return {}
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_json_unlocked(self, data: dict) -> None:
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self.path)

    def get_device(self, device_id: str) -> dict:
        dev_id = str(device_id or "").strip()
        with self._lock:
            devices = self._load_json_unlocked()
            data = devices.get(dev_id)
            if not data:
                return None
            result = dict(data)
            result["hasCommunicationKey"] = self.has_communication_key(dev_id)
            return result

    def list_devices(self) -> list:
        with self._lock:
            devices = self._load_json_unlocked()
            results = []
            for dev_id, data in devices.items():
                res = dict(data)
                res["hasCommunicationKey"] = self.has_communication_key(dev_id)
                results.append(res)
            return results
