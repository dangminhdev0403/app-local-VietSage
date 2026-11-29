import ipaddress
import json
import os
import secrets
import socket
import subprocess
import threading
import time
import webbrowser
from datetime import datetime
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from account_client import AccountClient, AccountCredentialStore, AccountSettingsStore
from face_device_settings import FaceDeviceSettingsStore
from headless_scanner import HeadlessScannerEngine
from local_storage import (
    atomic_write_text,
    clear_disconnect_marker,
    get_appdata_dir,
    mark_explicit_disconnect,
    migrate_legacy_data,
)
from pkce_flow import build_account_connect_flow, build_device_connect_flow
from security_push_protocol import validate_jpeg, validate_pin
from security_push_server import SecurityPushServer
from security_push_store import SecurityPushStore
from workstation_client import WorkstationAgent, WorkstationCredentialStore, request_json

import sys
import io

try:
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()
except Exception:
    pass

ROOT = Path(__file__).resolve().parent
MAX_JSON = 1_048_576
DEFAULT_BASE_URL = "https://vietsage.com"

def _resolve_static_dir() -> Path:
    candidates = []
    if getattr(sys, "frozen", False):
        base = Path(sys._MEIPASS)
        candidates.extend([base / "app", base])
    here = Path(__file__).resolve().parent
    candidates.extend([here, here / "app", here.parent / "app"])
    for c in candidates:
        if (c / "index.html").is_file():
            return c
    return here

STATIC_DIR = _resolve_static_dir()

# Use user-scoped AppData storage as canonical location, with legacy migration
RUNTIME = get_appdata_dir()
migrate_legacy_data(RUNTIME)

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8765
_command_lock = threading.Lock()
_workstation_lock = threading.RLock()
_account_flow_lock = threading.RLock()
_plugin_lock = threading.Lock()
_face_provision_lock = threading.Lock()
_pending_command = None
_agent = None
_plugin_process = None
_workstation_flow = None
_account_flow = None
_workstation_flow_error = None
_account_flow_error = None

FACE_SETTINGS = FaceDeviceSettingsStore(RUNTIME / "face_devices.json")
PUSH_STORE = SecurityPushStore(str(RUNTIME / "security_push.db"))
PUSH_SERVER = SecurityPushServer(store=PUSH_STORE)


class WorkstationSettingsStore:
    def __init__(self, path):
        self.path = Path(path)

    @staticmethod
    def validate_base_url(value):
        parsed = urlparse(str(value).strip())
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Địa chỉ VietSage phải là URL HTTPS")
        try:
            address = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            pass
        else:
            if address.is_loopback:
                raise ValueError("VietSage không được dùng localhost")
        return f"{parsed.scheme}://{parsed.hostname}{f':{parsed.port}' if parsed.port else ''}"

    def save_base_url(self, value):
        origin = self.validate_base_url(value)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(self.path, json.dumps({"baseUrl": origin}))
        return origin

    def load_base_url(self, default=None):
        if not self.path.exists():
            env_url = os.environ.get("VIETSAGE_BASE_URL")
            return env_url if env_url else default
        try:
            val = json.loads(self.path.read_text(encoding="utf-8")).get("baseUrl")
            return val if val else (os.environ.get("VIETSAGE_BASE_URL") or default)
        except Exception:
            return os.environ.get("VIETSAGE_BASE_URL") or default

    def clear(self):
        self.path.unlink(missing_ok=True)


SETTINGS = WorkstationSettingsStore(RUNTIME / "workstation.json")
ACCOUNT_STORE = AccountCredentialStore(RUNTIME / "account.dpapi")
ACCOUNT_SETTINGS = AccountSettingsStore(RUNTIME / "account.json")


def _account_base_url():
    credentials = ACCOUNT_STORE.load() or {}
    try:
        return WorkstationSettingsStore.validate_base_url(
            credentials.get("baseUrl") or SETTINGS.load_base_url() or DEFAULT_BASE_URL,
        )
    except ValueError:
        return DEFAULT_BASE_URL


ACCOUNT_CLIENT = AccountClient(_account_base_url(), ACCOUNT_STORE, ACCOUNT_SETTINGS)


def is_port_in_use(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False


def ensure_hn212_plugin():
    global _plugin_process
    with _plugin_lock:
        if is_port_in_use(8000) or (_plugin_process is not None and _plugin_process.poll() is None):
            return
        for folder in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
            if not folder:
                continue
            executable = Path(folder) / "HN212 Plugin" / "HN212Plugin.exe"
            if not executable.is_file():
                continue
            try:
                flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
                _plugin_process = subprocess.Popen([str(executable)], creationflags=flags)
            except OSError:
                continue
            return


def open_foreground():
    pending_logout = (ACCOUNT_CLIENT.get_account_info() or {}).get("pendingLogout")
    if not ACCOUNT_CLIENT.should_auto_open_on_foreground() or pending_logout:
        return
    open_vietsage()


def open_vietsage():
    try:
        url = ACCOUNT_CLIENT.get_web_ticket()
    except ValueError:
        url = f"{ACCOUNT_CLIENT.base_url}/dangnhap"
    webbrowser.open(url)


def maintain_account_session(stop_event):
    while not stop_event.is_set():
        try:
            ACCOUNT_CLIENT.maintain_session()
        except (ValueError, OSError):
            # Keep credentials or pending logout during network outages.
            pass
        stop_event.wait(30)


def probe_tcp(ip: str, port: int, timeout: float = 0.5) -> bool:
    try:
        sock = socket.create_connection((ip, int(port)), timeout=timeout)
        sock.close()
        return True
    except Exception:
        return False


def face_readiness():
    serials = PUSH_STORE.list_recent_push_serials()
    serial = serials[0] if serials else None
    device = FACE_SETTINGS.get_device(serial) if serial else None
    tcp_sdk = bool(device and probe_tcp(device["ip"], device["tcpPort"]))
    push_active = bool(serial and PUSH_STORE.get_last_push_seen(serial))
    push_listener = PUSH_SERVER.get_status()["running"]
    return {
        "ready": bool(push_listener and push_active and tcp_sdk),
        "pushListener": push_listener,
        "pushActive": push_active,
        "tcpSdk": tcp_sdk,
        "deviceId": serial,
    }


def provision_face_user(device, pin, name):
    try:
        from zk import ZK
    except ImportError as error:
        raise ValueError("Thiếu pyzk để tạo user qua TCP 4370") from error
    password_text = FACE_SETTINGS.get_communication_key(device["deviceId"])
    try:
        password = int(password_text or "0")
    except ValueError as error:
        raise ValueError("Mật khẩu giao tiếp SenseFace phải là số") from error
    with _face_provision_lock:
        connection = ZK(
            device["ip"], port=device["tcpPort"], timeout=5,
            password=password, force_udp=False, ommit_ping=False,
        ).connect()
        try:
            users = connection.get_users()
            existing = next((user for user in users if str(user.user_id) == pin), None)
            uid = existing.uid if existing else max((user.uid for user in users), default=0) + 1
            connection.set_user(uid=uid, name=str(name or "")[:24], user_id=pin)
            if not any(str(user.user_id) == pin for user in connection.get_users()):
                raise ValueError("Không đọc lại được user vừa tạo trên SenseFace")
        finally:
            connection.disconnect()


def _receive_command(command):
    global _pending_command
    with _command_lock:
        _pending_command = command if command and int(command.get("expiresAt", 0)) > int(time.time() * 1000) else None


def _get_active_command():
    with _command_lock:
        cmd = _pending_command
        if cmd and int(cmd.get("expiresAt", 0)) > int(time.time() * 1000):
            return dict(cmd)
        return None


def _consume_pending_command(expected_scan_request_id=None):
    """Atomically pop active fresh command to guarantee exact-once execution."""
    global _pending_command
    with _command_lock:
        cmd = _pending_command
        if cmd and int(cmd.get("expiresAt", 0)) > int(time.time() * 1000):
            if expected_scan_request_id and cmd.get("scanRequestId") != expected_scan_request_id:
                return None
            _pending_command = None
            return cmd
        _pending_command = None
        return None


def _make_agent(base_url):
    return WorkstationAgent(
        base_url, WorkstationCredentialStore(RUNTIME / "workstation.dpapi"),
        _receive_command, event_store=PUSH_STORE,
    )


def _start_agent(base_url, enrolled_agent=None):
    global _agent
    if _agent:
        _agent.stop()
    _agent = enrolled_agent or _make_agent(base_url)
    threading.Thread(target=_agent.run, daemon=True).start()
    return _agent


def _device_connect_flow():
    global _workstation_flow, _workstation_flow_error
    with _workstation_lock:
        base_url = SETTINGS.load_base_url() or DEFAULT_BASE_URL
        agent = _make_agent(base_url)
        if agent.credential_store.load():
            raise ValueError("Hãy ngắt kết nối trạm hiện tại trước khi kết nối lại.")
        if _workstation_flow:
            return _workstation_flow["connectUrl"]
        flow = build_device_connect_flow(base_url)
        _workstation_flow = flow
        _workstation_flow_error = None

    def complete():
        global _workstation_flow, _workstation_flow_error
        try:
            result = flow["server"].wait_for_callback(timeout=120)
            with _workstation_lock:
                if _workstation_flow is not flow or agent.credential_store.load():
                    return
                agent.enroll(result["code"], flow["verifier"])
                SETTINGS.save_base_url(base_url)
                clear_disconnect_marker(RUNTIME)
                _start_agent(base_url, agent)
        except (ValueError, TimeoutError, OSError) as error:
            with _workstation_lock:
                if _workstation_flow is flow:
                    _workstation_flow_error = (
                        "Hãy ngắt kết nối trạm hiện tại của khách sạn trước khi kết nối lại."
                        if getattr(error, "status", None) == 409
                        else "Chưa thể kết nối trạm. Vui lòng mở lại liên kết từ Scanner."
                    )
        finally:
            with _workstation_lock:
                if _workstation_flow is flow:
                    _workstation_flow = None

    threading.Thread(target=complete, daemon=True).start()
    return flow["connectUrl"]


def _account_connect_flow():
    global _account_flow, _account_flow_error
    with _account_flow_lock:
        if (ACCOUNT_CLIENT.get_account_info() or {}).get("pendingLogout"):
            raise ValueError("Đang chờ VietSage xác nhận đăng xuất.")
        if ACCOUNT_CLIENT.is_logged_in():
            raise ValueError("Hãy đăng xuất tài khoản hiện tại trước khi đăng nhập lại.")
        if _account_flow:
            return _account_flow["connectUrl"]
        flow = build_account_connect_flow(ACCOUNT_CLIENT.base_url)
        _account_flow = flow
        _account_flow_error = None

    def complete():
        global _account_flow, _account_flow_error
        try:
            result = flow["server"].wait_for_callback(timeout=120)
            with _account_flow_lock:
                if _account_flow is flow:
                    ACCOUNT_CLIENT.exchange(result["code"], flow["verifier"])
        except (ValueError, TimeoutError, OSError):
            with _account_flow_lock:
                if _account_flow is flow:
                    _account_flow_error = "Chưa thể liên kết tài khoản. Vui lòng thử lại từ Scanner."
        finally:
            with _account_flow_lock:
                if _account_flow is flow:
                    _account_flow = None

    threading.Thread(target=complete, daemon=True).start()
    return flow["connectUrl"]


def _iso_date(value):
    if not value:
        return None
    for fmt in ("%d/%m/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(str(value), fmt).date().isoformat()
        except ValueError:
            pass
    return None


def _encode_portrait(photo_data_url):
    if not photo_data_url:
        return None
    import base64 as _base64
    data = str(photo_data_url).strip()
    mime_type = None
    raw_b64 = None
    if data.startswith("data:"):
        try:
            header, raw_b64 = data.split(",", 1)
            if "image/jpeg" in header:
                mime_type = "image/jpeg"
            elif "image/png" in header:
                mime_type = "image/png"
            else:
                return None
        except ValueError:
            return None
    else:
        raw_b64 = data
        mime_type = "image/jpeg"
    if not raw_b64:
        return None
    try:
        decoded = _base64.b64decode(raw_b64, validate=True)
    except Exception:
        return None
    if len(decoded) > 512 * 1024:
        return None
    return {"mimeType": mime_type, "base64": raw_b64}


def queue_face_test_enrollment(device_id, pin, name, photo_b64):
    import base64

    serial = str(device_id or "").strip()
    if not serial:
        raise ValueError("Thiếu serial thiết bị PUSH")
    last_seen = PUSH_STORE.get_last_push_seen(serial)
    if last_seen is None or time.time() - last_seen >= 300:
        raise ValueError("Thiết bị chưa kết nối Security PUSH")
    valid_pin = validate_pin(pin)
    try:
        photo = base64.b64decode(
            str(photo_b64 or "").replace("data:image/jpeg;base64,", ""),
            validate=True,
        )
        validate_jpeg(photo)
    except Exception as error:
        raise ValueError("Ảnh JPEG kiểm thử không hợp lệ") from error

    queue_id = PUSH_STORE.enqueue(valid_pin, name, photo)
    return {
        "deviceId": serial,
        "status": "queued",
        "queueId": queue_id,
        "hardwareCommanded": True,
    }


def queue_face_enrollment(device_id, name, photo_b64):
    import base64

    serial = str(device_id or "").strip()
    device = FACE_SETTINGS.get_device(serial)
    if not device:
        raise ValueError("Chưa lưu cấu hình thiết bị SenseFace")
    last_seen = PUSH_STORE.get_last_push_seen(serial)
    if last_seen is None or time.time() - last_seen >= 300:
        raise ValueError("Thiết bị chưa kết nối Security PUSH")
    try:
        photo = base64.b64decode(
            str(photo_b64 or "").replace("data:image/jpeg;base64,", ""), validate=True
        )
        validate_jpeg(photo)
    except Exception as error:
        raise ValueError("Ảnh JPEG kiểm thử không hợp lệ") from error

    baseline_completed_count = PUSH_STORE.get_device_state(serial)["completed_count"]
    pin = f"9{secrets.randbelow(100_000_000):08d}"
    provision_face_user(device, pin, name)
    queue_id = PUSH_STORE.enqueue_face_only(serial, pin, name, photo)
    return {
        "deviceId": serial,
        "status": "queued",
        "queueId": queue_id,
        "hardwareCommanded": True,
        "pin": pin,
        "baselineCompletedCount": baseline_completed_count,
        "userProvisionedVia": "tcp-4370",
    }


def build_intake_payload(profile):
    guest = {
        "displayName": str(profile.get("personName", "")).strip(),
        "identityNumber": str(profile.get("idCode", "")).strip(),
    }
    optional = {
        "dateOfBirth": _iso_date(profile.get("dateOfBirth")),
        "gender": str(profile.get("gender", "")).strip() or None,
        "nationality": str(profile.get("nationality", "")).strip() or None,
        "identityIssueDate": _iso_date(profile.get("issueDate")),
        "identityExpiryDate": _iso_date(profile.get("expiryDate")),
        "race": str(profile.get("race", "")).strip() or None,
        "residencePlace": str(profile.get("residencePlace", "")).strip() or None,
    }
    guest.update({key: value for key, value in optional.items() if value})

    verification = {}
    if profile.get("chipAuthenticated") is not None:
        verification["chipAuthenticated"] = profile.get("chipAuthenticated") is True
    if profile.get("sodVerified") is not None:
        verification["sodVerified"] = profile.get("sodVerified") is True

    portrait_obj = _encode_portrait(profile.get("photo") or profile.get("photoDataUrl"))

    payload = {
        "schemaVersion": 2,
        "transferId": str(profile.get("scanId", "")).strip(),
        "capturedAt": str(profile.get("scannedAt", "")).strip(),
        "guest": guest,
    }

    if verification:
        payload["verification"] = verification

    if portrait_obj:
        payload["portrait"] = portrait_obj

    return payload


HEADLESS_ENGINE = HeadlessScannerEngine(
    ws_url="ws://127.0.0.1:8000",
    get_agent_fn=lambda: _agent,
    get_active_command_fn=_get_active_command,
    consume_command_fn=_consume_pending_command,
    ensure_plugin_fn=ensure_hn212_plugin,
    build_payload_fn=build_intake_payload,
)


def test_workstation_connection():
    import workstation_client
    base_url = SETTINGS.load_base_url()
    if not base_url:
        return {"ok": False, "error": "Chưa cấu hình địa chỉ VietSage. Hãy nhập URL và mã ghép nối."}
    store = WorkstationCredentialStore(RUNTIME / "workstation.dpapi")
    token = store.load()
    try:
        if token:
            workstation_client.request_json(f"{base_url.rstrip('/')}/api/biometric-workstations/commands", token=token, timeout=5)
        else:
            workstation_client.request_json(f"{base_url.rstrip('/')}/api/health", timeout=5)
        return {"ok": True, "baseUrl": base_url, "paired": bool(token), "message": f"Kết nối HTTPS thành công tới VietSage ({base_url})"}
    except ValueError as err:
        return {"ok": False, "baseUrl": base_url, "paired": bool(token), "error": str(err)}


def _validate_loopback_request(handler):
    """
    Protect loopback control mutations against cross-origin requests,
    rejected Host values, and cross-site requests.
    """
    host = handler.headers.get("Host", "").strip().lower()
    origin = handler.headers.get("Origin", "").strip().lower()
    sec_fetch_site = handler.headers.get("Sec-Fetch-Site", "").strip().lower()
    allowed_hosts = {f"127.0.0.1:{handler.server.server_port}", f"localhost:{handler.server.server_port}"}
    if host not in allowed_hosts or (origin and origin != f"http://{host}") or sec_fetch_site in {"cross-site", "same-site"}:
        handler._json({"error": "Yêu cầu phải đến từ ứng dụng Scanner trên máy này."}, 403)
        return False

    return True


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def list_directory(self, path):
        index_file = STATIC_DIR / "index.html"
        if not index_file.is_file() and (STATIC_DIR / "app" / "index.html").is_file():
            index_file = STATIC_DIR / "app" / "index.html"
        if index_file.is_file():
            content = index_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)
            return None
        self.send_error(404, "File not found")
        return None

    def _json(self, payload, status=200):
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length < 1 or length > MAX_JSON:
            raise ValueError("Payload không hợp lệ")
        payload = json.loads(self.rfile.read(length))
        if not isinstance(payload, dict):
            raise ValueError("Payload phải là object")
        return payload

    def do_GET(self):
        if not _validate_loopback_request(self):
            return
        path = urlparse(self.path).path.rstrip("/")
        if path in ("", "/index.html", "/app", "/app/index.html"):
            index_file = STATIC_DIR / "index.html"
            if not index_file.is_file() and (STATIC_DIR / "app" / "index.html").is_file():
                index_file = STATIC_DIR / "app" / "index.html"
            if index_file.is_file():
                content = index_file.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(content)
                return

        if path in ("/app.mjs", "/app/app.mjs"):
            mjs_file = STATIC_DIR / "app.mjs"
            if not mjs_file.is_file() and (STATIC_DIR / "app" / "app.mjs").is_file():
                mjs_file = STATIC_DIR / "app" / "app.mjs"
            if mjs_file.is_file():
                content = mjs_file.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(content)
                return

        if path == "/api/health":
            health = {"status": "online", "mode": "cccd-only"}
            if getattr(self.server, "show_scanner_window", None):
                health["interface"] = "windows"
            return self._json(health)

        if path == "/api/workstation/test-connection":
            res = test_workstation_connection()
            status = 200 if res.get("ok") else 400 if "Chưa cấu hình" in res.get("error", "") else 502
            return self._json(res, status)

        if path == "/api/face-readiness":
            return self._json(face_readiness())

        if path == "/api/face-devices":
            devices = FACE_SETTINGS.list_devices()
            for dev in devices:
                dev_id = dev["deviceId"]
                dev["tcpReachable"] = probe_tcp(dev["ip"], dev["tcpPort"])
                dev["keyAuth"] = "unavailable"
                last_seen = PUSH_STORE.get_last_push_seen(dev_id)
                dev["pushActive"] = last_seen is not None and (time.time() - last_seen < 300)
                dev["connected"] = dev["tcpReachable"] and dev["pushActive"]
            return self._json(devices)

        if path == "/api/face-push-serials":
            return self._json({"serials": PUSH_STORE.list_recent_push_serials()})

        if path.startswith("/api/face-push-state/"):
            serial = path.split("/api/face-push-state/", 1)[1]
            state = PUSH_STORE.get_device_state(serial)
            return self._json({
                "deviceId": serial,
                "stage": state["stage"],
                "pending": PUSH_STORE.get_outstanding(serial),
                "completedCount": state["completed_count"],
                "error": state["error"],
                "pushActive": bool(
                    state.get("last_push_seen")
                    and time.time() - state["last_push_seen"] < 300
                ),
            })

        if path.startswith("/api/face-devices/"):
            dev_id = path.split("/api/face-devices/", 1)[1]
            dev = FACE_SETTINGS.get_device(dev_id)
            if not dev:
                return self._json({"error": "Thiết bị không tồn tại"}, 404)
            dev["tcpReachable"] = probe_tcp(dev["ip"], dev["tcpPort"])
            dev["keyAuth"] = "unavailable"
            last_seen = PUSH_STORE.get_last_push_seen(dev_id)
            dev["pushActive"] = last_seen is not None and (time.time() - last_seen < 300)
            dev["connected"] = dev["tcpReachable"] and dev["pushActive"]
            return self._json(dev)

        if path == "/api/events":
            return self._json(PUSH_STORE.get_events())

        if path == "/api/profiles":
            return self._json([])

        if path == "/api/reader-health":
            return self._json({
                "pluginConnected": bool(HEADLESS_ENGINE.state.get().get("online")),
                "cardRead": HEADLESS_ENGINE.state.has_valid_reader_state(),
            })

        if path == "/api/workstation/settings":
            base_url = SETTINGS.load_base_url()
            secure_origin = bool(base_url and urlparse(base_url).scheme == "https")
            cred_path = RUNTIME / "workstation.dpapi"
            cred_store = WorkstationCredentialStore(cred_path)
            enrollment = (cred_store.load_enrollment() if cred_path.exists() else None) or {}
            pending_revocation = cred_store.is_pending_revocation()
            paired = bool(secure_origin and cred_path.exists() and not pending_revocation and not enrollment.get("disabled"))
            account_info = ACCOUNT_CLIENT.get_account_info() if ACCOUNT_CLIENT else None
            return self._json({
                "baseUrl": base_url if secure_origin else None,
                "paired": paired,
                "pendingRevocation": pending_revocation,
                "status": getattr(_agent, "status", "offline") if _agent else "offline",
                "authError": getattr(_agent, "last_auth_error", None) if _agent else None,
                "hotelId": enrollment.get("hotelId") if enrollment else None,
                "workstationId": enrollment.get("workstationId") if enrollment else None,
                "headlessActive": True,
                "connectionPending": _workstation_flow is not None,
                "connectionError": _workstation_flow_error,
                "account": account_info,
            })

        if path == "/api/account/status":
            info = ACCOUNT_CLIENT.get_account_info() if ACCOUNT_CLIENT else None
            return self._json({
                **(info or {"isLoggedIn": False}),
                "connectionPending": _account_flow is not None,
                "connectionError": _account_flow_error,
            })

        if path == "/api/account/settings":
            return self._json(ACCOUNT_SETTINGS.load(), 200)

        return self._json({"error": "Không tìm thấy chức năng này."}, 404)

    def do_HEAD(self):
        self.send_error(405)

    def do_PUT(self):
        if not _validate_loopback_request(self):
            return
        path = urlparse(self.path).path.rstrip("/")
        if path.startswith("/api/face-devices/"):
            dev_id = path.split("/api/face-devices/", 1)[1]
            try:
                payload = self._read_json()
                saved = FACE_SETTINGS.save_device(
                    device_id=dev_id,
                    name=payload.get("name"),
                    ip=payload.get("ip", "192.168.55.11"),
                    tcp_port=payload.get("tcpPort", 4370),
                    push_port=payload.get("pushPort", 18081),
                    communication_key=payload.get("communicationKey"),
                )
                return self._json(saved, 200)
            except ValueError as err:
                return self._json({"error": str(err)}, 400)

        if path == "/api/account/settings":
            try:
                payload = self._read_json()
                ACCOUNT_SETTINGS.save(payload)
                return self._json(ACCOUNT_SETTINGS.load(), 200)
            except ValueError as err:
                return self._json({"error": str(err)}, 400)

        return self._json({"error": "Not found"}, 404)

    def do_POST(self):
        global _account_flow, _account_flow_error
        if not _validate_loopback_request(self):
            return
        path = urlparse(self.path).path.rstrip("/")
        try:
            if path in {"/api/workstation/connect-flow", "/api/workstation/pair"}:
                cred_store = WorkstationCredentialStore(RUNTIME / "workstation.dpapi")
                if cred_store.is_pending_revocation():
                    return self._json({"error": "Đang chờ VietSage xác nhận ngắt kết nối trạm cũ."}, 409)

            if path in {"/api/device/enroll", "/api/mock-event"}:
                return self._json({"error": "Mô phỏng/nạp giả lập đã bị xóa. Hãy kết nối thiết bị SenseFace thực."}, 404)

            if path.endswith("/connect") and path.startswith("/api/face-devices/"):
                dev_id = path.split("/api/face-devices/", 1)[1].rsplit("/connect", 1)[0]
                dev = FACE_SETTINGS.get_device(dev_id)
                if not dev:
                    dev = FACE_SETTINGS.save_device(
                        device_id=dev_id,
                        name=f"Thiết bị {dev_id}",
                        ip="192.168.55.11",
                        tcp_port=4370,
                        push_port=18081,
                    )
                tcp_reachable = probe_tcp(dev["ip"], dev["tcpPort"])
                last_seen = PUSH_STORE.get_last_push_seen(dev_id)
                push_active = last_seen is not None and (time.time() - last_seen < 300)
                connected = tcp_reachable and push_active

                res = {
                    "deviceId": dev_id,
                    "ip": dev["ip"],
                    "tcpPort": dev["tcpPort"],
                    "tcpReachable": tcp_reachable,
                    "keyAuth": "unavailable",
                    "pushSn": dev_id,
                    "pushActive": push_active,
                    "connected": connected,
                }
                return self._json(res, 200)

            if path == "/api/face-station/tests":
                payload = self._read_json()
                result = queue_face_test_enrollment(
                    payload.get("deviceId"),
                    payload.get("pin"),
                    payload.get("name"),
                    payload.get("photo"),
                )
                return self._json(result, 202)

            if path == "/api/face-enrollments":
                payload = self._read_json()
                result = queue_face_enrollment(
                    payload.get("deviceId"),
                    payload.get("name"),
                    payload.get("photo"),
                )
                return self._json(result, 202)

            if path == "/api/workstation/test-connection":
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                res = test_workstation_connection()
                status = 200 if res.get("ok") else 400 if "Chưa cấu hình" in res.get("error", "") else 502
                return self._json(res, status)

            # Foreground signal handler delivered from manual second instance launch
            if path == "/api/workstation/foreground":
                show_window = getattr(self.server, "show_scanner_window", None)
                if show_window:
                    show_window()
                threading.Thread(target=open_foreground, daemon=True).start()
                return self._json({"ok": True}, 202)

            if path == "/api/workstation/connect-flow":
                return self._json({"connectUrl": _device_connect_flow()})

            if path == "/api/account/connect-flow":
                return self._json({"connectUrl": _account_connect_flow()})

            if path == "/api/account/logout":
                with _account_flow_lock:
                    _account_flow = None
                    _account_flow_error = None
                    success = ACCOUNT_CLIENT.logout()
                return self._json({"success": success, "pendingLogout": not success}, 200 if success else 202)

            payload = self._read_json()
            if path == "/api/workstation/pair":
                with _workstation_lock:
                    base_url = SETTINGS.validate_base_url(payload.get("baseUrl"))
                    agent = _make_agent(base_url)
                    if agent.credential_store.load() or _workstation_flow:
                        return self._json({"error": "Hãy hoàn tất hoặc ngắt kết nối trạm hiện tại trước."}, 409)
                    hotel_id = agent.pair(str(payload.get("code") or "").strip())
                    SETTINGS.save_base_url(base_url)
                    clear_disconnect_marker(RUNTIME)
                    _start_agent(base_url, agent)
                return self._json({"paired": True, "hotelId": hotel_id}, 201)

            if path == "/api/profiles":
                return self._json({"accepted": True, "storage": "memory-only"}, 202)

            return self._json({"error": "Not found"}, 404)
        except (ValueError, json.JSONDecodeError) as error:
            return self._json({"error": str(error)}, 400)

    def do_DELETE(self):
        global _agent, _workstation_flow, _workstation_flow_error
        if not _validate_loopback_request(self):
            return
        path = urlparse(self.path).path
        if path == "/api/events":
            return self._json({"deleted": 0, "scope": "events-cleared"})
        if path == "/api/workstation/settings":
            with _workstation_lock:
                _workstation_flow = None
                _workstation_flow_error = None
                mark_explicit_disconnect(RUNTIME)
                _receive_command(None)
                HEADLESS_ENGINE.reset()

                base_url = SETTINGS.load_base_url() or DEFAULT_BASE_URL
                agent = _agent or _make_agent(base_url)
                disconnected = agent.disconnect()["acknowledged"]
                if disconnected:
                    agent.stop()
                    _agent = None
                    SETTINGS.clear()
                elif not _agent:
                    _start_agent(base_url, agent)
                return self._json({
                    "paired": False, "reset": disconnected, "pendingRevocation": not disconnected,
                }, 200 if disconnected else 202)
        return self._json({"deleted": 0, "scope": "memory-only"})

    def log_message(self, format, *args):
        try:
            if sys.stdout is not None:
                sys.stdout.write(f"HTTP {self.command} {urlparse(self.path).path} {args[1]}\n")
                sys.stdout.flush()
        except Exception:
            pass


def main(show_scanner_window=None):
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    server.show_scanner_window = show_scanner_window
    credential_store = WorkstationCredentialStore(RUNTIME / "workstation.dpapi")
    enrollment = credential_store.load_enrollment()
    if enrollment:
        base_url = enrollment.get("baseUrl") or SETTINGS.load_base_url()
        if base_url:
            try:
                _start_agent(SETTINGS.save_base_url(base_url))
            except Exception as err:
                print(f"VietSage HTTPS cần được cấu hình lại ({err}).", flush=True)

    PUSH_SERVER.start()
    HEADLESS_ENGINE.start()
    account_stop = threading.Event()
    threading.Thread(target=maintain_account_session, args=(account_stop,), daemon=True).start()

    print(f"VietSage Scan Receiver: http://127.0.0.1:{LISTEN_PORT}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        account_stop.set()
        server.server_close()
        HEADLESS_ENGINE.stop()
        PUSH_SERVER.stop()


if __name__ == "__main__":
    main()
