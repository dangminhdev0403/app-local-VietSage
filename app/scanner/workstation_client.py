import json
import os
import ssl
import threading
import time
from functools import lru_cache
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

import certifi

from local_secrets import _RealDpapiAdapter
from local_storage import atomic_write_bytes


class WorkstationCredentialStore:
    def __init__(self, path, adapter=None):
        self.path = Path(path)
        self.adapter = adapter or _RealDpapiAdapter()

    def save(self, token, hotel_id=None, workstation_id=None, base_url=None):
        """Atomically persist token and enrollment metadata encrypted with DPAPI."""
        if isinstance(token, dict):
            payload = dict(token)
        elif hotel_id is not None or workstation_id is not None or base_url is not None:
            payload = {
                "token": token,
                "hotelId": hotel_id,
                "workstationId": workstation_id,
                "baseUrl": base_url,
                "disabled": False,
                "pendingRevocation": False,
            }
        else:
            try:
                parsed = json.loads(token)
                if isinstance(parsed, dict) and "token" in parsed:
                    payload = parsed
                else:
                    payload = {"token": token}
            except Exception:
                payload = {"token": token}

        payload.setdefault("disabled", False)
        payload.setdefault("pendingRevocation", False)

        raw_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        encrypted = self.adapter.protect(raw_bytes)
        atomic_write_bytes(self.path, encrypted)

    def load_enrollment(self):
        """Load and return the full enrollment dictionary or None."""
        if not self.path.exists():
            return None
        try:
            raw = self.adapter.unprotect(self.path.read_bytes()).decode("utf-8")
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                pass
            return {"token": raw}
        except Exception:
            return None

    def load(self):
        """Return the bearer token string or None."""
        enrollment = self.load_enrollment()
        if enrollment and isinstance(enrollment, dict):
            return enrollment.get("token")
        return None

    def mark_pending_revocation(self, base_url=None):
        """Record offline revocation intent while preserving credential for retry."""
        enrollment = self.load_enrollment() or {}
        enrollment["pendingRevocation"] = True
        enrollment["disabled"] = True
        if base_url:
            enrollment["baseUrl"] = base_url
        raw_bytes = json.dumps(enrollment, ensure_ascii=False).encode("utf-8")
        encrypted = self.adapter.protect(raw_bytes)
        atomic_write_bytes(self.path, encrypted)

    def is_pending_revocation(self) -> bool:
        enrollment = self.load_enrollment()
        return bool(enrollment and enrollment.get("pendingRevocation"))

    def is_disabled(self) -> bool:
        enrollment = self.load_enrollment()
        return bool(enrollment and (enrollment.get("disabled") or enrollment.get("pendingRevocation")))

    def clear(self):
        """Delete stored credentials."""
        self.path.unlink(missing_ok=True)


class _NoApiRedirect(HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def _open_api(request, *, timeout, context=None):
    opener = build_opener(_NoApiRedirect(), HTTPSHandler(context=context))
    return opener.open(request, timeout=timeout)


@lru_cache(maxsize=4)
def _api_tls_context(ca_file):
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=certifi.where())
    if ca_file:
        context.load_verify_locations(cafile=ca_file)
    return context


def request_json(url, method="GET", token=None, payload=None, timeout=10):
    body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode()
    headers = {"Accept": "application/json", "User-Agent": "VietSage-Biometric-Workstation/1.0"}
    if body is not None:
        headers.update({"Content-Type": "application/json", "Content-Length": str(len(body))})
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=body, headers=headers, method=method)
    open_options = {"timeout": timeout}
    parsed = urlparse(url)
    if parsed.username or parsed.password or not parsed.hostname:
        raise ValueError("Địa chỉ VietSage không hợp lệ")
    if parsed.scheme == "https":
        try:
            open_options["context"] = _api_tls_context(os.environ.get("VIETSAGE_CA_FILE"))
        except OSError as error:
            raise ValueError("Không đọc được chứng chỉ tin cậy của VietSage") from error
    elif parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "::1"}:
        raise ValueError("Địa chỉ VietSage phải dùng HTTPS")
    try:
        with _open_api(request, **open_options) as response:
            limit = 262_144
            data = response.read(limit + 1)
            if not data or not data.strip():
                return {}
            if len(data) > limit:
                raise ValueError("Response too large")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ValueError("Response must be a JSON object")
            return result
    except HTTPError as error:
        try:
            raw_body = error.read(16_384).decode("utf-8", errors="ignore")
            parsed = json.loads(raw_body)
            message = parsed.get("error") or parsed.get("message")
        except Exception:
            message = None
        detail = message if message else f"HTTP {error.code}"
        failure = ValueError(f"VietSage từ chối ({error.code}): {detail}")
        failure.status = error.code
        raise failure from error
    except (URLError, OSError, HTTPException) as error:
        reason = getattr(error, "reason", error)
        detail = str(reason) if reason else str(error)
        failure = ValueError(f"Không kết nối được VietSage ({detail})")
        failure.is_network_error = True
        raise failure from error
    except ValueError as error:
        raise ValueError("VietSage trả về dữ liệu không hợp lệ") from error


class WorkstationAgent:
    def __init__(self, base_url, credential_store, on_command, interval=1, event_store=None):
        self.base_url = base_url.rstrip("/")
        self.credential_store = credential_store
        self.on_command = on_command
        self.interval = interval
        self.event_store = event_store
        self.stop_event = threading.Event()
        self._revocation_lock = threading.RLock()
        self.status = "online"
        self.last_auth_error = None

    def pair(self, code):
        """Legacy pairing contract."""
        result = request_json(f"{self.base_url}/api/biometric-workstations/pair", "POST", payload={"code": code})
        self.credential_store.save(
            result["token"],
            hotel_id=result.get("hotelId"),
            base_url=self.base_url,
        )
        self.status = "online"
        self.last_auth_error = None
        return result["hotelId"]

    def enroll(self, code, verifier):
        """New PKCE enrollment contract: POST /api/biometric-workstations/enroll {code, verifier}."""
        result = request_json(
            f"{self.base_url}/api/biometric-workstations/enroll",
            "POST",
            payload={"code": code, "verifier": verifier},
        )
        self.credential_store.save(
            result["token"],
            hotel_id=result.get("hotelId"),
            workstation_id=result.get("workstationId"),
            base_url=self.base_url,
        )
        self.status = "online"
        self.last_auth_error = None
        return result

    def disconnect(self):
        with self._revocation_lock:
            self.status = "disconnected"
            if not self.credential_store.load():
                self.credential_store.clear()
                return {"acknowledged": True, "pending": False}

            self.credential_store.mark_pending_revocation(self.base_url)
            self.on_command(None)
            acknowledged = self.retry_pending_disconnect()
            return {"acknowledged": acknowledged, "pending": not acknowledged}

    def retry_pending_disconnect(self):
        """Retry pending offline disconnect when network recovers."""
        with self._revocation_lock:
            enrollment = self.credential_store.load_enrollment()
            if not enrollment or not enrollment.get("pendingRevocation"):
                return True
            token = enrollment.get("token")
            base_url = enrollment.get("baseUrl") or self.base_url
            if token:
                try:
                    request_json(
                        f"{base_url}/api/biometric-workstations/current",
                        "DELETE",
                        token=token,
                    )
                except ValueError as error:
                    # This DELETE only returns 401 if the old credential is already unusable.
                    if getattr(error, "status", None) != 401:
                        return False
            self.credential_store.clear()
            return True

    def submit(self, scan_request_id, payload, *, timeout=10):
        token = self.credential_store.load()
        if not token or self.credential_store.is_disabled():
            raise ValueError("Trạm chưa kết nối VietSage")
        return request_json(
            f"{self.base_url}/api/biometric-workstations/scans/{scan_request_id}/complete",
            "POST",
            token=token,
            payload=payload,
            timeout=timeout,
        )

    def upload_recognition(self, payload):
        token = self.credential_store.load()
        if not token or self.credential_store.is_disabled():
            raise ValueError("Trạm chưa ghép nối VietSage")
        safe_payload = {key: value for key, value in payload.items() if key != "hotelId"}
        return request_json(
            f"{self.base_url}/api/biometric-workstations/recognitions",
            "POST", token=token, payload=safe_payload,
        )

    def poll_command(self, token):
        response = request_json(f"{self.base_url}/api/biometric-workstations/commands", token=token)
        if not self.credential_store.is_disabled() and token == self.credential_store.load():
            self.on_command(response.get("command"))

    def drain_events(self):
        if not self.event_store:
            return
        for event in self.event_store.get_pending_events():
            self.upload_recognition(event)
            self.event_store.ack_event_uploaded(event["providerEventId"])

    def run(self):
        while not self.stop_event.is_set():
            # Retry pending offline disconnect if active
            if self.credential_store.is_pending_revocation():
                try:
                    self.retry_pending_disconnect()
                except Exception:
                    pass
                self.stop_event.wait(min(self.interval * 5, 10))
                continue

            token = self.credential_store.load()
            if token and not self.credential_store.is_disabled():
                try:
                    self.poll_command(token)
                    self.status = "online"
                    self.last_auth_error = None
                except ValueError as err:
                    # NEVER delete a device credential on a 401 during ordinary command polling!
                    # It may mean temporary hotel entitlement/auth state.
                    # Keep it, label unavailable and retry boundedly; clear only on explicit local disconnect.
                    if getattr(err, "status", None) in {401, 403}:
                        self.status = "unavailable"
                        self.last_auth_error = "Trạm chưa được VietSage xác thực"
                        self.stop_event.wait(min(self.interval * 5, 10))
                        continue
                    self.status = "offline"
                    self.last_auth_error = None
                try:
                    self.drain_events()
                except ValueError as err:
                    if getattr(err, "status", None) == 401:
                        self.status = "unavailable"
                        self.last_auth_error = "Trạm chưa được VietSage xác thực"
            self.stop_event.wait(self.interval)

    def stop(self):
        self.stop_event.set()
