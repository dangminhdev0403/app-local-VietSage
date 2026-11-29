import json
import re
import threading
import time
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from local_secrets import _RealDpapiAdapter
from local_storage import atomic_write_bytes, atomic_write_text
from workstation_client import request_json


class AccountCredentialStore:
    def __init__(self, path, adapter=None):
        self.path = Path(path)
        self.adapter = adapter or _RealDpapiAdapter()

    def save(self, credentials: dict) -> None:
        """Atomically persist account tokens encrypted with DPAPI."""
        raw_bytes = json.dumps(credentials, ensure_ascii=False).encode("utf-8")
        encrypted = self.adapter.protect(raw_bytes)
        atomic_write_bytes(self.path, encrypted)

    def load(self) -> dict | None:
        """Load and decrypt account credentials or None."""
        if not self.path.exists():
            return None
        try:
            raw = self.adapter.unprotect(self.path.read_bytes()).decode("utf-8")
            data = json.loads(raw)
            if isinstance(data, dict):
                return data
            return None
        except Exception:
            return None

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)


class AccountSettingsStore:
    def __init__(self, path):
        self.path = Path(path)

    def save(self, settings: dict) -> None:
        value = {"autoOpenOnForeground": settings.get("autoOpenOnForeground") is True}
        atomic_write_text(self.path, json.dumps(value, ensure_ascii=False, indent=2))

    def load(self) -> dict:
        if not self.path.exists():
            return {"autoOpenOnForeground": False}
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
            return {"autoOpenOnForeground": isinstance(value, dict) and value.get("autoOpenOnForeground") is True}
        except Exception:
            return {"autoOpenOnForeground": False}


class AccountClient:
    def __init__(self, base_url: str, credential_store: AccountCredentialStore, settings_store: AccountSettingsStore = None):
        self.base_url = base_url.rstrip("/")
        self.credential_store = credential_store
        self.settings_store = settings_store
        self._session_lock = threading.RLock()

    def _load_credentials(self):
        credentials = self.credential_store.load()
        if credentials and credentials.get("baseUrl", self.base_url) == self.base_url:
            return credentials
        return None

    def is_logged_in(self) -> bool:
        creds = self._load_credentials()
        if not creds:
            return False
        if creds.get("disabled") or creds.get("pendingLogout"):
            return False
        return bool(creds.get("accessToken") or creds.get("refreshToken"))

    def get_account_info(self) -> dict | None:
        creds = self._load_credentials()
        if not creds:
            return None
        return {
            "email": creds.get("email"),
            "accessTokenExpiresAt": creds.get("accessTokenExpiresAt"),
            "isLoggedIn": bool(creds.get("accessToken") or creds.get("refreshToken")) and
            not (creds.get("disabled") or creds.get("pendingLogout")),
            "disabled": bool(creds.get("disabled")),
            "pendingLogout": bool(creds.get("pendingLogout")),
        }

    def exchange(self, code: str, verifier: str) -> dict:
        """
        POST /api/auth/scanner/account/exchange {code, verifier}
        -> {accessToken, refreshToken, accessTokenExpiresAt, email}
        """
        with self._session_lock:
            existing = self._load_credentials() or {}
            if existing.get("pendingLogout"):
                raise ValueError("Đang chờ VietSage xác nhận đăng xuất.")
            if self.is_logged_in():
                raise ValueError("Hãy đăng xuất tài khoản hiện tại trước khi đăng nhập lại.")
            result = request_json(
                f"{self.base_url}/api/auth/scanner/account/exchange",
                "POST",
                payload={"code": code, "verifier": verifier},
            )
            self.credential_store.save({
                "baseUrl": self.base_url,
                "accessToken": result.get("accessToken"),
                "refreshToken": result.get("refreshToken"),
                "accessTokenExpiresAt": result.get("accessTokenExpiresAt"),
                "email": result.get("email"),
            })
            return result

    def refresh(self) -> dict:
        """
        POST /api/auth/scanner/account/refresh {refreshToken, idempotencyKey}
        Persist one idempotency key in encrypted state before refresh, keep it across
        a timeout/reboot until response saved, and prevent concurrent refresh races.
        """
        with self._session_lock:
            creds = self._load_credentials()
            if not creds or not creds.get("refreshToken"):
                raise ValueError("Không có refreshToken để làm mới phiên")

            # Reuse existing idempotency key if prior attempt timed out/crashed
            idempotency_key = creds.get("pendingRefreshIdempotencyKey")
            if not idempotency_key:
                idempotency_key = str(uuid.uuid4())
                creds["pendingRefreshIdempotencyKey"] = idempotency_key
                # Persist key to DPAPI before network call
                self.credential_store.save(creds)

            try:
                result = request_json(
                    f"{self.base_url}/api/auth/scanner/account/refresh",
                    "POST",
                    payload={"refreshToken": creds["refreshToken"], "idempotencyKey": idempotency_key},
                )
                creds.update({
                    "baseUrl": self.base_url,
                    "accessToken": result.get("accessToken"),
                    "refreshToken": result.get("refreshToken", creds["refreshToken"]),
                    "accessTokenExpiresAt": result.get("accessTokenExpiresAt"),
                    "email": result.get("email", creds.get("email")),
                    "pendingRefreshIdempotencyKey": None,  # clear key once response saved
                })
                self.credential_store.save(creds)
                return result
            except ValueError as err:
                # If server explicitly revoked refresh token (401/403)
                if getattr(err, "status", None) in (401, 403):
                    self.credential_store.clear()
                # On timeout or network error, pendingRefreshIdempotencyKey remains in state
                raise

    def logout(self) -> bool:
        """
        DELETE /api/auth/scanner/account bearer for linked logout.
        If access token returns 401, refresh scoped session first to finish pending logout.
        """
        with self._session_lock:
            creds = self._load_credentials()
            if not creds:
                return True
            if not creds.get("pendingLogout"):
                creds.update(disabled=True, pendingLogout=True)
                self.credential_store.save(creds)

            token = creds.get("accessToken")
            if token:
                try:
                    self._revoke_session(token)
                except ValueError as error:
                    if getattr(error, "status", None) != 401:
                        return False
                else:
                    self.credential_store.clear()
                    return True

            if creds.get("refreshToken"):
                try:
                    token = self.refresh().get("accessToken")
                    self._revoke_session(token)
                except ValueError:
                    return self.credential_store.load() is None

            self.credential_store.clear()
            return True

    def _revoke_session(self, access_token):
        response = request_json(
            f"{self.base_url}/api/auth/scanner/account",
            "DELETE",
            token=access_token,
        )
        if response.get("success") is not True:
            raise ValueError("VietSage chưa xác nhận đăng xuất.")

    def retry_pending_logout(self) -> bool:
        """Attempt to flush pending logout to VietSage server if network restored."""
        with self._session_lock:
            creds = self._load_credentials()
            return self.logout() if creds and creds.get("pendingLogout") else True

    def maintain_session(self) -> None:
        with self._session_lock:
            creds = self._load_credentials() or {}
            if creds.get("pendingLogout"):
                self.retry_pending_logout()
            elif self.is_logged_in() and creds.get("refreshToken") and self._access_expiring(creds):
                self.refresh()

    @staticmethod
    def _access_expiring(credentials: dict) -> bool:
        expires_at = credentials.get("accessTokenExpiresAt")
        return not isinstance(expires_at, (int, float)) or expires_at <= time.time() * 1000 + 60_000

    def get_web_ticket(self) -> str:
        """
        POST /api/auth/scanner/account/web-ticket bearer -> {url}
        Strict site URL allowlist ensures ticket URL belongs to exact configured origin.
        """
        with self._session_lock:
            creds = self._load_credentials() or {}
            if not self.is_logged_in():
                raise ValueError("Tài khoản chưa đăng nhập hoặc đã đăng xuất")
            token = creds.get("accessToken")
            refreshed = False
            if creds.get("refreshToken") and (not token or self._access_expiring(creds)):
                token = self.refresh().get("accessToken")
                refreshed = True
            try:
                result = self._request_web_ticket(token)
            except ValueError as error:
                if refreshed or not creds.get("refreshToken") or getattr(error, "status", None) != 401:
                    raise
                result = self._request_web_ticket(self.refresh().get("accessToken"))
            url = result.get("url")
            self.validate_web_ticket_url(url)
            return url

    def _request_web_ticket(self, token):
        return request_json(f"{self.base_url}/api/auth/scanner/account/web-ticket", "POST", token=token)

    def validate_web_ticket_url(self, url: str) -> None:
        """
        Strict site URL allowlist check:
        Must match the exact configured HTTPS origin and expected restore path.
        Rejects username/password, changed port, raw HTTP, and arbitrary subdomains.
        """
        if not isinstance(url, str) or url != url.strip() or any(c.isspace() for c in url):
            raise ValueError("Liên kết đăng nhập không hợp lệ")
        parsed = urlparse(url)
        base_parsed = urlparse(self.base_url)

        # Reject credentials embedded in URL
        if parsed.username or parsed.password:
            raise ValueError("URL web-ticket không được chứa username hoặc password")

        # Reject raw HTTP if base_url is HTTPS
        if parsed.scheme != "https":
            raise ValueError("URL web-ticket phải sử dụng HTTPS")

        # Exact scheme check
        if parsed.scheme != base_parsed.scheme:
            raise ValueError(f"Giao thức URL ({parsed.scheme}) không khớp với cấu hình trạm ({base_parsed.scheme})")

        # Exact hostname check (rejects arbitrary subdomains or external domains)
        parsed_host = (parsed.hostname or "").lower()
        expected_host = (base_parsed.hostname or "").lower()
        if parsed_host != expected_host:
            raise ValueError(f"Tên miền web-ticket '{parsed_host}' không khớp với máy chủ cấu hình '{expected_host}'")

        # Exact port check
        parsed_port = parsed.port
        expected_port = base_parsed.port
        if parsed_port != expected_port:
            raise ValueError(f"Cổng web-ticket ({parsed_port}) không khớp với máy chủ cấu hình ({expected_port})")

        # Expected restore path validation
        fragment = parse_qs(parsed.fragment, keep_blank_values=True)
        ticket = fragment.get("ticket", [])
        if (
            parsed.path != "/scanner/account/restore" or parsed.params or parsed.query
            or set(fragment) != {"ticket"} or len(ticket) != 1
            or not re.fullmatch(r"[A-Za-z0-9_-]{16,255}", ticket[0])
        ):
            raise ValueError("Liên kết đăng nhập không hợp lệ")

    def should_auto_open_on_foreground(self, is_silent_boot: bool = False) -> bool:
        """Auto-open only on foreground with setting, default off on shared setup and silent on Windows boot."""
        if is_silent_boot:
            return False
        if not self.settings_store:
            return False
        settings = self.settings_store.load()
        return settings.get("autoOpenOnForeground") is True
