"""Register app-owned streams in the local go2rtc relay."""

from hashlib import sha256
from http.client import HTTPConnection, HTTPException
from ipaddress import ip_address
import re
from urllib.parse import unquote, urlencode, urlsplit

from app.camera.profiles import validate_rtsp_url


_HOST = "127.0.0.1"
_API_PORT = 1984
_RTSP_PORT = 8554
_TIMEOUT = 2.0
_NAME_PREFIX = "vietsage_"
_NAME_PATTERN = re.compile(r"vietsage_[0-9a-f]{32}")


class RelayError(RuntimeError):
    """A go2rtc failure safe to display without revealing a source URL."""


def stream_name(camera_id: str) -> str:
    """Return a stable app-owned stream name for a camera or test session."""
    if not isinstance(camera_id, str) or not camera_id:
        raise RelayError("Không xác định được mã luồng camera.")
    return _NAME_PREFIX + sha256(camera_id.encode("utf-8")).hexdigest()[:32]


def register_stream(name: str, url: str) -> str:
    """Set a runtime source in go2rtc and return its credential-free local URL."""
    _check_name(name)
    if not validate_rtsp_url(url):
        raise RelayError("URL RTSP của camera không hợp lệ.")

    source = urlsplit(url)
    if source.port == _RTSP_PORT and _is_loopback(source.hostname):
        raise RelayError("Hãy nhập URL của camera hoặc đầu ghi để cấu hình luồng go2rtc.")
    if source.scheme == "rtsp" and len(source.path) > 1:
        path_name = unquote(source.path[1:])
        if _request("GET", {"src": path_name}) == 200:
            raise RelayError("Đường dẫn RTSP trùng tên luồng đã có trong go2rtc.")

    _request("PATCH", {"name": name, "src": url})
    return f"rtsp://{_HOST}:{_RTSP_PORT}/{name}"


def remove_stream(name: str) -> None:
    """Remove an app-owned runtime stream from go2rtc."""
    _check_name(name)
    _request("DELETE", {"src": name})


def _is_loopback(host: str) -> bool:
    if host.rstrip(".").lower() == "localhost":
        return True
    try:
        address = ip_address(host)
    except ValueError:
        return False
    mapped = getattr(address, "ipv4_mapped", None)
    return address.is_loopback or (mapped is not None and mapped.is_loopback)


def _check_name(name: str) -> None:
    if not isinstance(name, str) or not _NAME_PATTERN.fullmatch(name):
        raise RelayError("Tên luồng không thuộc ứng dụng.")


def _request(method: str, query: dict) -> int:
    """Call the fixed loopback endpoint without redirects or environment proxies."""
    client = HTTPConnection(_HOST, _API_PORT, timeout=_TIMEOUT)
    try:
        client.request(method, "/api/streams?" + urlencode(query))
        with client.getresponse() as response:
            status = response.status
    except (OSError, HTTPException):
        raise RelayError("Không kết nối được với go2rtc trên máy này.") from None
    finally:
        client.close()

    if 200 <= status < 300 or (method in {"GET", "DELETE"} and status == 404):
        return status
    if status in (401, 403):
        raise RelayError("go2rtc từ chối truy cập. Hãy kiểm tra quyền kết nối trên máy này.")
    if method == "GET":
        raise RelayError("Không kiểm tra được danh sách luồng go2rtc.")
    if method == "PATCH":
        raise RelayError("go2rtc không đăng ký được luồng. Hãy kiểm tra URL RTSP và thử lại.")
    raise RelayError("go2rtc không xóa được luồng.")
