"""Persist camera profiles and read settings from the previous single-camera app."""

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from app.camera.geometry import HEIGHT, WIDTH, Zone


FORMAT_VERSION = 2
MODES = {"ezviz", "rtsp", "demo", "rtsp_direct", "phone"}
CRYPTPROTECT_UI_FORBIDDEN = 0x1
LEGACY_SOURCES = {
    "EZVIZ Studio · từ xa": "ezviz",
    "RTSP · go2rtc nội bộ": "rtsp",
    "Video mẫu": "demo",
}


class ProfileConfigError(ValueError):
    """The settings contain an invalid or unsupported camera profile."""


@dataclass(frozen=True)
class CameraProfile:
    id: str
    name: str
    area: str
    mode: str
    stream: str = field(default="", repr=False)
    zones: tuple[Zone, Zone] | None = None
    region: Zone | None = None


def validate_stream(name: str) -> bool:
    return (
        isinstance(name, str)
        and name not in {".", ".."}
        and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name) is not None
    )


def validate_rtsp_url(value: str) -> bool:
    if not isinstance(value, str) or not 0 < len(value) <= 8192:
        return False
    if not re.fullmatch(r"[A-Za-z0-9_.~:/?\[\]@!$&'()*+,;=%-]+", value):
        return False
    if re.search(r"%(?![0-9A-Fa-f]{2})|%(?:[01][0-9A-Fa-f]|7[fF])", value):
        return False
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
    except ValueError:
        return False
    if url.scheme not in {"rtsp", "rtsps"} or not host or port == 0:
        return False

    userinfo, separator, authority = url.netloc.rpartition("@")
    if separator:
        username, _, password = userinfo.partition(":")
        if not username or "@" in username or "@" in password:
            return False
        if any(char in userinfo for char in "/?[]"):
            return False
    if authority.startswith("["):
        if not re.fullmatch(r"\[[^\[\]]+\](?::[0-9]+)?", authority):
            return False
        try:
            return ipaddress.ip_address(host).version == 6 and "%" not in host
        except ValueError:
            return False
    if not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?", authority):
        return False
    if re.fullmatch(r"[0-9.]+", host) and "." in host:
        try:
            return ipaddress.ip_address(host).version == 4
        except ValueError:
            return False
    labels = host.removesuffix(".").split(".")
    return len(host.removesuffix(".")) <= 253 and all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
        for label in labels
    )


class _DataBlob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def _dpapi(value: bytes, *, decrypt: bool) -> bytes:
    if os.name != "nt":
        raise ProfileConfigError("Lưu và đọc địa chỉ RTSP trực tiếp cần tài khoản Windows.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    function = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    function.argtypes = [
        ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
    ]
    function.restype = wintypes.BOOL
    free = kernel32.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p

    buffer = ctypes.create_string_buffer(value)
    source = _DataBlob(len(value), ctypes.addressof(buffer))
    output = _DataBlob()
    try:
        if not function(ctypes.byref(source), None, None, None, None,
                        CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(output)):
            if decrypt:
                raise ProfileConfigError("Không mở được địa chỉ RTSP đã lưu bằng tài khoản Windows này.")
            raise ProfileConfigError("Windows không bảo vệ được địa chỉ RTSP. Chưa lưu cấu hình.")
        return ctypes.string_at(output.data, output.size)
    finally:
        ctypes.memset(source.data, 0, source.size)
        if output.data:
            ctypes.memset(output.data, 0, output.size)
            free(output.data)


def _read_direct_stream(value) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= 32768:
        raise ProfileConfigError("Thiếu địa chỉ RTSP đã được bảo vệ.")
    try:
        url = _dpapi(b64decode(value, validate=True), decrypt=True).decode("utf-8")
    except (Base64Error, UnicodeError) as error:
        raise ProfileConfigError("Dữ liệu RTSP được bảo vệ không hợp lệ.") from error
    if not validate_rtsp_url(url):
        raise ProfileConfigError("Địa chỉ RTSP đã lưu không hợp lệ.")
    return url


def _read_region(row):
    if row is None:
        return None
    if not isinstance(row, list) or len(row) != 4 or any(type(item) is not int for item in row):
        raise ProfileConfigError("Tọa độ vùng đếm không hợp lệ.")
    zone = Zone(*row)
    if not (0 <= zone.left <= zone.right - 24 and zone.right <= WIDTH
            and 0 <= zone.top <= zone.bottom - 24 and zone.bottom <= HEIGHT):
        raise ProfileConfigError("Vùng đếm quá nhỏ hoặc nằm ngoài hình ảnh.")
    return zone


def _read_zones(value):
    if value is None:
        return None
    if not isinstance(value, list) or len(value) != 2 or any(row is None for row in value):
        raise ProfileConfigError("Vùng đếm cũ phải có đủ hai vùng.")
    first, second = map(_read_region, value)
    if first.overlaps(second):
        raise ProfileConfigError("Hai vùng đếm cũ không được chồng nhau.")
    return first, second


def _read_profile(value):
    if not isinstance(value, dict):
        raise ProfileConfigError("Hồ sơ camera không hợp lệ.")

    camera_id = value.get("id")
    name = value.get("name")
    area = value.get("area", "")
    mode = value.get("mode")
    stream = value.get("stream", "")
    if not isinstance(camera_id, str) or not camera_id.strip():
        raise ProfileConfigError("Thiếu mã camera.")
    if not isinstance(name, str) or not name.strip() or not isinstance(area, str):
        raise ProfileConfigError("Thiếu tên camera hoặc khu vực không hợp lệ.")
    if not isinstance(mode, str) or mode not in MODES:
        raise ProfileConfigError("Nguồn camera không được hỗ trợ.")
    if mode == "rtsp" and not validate_stream(stream):
        raise ProfileConfigError("Tên luồng go2rtc không hợp lệ.")
    if mode != "rtsp" and stream != "":
        raise ProfileConfigError("Trường tên luồng chỉ áp dụng cho go2rtc.")
    if mode == "rtsp_direct":
        stream = _read_direct_stream(value.get("protected_stream"))
    return CameraProfile(camera_id, name, area, mode, stream, _read_zones(value.get("zones")),
                         _read_region(value.get("region")))


def _read_profiles(values):
    if not isinstance(values, list):
        raise ProfileConfigError("Danh sách camera không hợp lệ.")
    profiles = [_read_profile(value) for value in values]
    if len({profile.id for profile in profiles}) != len(profiles):
        raise ProfileConfigError("Có camera trùng mã trong cấu hình.")
    return profiles


def _read_legacy(data):
    if data.keys() - {"source", "stream", "zones"}:
        raise ProfileConfigError("Không nhận ra định dạng cấu hình camera.")
    if not data:
        return []
    source = data.get("source", "EZVIZ Studio · từ xa")
    if not isinstance(source, str) or source not in LEGACY_SOURCES:
        raise ProfileConfigError("Nguồn camera trong cấu hình cũ không hợp lệ.")
    saved_zones = data.get("zones")
    if saved_zones is None:
        saved_zones = {}
    if not isinstance(saved_zones, dict):
        raise ProfileConfigError("Vùng đếm trong cấu hình cũ không hợp lệ.")

    mode = LEGACY_SOURCES[source]
    stream = data.get("stream", "ezviz_c6n")
    if mode == "rtsp" and not validate_stream(stream):
        raise ProfileConfigError("Tên luồng go2rtc trong cấu hình cũ không hợp lệ.")

    active_key = f"rtsp:{stream}" if mode == "rtsp" else mode
    profiles = []
    for key in dict.fromkeys([active_key, *saved_zones]):
        mode, separator, stream = key.partition(":")
        if mode not in LEGACY_SOURCES.values() or (mode == "rtsp" and not validate_stream(stream)):
            raise ProfileConfigError("Nguồn vùng đếm trong cấu hình cũ không hợp lệ.")
        if mode != "rtsp" and separator:
            raise ProfileConfigError("Nguồn vùng đếm trong cấu hình cũ không hợp lệ.")
        name = stream if mode == "rtsp" else {"ezviz": "Camera EZVIZ", "demo": "Video mẫu"}[mode]
        camera_id = uuid5(NAMESPACE_URL, f"camera-ai-agents:legacy:{key}").hex
        profiles.append(CameraProfile(camera_id, name, "", mode, stream, _read_zones(saved_zones.get(key))))
    return profiles


def load_profiles(path: Path) -> list[CameraProfile]:
    try:
        with path.open(encoding="utf-8-sig") as config:
            data = json.load(config)
    except FileNotFoundError:
        return []
    except (UnicodeError, ValueError) as error:
        raise ProfileConfigError("Không đọc được định dạng cấu hình camera.") from error
    if not isinstance(data, dict):
        raise ProfileConfigError("Cấu hình camera không hợp lệ.")
    if "version" not in data:
        return _read_legacy(data)
    if type(data["version"]) is not int or data["version"] not in {1, FORMAT_VERSION}:
        raise ProfileConfigError("Phiên bản cấu hình camera chưa được hỗ trợ.")
    return _read_profiles(data.get("profiles"))


def save_profiles(path: Path, profiles: list[CameraProfile]):
    values = []
    for profile in profiles:
        zones = (
            [[zone.left, zone.top, zone.right, zone.bottom] for zone in profile.zones]
            if profile.zones is not None else None
        )
        value = {
            "id": profile.id,
            "name": profile.name,
            "area": profile.area,
            "mode": profile.mode,
            "stream": profile.stream if profile.mode != "rtsp_direct" else "",
            "zones": zones,
            "region": [profile.region.left, profile.region.top, profile.region.right, profile.region.bottom]
            if profile.region is not None else None,
        }
        if profile.mode == "rtsp_direct":
            if not validate_rtsp_url(profile.stream):
                raise ProfileConfigError("Địa chỉ RTSP trực tiếp không hợp lệ.")
            value["protected_stream"] = b64encode(
                _dpapi(profile.stream.encode("utf-8"), decrypt=False)
            ).decode("ascii")
        values.append(value)

    _read_profiles(values)
    load_profiles(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f"{path.name}.",
            suffix=".tmp", delete=False,
        ) as config:
            temp_path = Path(config.name)
            json.dump({"version": FORMAT_VERSION, "profiles": values}, config, ensure_ascii=False, indent=2)
            config.write("\n")
            config.flush()
            os.fsync(config.fileno())
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
