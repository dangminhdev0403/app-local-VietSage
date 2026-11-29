"""Manage isolated camera worker sessions and RTSP probing."""

import multiprocessing
import queue
import re
import shutil
import subprocess
import threading

from app.camera.geometry import HEIGHT, WIDTH
from app.camera.worker import CaptureError, check_phone_adb, clothing_signatures, rtsp_input_args, run_camera_worker


__all__ = [
    "CaptureError",
    "CaptureSession",
    "check_phone_adb",
    "clothing_signatures",
    "probe_rtsp",
]


def probe_rtsp(url: str) -> tuple[bool, str]:
    """Check for a video stream and return a message without connection details."""
    if not isinstance(url, str) or not url.lower().startswith(("rtsp://", "rtsps://")):
        return False, "Nhập địa chỉ luồng bắt đầu bằng rtsp:// hoặc rtsps://."
    ffprobe = shutil.which("ffprobe.exe") or shutil.which("ffprobe")
    if not ffprobe:
        return False, "Không tìm thấy FFprobe trên máy này."

    try:
        result = subprocess.run(
            [ffprobe, "-hide_banner", "-v", "error", *rtsp_input_args(url),
             "-select_streams", "v:0", "-show_entries", "stream=codec_type", "-of", "csv=p=0"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=12,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return False, "Kết nối quá thời gian. Kiểm tra mạng và địa chỉ camera."
    except OSError:
        return False, "Không khởi động được công cụ kiểm tra RTSP."

    if result.returncode == 0:
        if any(line.strip() == "video" for line in result.stdout.splitlines()):
            return True, "Kết nối thành công. Đã tìm thấy luồng hình."
        return False, "Kết nối được nhưng luồng không có video."

    error = result.stderr.lower()
    status = re.search(r"\b(?:failed|error):\s*(401|403|404)\b", error)
    if status and status[1] in {"401", "403"}:
        return False, "Camera từ chối truy cập. Kiểm tra tài khoản và mật khẩu hoặc mã xác minh."
    if status and status[1] == "404":
        return False, "Không tìm thấy luồng hình. Kiểm tra đường dẫn RTSP hoặc tên luồng go2rtc."
    if any(reason in error for reason in ("timed out", "connection refused", "unreachable",
                                          "resolve hostname", "no route to host")):
        return False, "Không kết nối được camera. Kiểm tra mạng, địa chỉ và cổng RTSP."
    return False, "Không đọc được luồng RTSP. Kiểm tra địa chỉ và quyền truy cập camera."


class CaptureSession:
    """Owns one process-isolated camera worker and exposes non-blocking queues."""

    def __init__(self, mode: str, address: str = "", *, model_path: str | None = None, isolated: bool = True):
        self.mode = mode
        self.address = address
        self.model_path = model_path
        self.isolated = isolated

        if isolated:
            ctx = multiprocessing.get_context("spawn")
            self._ctx = ctx
            self.latest = ctx.Queue(maxsize=1)
            self.observations = ctx.Queue(maxsize=300)
            self.events = ctx.Queue()
            self._ending = ctx.Event()
        else:
            self._ctx = None
            self.latest = queue.Queue(maxsize=1)
            self.observations = queue.Queue(maxsize=300)
            self.events = queue.Queue()
            self._ending = threading.Event()

        self.finished = threading.Event()
        self._process = None
        self._thread = None

    def start(self) -> None:
        if self.isolated:
            proc = self._ctx.Process(
                target=run_camera_worker,
                args=(
                    self.mode, self.address, self.model_path,
                    self._ending, self.events, self.observations, self.latest,
                ),
                daemon=True,
            )
            self._process = proc
            proc.start()
            self._thread = threading.Thread(target=self._watch_process, daemon=True)
            self._thread.start()
        else:
            self._thread = threading.Thread(target=self._run_in_process, daemon=True)
            self._thread.start()

    def _run_in_process(self) -> None:
        try:
            run_camera_worker(
                self.mode, self.address, self.model_path,
                self._ending, self.events, self.observations, self.latest,
            )
        finally:
            self.finished.set()

    def _watch_process(self) -> None:
        proc = self._process
        try:
            proc.join()
            exitcode = proc.exitcode
            if not self._ending.is_set() and exitcode not in (0, None):
                self.events.put((
                    "error",
                    "Tiến trình camera đã dừng đột ngột. Máy quét CCCD vẫn hoạt động bình thường.",
                ))
        finally:
            self.finished.set()

    def stop(self) -> None:
        self._ending.set()
        if self.isolated and self._process is not None:
            proc = self._process

            def _force_if_hung():
                proc.join(timeout=3.0)
                if proc.is_alive():
                    try:
                        proc.terminate()
                        proc.join(timeout=1.5)
                    except OSError:
                        pass
                if proc.is_alive():
                    try:
                        proc.kill()
                    except OSError:
                        pass

            threading.Thread(target=_force_if_hung, daemon=True).start()
