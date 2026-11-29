"""Process-isolated camera worker (FFmpeg + ONNX Runtime CPU + PersonTracker).

Runs in a separate spawned child process so native OpenCV/ORT/FFmpeg faults
or heavy CPU loads never interrupt the main window or HN-212 CCCD scanner.
"""

import ctypes
from ctypes import wintypes
import msvcrt
import os
from pathlib import Path
import queue
import shutil
import subprocess
import threading
from time import monotonic
from uuid import uuid4

from app.camera.geometry import HEIGHT, ROOT, WIDTH, restore_camera_window


class CaptureError(RuntimeError):
    """A capture failure safe to show to the operator."""


def rtsp_input_args(url: str) -> list[str]:
    return ["-rtsp_transport", "tcp", "-timeout", "5000000", "-i", url]


def check_phone_adb(executable) -> None:
    try:
        result = subprocess.run(
            [str(executable), "devices"], capture_output=True, text=True, errors="replace",
            timeout=6, creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise CaptureError("ADB không phản hồi. Hãy cắm lại cáp USB rồi thử lại.") from None
    if result.returncode:
        raise CaptureError("ADB chưa khởi động được. Hãy cắm lại cáp USB rồi thử lại.")
    states = {parts[1] for line in result.stdout.splitlines()
              if len(parts := line.split()) >= 2 and parts[1] in ("device", "offline", "unauthorized")}
    if "device" in states:
        return
    if "unauthorized" in states:
        raise CaptureError("Mở khóa điện thoại và bấm Cho phép gỡ lỗi USB, rồi thử lại.")
    if "offline" in states:
        raise CaptureError("Điện thoại đang ngoại tuyến trong ADB. Hãy cắm lại cáp rồi thử lại.")
    raise CaptureError("ADB chưa thấy điện thoại. Mở khóa máy, bật Gỡ lỗi USB và dùng cáp truyền dữ liệu.")


def clothing_signatures(frame, boxes):
    """Describe color in the torso and legs without retaining images or faces."""
    import cv2
    import numpy as np

    signatures = {}
    for track_id, (left, top, right, bottom) in boxes.items():
        width, height = right - left, bottom - top
        if (width < 32 or height < 95 or not 1.15 <= height / width <= 4.8
                or left <= 5 or right >= WIDTH - 5 or top <= 5):
            continue
        x1, x2 = max(0, left + round(width * .25)), min(WIDTH, right - round(width * .25))
        y1, y2 = max(0, top + round(height * .25)), min(HEIGHT, top + round(height * .90))
        crop = frame[y1:y2, x1:x2]
        if crop.size == 0:
            continue
        hsv = cv2.cvtColor(cv2.resize(crop, (24, 40), interpolation=cv2.INTER_AREA), cv2.COLOR_BGR2HSV)
        parts = []
        for part in (hsv[:20], hsv[20:]):
            hue, saturation, value = part.reshape(-1, 3).T.astype(np.int32)
            bins = np.where(value < 45, 0, np.where(saturation < 45, 1 + value // 64, 5 + hue // 15))
            hist = np.bincount(bins, minlength=17).astype(np.float32)
            parts.append(hist / hist.sum())
        signatures[track_id] = tuple(float(v) for v in np.sqrt(np.concatenate(parts) * .5))
    return signatures


def _demo_video_path() -> Path:
    candidates = [
        ROOT / "assets" / "bus-simulated.mp4",
        ROOT / ".venv" / "camera-smoke" / "bus-simulated.mp4",
    ]
    for path in candidates:
        if path.is_file():
            return path
    return candidates[0]


def _resolve_input(mode: str, address: str):
    frame_filter = f"fps=12,scale={WIDTH}:{HEIGHT}"
    if mode == "phone":
        return (
            ["-probesize", "65536", "-analyzeduration", "1000000", "-f", "matroska", "-i", "pipe:0"],
            frame_filter,
            "Mất hình từ điện thoại. Kiểm tra cáp USB rồi bấm Bắt đầu để kết nối lại.",
        )
    if mode == "ezviz":
        try:
            restore_camera_window("Ezviz Studio")
        except RuntimeError:
            raise CaptureError("Mở Live View trong EZVIZ Studio rồi thử lại.") from None
        return (
            ["-f", "gdigrab", "-draw_mouse", "0", "-framerate", "12", "-i", "title=Ezviz Studio"],
            f"crop=936:526:232:147,{frame_filter}",
            "Không lấy được hình EZVIZ. Hãy mở Live View, giữ cửa sổ ở kích thước đã dùng và thử lại.",
        )
    if mode == "rtsp":
        if not address.lower().startswith(("rtsp://", "rtsps://")):
            raise CaptureError("Nhập địa chỉ luồng bắt đầu bằng rtsp:// hoặc rtsps://.")
        return (
            rtsp_input_args(address),
            frame_filter,
            "Không lấy được hình RTSP. Kiểm tra mạng, địa chỉ và quyền truy cập camera rồi thử lại.",
        )
    if mode == "demo":
        sample = _demo_video_path()
        if not sample.is_file():
            raise CaptureError("Không tìm thấy video dùng để chạy thử.")
        return (
            ["-stream_loop", "-1", "-re", "-i", str(sample)],
            frame_filter,
            "Không đọc được video dùng để chạy thử.",
        )
    raise CaptureError("Nguồn hình không được hỗ trợ.")


def _open_phone(stop_event, events_q):
    executable = shutil.which("scrcpy.exe")
    if not executable:
        executable = Path.home() / "AppData/Local/Programs/scrcpy-win64-v3.3.4/scrcpy.exe"
        if not executable.is_file():
            raise CaptureError("Không tìm thấy scrcpy trên máy này.")
    events_q.put(("status", "Đang mở camera sau của điện thoại qua USB…"))
    env = os.environ.copy()
    adb = shutil.which("adb.exe") or Path(executable).with_name("adb.exe")
    check_phone_adb(adb)
    env["ADB"] = str(adb)

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateNamedPipeW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    )
    kernel.CreateNamedPipeW.restype = wintypes.HANDLE
    kernel.ConnectNamedPipe.argtypes = (wintypes.HANDLE, wintypes.LPVOID)
    kernel.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    pipe = rf"\\.\pipe\CameraReception-{uuid4().hex}"
    handle = kernel.CreateNamedPipeW(pipe, 0x1, 0x8, 1, 0, 65536, 0, None)
    if handle == wintypes.HANDLE(-1).value:
        raise CaptureError("Không mở được kênh video cục bộ của scrcpy.")
    phone_proc = None
    try:
        phone_proc = subprocess.Popen(
            [
                str(executable), "--select-usb", "--video-source=camera", "--camera-facing=back",
                "--camera-size=1280x720", "--camera-fps=15", "--no-audio", "--no-control",
                "--no-window", "--record-format=mkv", f"--record={pipe}",
            ],
            cwd=Path(executable).parent, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        connected = threading.Event()
        aborted = threading.Event()

        def unblock_if_needed():
            for _ in range(60):
                if connected.wait(0.2):
                    return
                if stop_event.is_set() or phone_proc.poll() is not None:
                    break
            if not connected.is_set():
                aborted.set()
                writer = kernel.CreateFileW(pipe, 0x40000000, 0, None, 3, 0, None)
                if writer != wintypes.HANDLE(-1).value:
                    kernel.CloseHandle(writer)

        threading.Thread(target=unblock_if_needed, daemon=True).start()
        ready = kernel.ConnectNamedPipe(handle, None)
        connected.set()
        if (ready or ctypes.get_last_error() == 535) and not aborted.is_set():
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            handle = None
            return os.fdopen(descriptor, "rb", buffering=0), phone_proc
        raise CaptureError("Không nhận được hình từ scrcpy. Kiểm tra kết nối USB và quyền truy cập camera.")
    except Exception:
        if phone_proc is not None and phone_proc.poll() is None:
            phone_proc.terminate()
        raise
    finally:
        if handle is not None:
            kernel.CloseHandle(handle)


def _close_phone(phone_proc) -> None:
    if phone_proc is not None and phone_proc.poll() is None:
        try:
            phone_proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            phone_proc.terminate()
            try:
                phone_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                phone_proc.kill()


def run_camera_worker(mode: str, address: str, model_path: str | None, stop_event, events_q, obs_q, latest_q) -> None:
    """Target function executed inside an isolated spawned camera process."""
    process = None
    phone_input = None
    phone_proc = None

    def _watch_stop():
        stop_event.wait()
        proc = process
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass

    try:
        ffmpeg = shutil.which("ffmpeg.exe") or shutil.which("ffmpeg")
        if not ffmpeg:
            raise CaptureError("Không tìm thấy FFmpeg trên máy này.")

        input_args, frame_filter, input_error = _resolve_input(mode, address)
        if stop_event.is_set():
            return

        events_q.put(("status", "Đang nạp mô hình ONNX CPU…"))
        try:
            import cv2
            import numpy as np
            from app.camera.detector import ONNXDetectorCPU
            from app.camera.tracker import PersonTracker
        except ImportError as err:
            raise CaptureError(f"Thiếu thư viện camera ONNX ({err.name}).") from None

        try:
            detector = ONNXDetectorCPU(
                model_path=model_path,
                conf_threshold=0.20,
                target_classes=(0,),
                num_threads=2,
            )
        except FileNotFoundError:
            raise CaptureError("Không tìm thấy mô hình ONNX (models/yolo26n.onnx).") from None

        tracker = PersonTracker(high_thresh=0.45, low_thresh=0.20)
        if stop_event.is_set():
            return

        events_q.put(("status", "Đang kết nối nguồn hình…"))
        if mode == "phone":
            phone_input, phone_proc = _open_phone(stop_event, events_q)
            if stop_event.is_set():
                return

        process = subprocess.Popen(
            [
                ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error",
                *input_args, "-map", "0:v:0", "-an", "-vf", frame_filter,
                "-pix_fmt", "bgr24", "-f", "rawvideo", "pipe:1",
            ],
            stdin=phone_input if phone_input is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if phone_input is not None:
            phone_input.close()
            phone_input = None

        threading.Thread(target=_watch_stop, daemon=True).start()

        frame_number = 0
        frame_bytes = WIDTH * HEIGHT * 3
        pipe = process.stdout
        while not stop_event.is_set():
            raw = pipe.read(frame_bytes)
            if stop_event.is_set():
                return
            if len(raw) != frame_bytes:
                raise CaptureError(input_error)

            frame = np.frombuffer(raw, dtype=np.uint8).reshape(HEIGHT, WIDTH, 3)
            result = detector.detect(frame)
            if stop_event.is_set():
                return

            boxes, scores = tracker.update(result.boxes, result.scores)
            qualified = {tid: boxes[tid] for tid, sc in scores.items() if sc >= 0.45}

            frame_number += 1
            try:
                obs_q.put_nowait((monotonic(), boxes, clothing_signatures(frame, qualified)))
            except queue.Full:
                raise CaptureError("Bộ đếm không xử lý kịp hình. Hãy dừng rồi kết nối lại.") from None

            rgb_bytes = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB).tobytes()
            try:
                latest_q.get_nowait()
            except queue.Empty:
                pass
            try:
                latest_q.put_nowait((frame_number, rgb_bytes, boxes))
            except queue.Full:
                pass

    except CaptureError as error:
        if not stop_event.is_set():
            events_q.put(("error", str(error)))
    except Exception:
        if not stop_event.is_set():
            events_q.put(("error", "Không khởi động được nhận diện ONNX. Hãy thử lại."))
    finally:
        if phone_input is not None:
            try:
                phone_input.close()
            except OSError:
                pass
        if process is not None:
            if process.poll() is None:
                try:
                    process.terminate()
                except OSError:
                    pass
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if process.stdout is not None:
                try:
                    process.stdout.close()
                except OSError:
                    pass
        _close_phone(phone_proc)
