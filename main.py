"""VietSage Trạm lễ tân — unified Windows tray app (Máy quét CCCD + Camera ONNX CPU)."""

from functools import lru_cache
import io
import json
import multiprocessing
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox
import urllib.request
import webbrowser

import pystray
from PIL import Image, ImageDraw


if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys._MEIPASS)
    EXE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent
    EXE_DIR = BASE_DIR

if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.scanner import local_storage  # noqa: E402

runtime_dir = local_storage.get_appdata_dir()
os.environ["VIETSAGE_RUNTIME_DIR"] = str(runtime_dir)

try:
    log_file = open(runtime_dir / "service.log", "a", encoding="utf-8", buffering=1)
    if sys.stdout is None:
        sys.stdout = log_file
    if sys.stderr is None:
        sys.stderr = log_file
except Exception:
    if sys.stdout is None:
        sys.stdout = io.StringIO()
    if sys.stderr is None:
        sys.stderr = io.StringIO()

from app.scanner import receiver_server  # noqa: E402
from app.station_window import StationWindow  # noqa: E402


APP_TITLE = "VietSage Trạm lễ tân"


def is_port_in_use(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex(("127.0.0.1", port)) == 0
    except Exception:
        return False


def read_scanner_json(path: str):
    req = urllib.request.Request(f"http://127.0.0.1:8765{path}", headers={"Host": "127.0.0.1:8765"})
    with urllib.request.urlopen(req, timeout=1) as response:
        return json.load(response)


def is_scanner_healthy() -> bool:
    try:
        health = read_scanner_json("/api/health")
        return health.get("status") == "online" and health.get("interface") == "windows"
    except (OSError, ValueError):
        return False


def notify_foreground_instance() -> bool:
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8765/api/workstation/foreground",
            data=b"{}",
            headers={"Content-Type": "application/json", "Host": "127.0.0.1:8765"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3):
            return True
    except Exception:
        return False


def create_tray_icon_image() -> Image.Image:
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([2, 2, size - 3, size - 3], radius=16, fill=(8, 109, 88, 255), outline=(117, 236, 182, 230), width=3)
    draw.rounded_rectangle([16, 20, size - 17, size - 21], radius=6, fill=(254, 214, 91, 255))
    draw.line([28, 20, 28, size - 21], fill=(180, 140, 40, 255), width=2)
    draw.line([36, 20, 36, size - 21], fill=(180, 140, 40, 255), width=2)
    draw.line([16, 31, size - 17, 31], fill=(180, 140, 40, 255), width=2)
    draw.ellipse([size - 18, 4, size - 4, 18], fill=(16, 185, 129, 255), outline=(255, 255, 255, 255), width=2)
    return img


def run_startup_powershell(command, env=None):
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
        env=env, capture_output=True, text=True, check=True, timeout=10,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


@lru_cache(maxsize=1)
def get_startup_link_path() -> Path:
    result = run_startup_powershell("[Console]::Write([Environment]::GetFolderPath('Startup'))")
    folder = Path(result.stdout.strip())
    if not folder.is_absolute():
        raise OSError("Không tìm thấy thư mục tự khởi động Windows.")
    return folder / "VietSageScanner.lnk"


def is_startup_enabled() -> bool:
    try:
        return get_startup_link_path().is_file()
    except (OSError, subprocess.SubprocessError):
        return False


def toggle_startup(icon=None, item=None):
    if os.environ.get("VIETSAGE_SCANNER_LOCAL_TEST") == "1":
        return
    try:
        link = get_startup_link_path()
        if link.is_file():
            link.unlink()
            message = "Đã tắt tự khởi động cùng Windows."
        else:
            executable = Path(sys.executable).resolve()
            arguments = "--silent"
            if not getattr(sys, "frozen", False):
                windowless = executable.with_name("pythonw.exe")
                if windowless.is_file():
                    executable = windowless
                arguments = subprocess.list2cmdline([str(Path(__file__).resolve()), arguments])
            link.parent.mkdir(parents=True, exist_ok=True)
            env = {
                **os.environ,
                "VIETSAGE_SCANNER_STARTUP_LINK": str(link),
                "VIETSAGE_SCANNER_STARTUP_EXE": str(executable),
                "VIETSAGE_SCANNER_STARTUP_ARGS": arguments,
                "VIETSAGE_SCANNER_STARTUP_DIR": str(EXE_DIR),
            }
            run_startup_powershell(
                "$ErrorActionPreference='Stop'; $shell=New-Object -ComObject WScript.Shell; "
                "$link=$shell.CreateShortcut($env:VIETSAGE_SCANNER_STARTUP_LINK); "
                "$link.TargetPath=$env:VIETSAGE_SCANNER_STARTUP_EXE; "
                "$link.Arguments=$env:VIETSAGE_SCANNER_STARTUP_ARGS; "
                "$link.WorkingDirectory=$env:VIETSAGE_SCANNER_STARTUP_DIR; $link.Save()",
                env,
            )
            if not link.is_file():
                raise OSError("Shortcut has not been created")
            message = "Đã bật tự khởi động cùng Windows."
    except (OSError, subprocess.SubprocessError):
        message = "Không thể thay đổi cài đặt khởi động cùng Windows."
    if icon:
        icon.notify(message, title=APP_TITLE)


def check_hn212(icon, item):
    reader = receiver_server.HEADLESS_ENGINE.state
    if reader.has_valid_reader_state():
        message = "Đầu đọc HN-212 vừa đọc thẻ thành công."
    elif reader.get().get("online"):
        message = "Đã kết nối HN212 Plugin. Hãy quét thử trên VietSage để kiểm tra đầu đọc."
    else:
        receiver_server.ensure_hn212_plugin()
        message = "Chưa kết nối HN212 Plugin. Hãy kiểm tra cài đặt plugin và cáp USB."
    icon.notify(message, title=APP_TITLE)


def trigger_device_connect(icon=None, item=None):
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8765/api/workstation/connect-flow",
            data=b"{}", headers={"Content-Type": "application/json", "Host": "127.0.0.1:8765"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            url = json.loads(res.read()).get("connectUrl")
            if url:
                webbrowser.open(url)
                if icon:
                    icon.notify("Đang mở trình duyệt để kết nối trạm VietSage…", title=APP_TITLE)
    except Exception as e:
        if icon:
            icon.notify(f"Không thể bắt đầu kết nối: {e}", title=APP_TITLE)


def trigger_account_connect(icon=None, item=None):
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8765/api/account/connect-flow",
            data=b"{}", headers={"Content-Type": "application/json", "Host": "127.0.0.1:8765"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            url = json.loads(res.read()).get("connectUrl")
            if url:
                webbrowser.open(url)
                if icon:
                    icon.notify("Đang mở trình duyệt để liên kết tài khoản…", title=APP_TITLE)
    except Exception as e:
        if icon:
            icon.notify(f"Không thể bắt đầu liên kết tài khoản: {e}", title=APP_TITLE)


def is_auto_open_enabled() -> bool:
    try:
        return bool(receiver_server.ACCOUNT_SETTINGS.load().get("autoOpenOnForeground", False))
    except Exception:
        return False


def toggle_auto_open(icon=None, item=None):
    try:
        new_val = not is_auto_open_enabled()
        receiver_server.ACCOUNT_SETTINGS.save({"autoOpenOnForeground": new_val})
        if icon:
            msg = "Đã bật tự mở VietSage khi vào ca." if new_val else "Đã tắt tự mở VietSage."
            icon.notify(msg, title=APP_TITLE)
    except Exception as e:
        if icon:
            icon.notify(f"Không thể lưu cài đặt: {e}", title=APP_TITLE)


def is_account_logged_in() -> bool:
    try:
        return bool(receiver_server.ACCOUNT_CLIENT and receiver_server.ACCOUNT_CLIENT.is_logged_in())
    except Exception:
        return False


def trigger_account_logout(icon=None, item=None):
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8765/api/account/logout",
            data=b"{}", headers={"Content-Type": "application/json", "Host": "127.0.0.1:8765"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            pending = json.loads(res.read()).get("pendingLogout", False)
            if icon:
                message = (
                    "Đã đăng xuất trên trạm. VietSage sẽ xác nhận khi có mạng."
                    if pending else "Đã đăng xuất tài khoản VietSage."
                )
                icon.notify(message, title=APP_TITLE)
    except Exception as e:
        if icon:
            icon.notify(f"Lỗi khi đăng xuất: {e}", title=APP_TITLE)


def trigger_disconnect(icon=None, item=None):
    try:
        req = urllib.request.Request(
            "http://127.0.0.1:8765/api/workstation/settings",
            headers={"Host": "127.0.0.1:8765"}, method="DELETE",
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            data = json.loads(res.read())
            if icon:
                if data.get("pendingRevocation"):
                    icon.notify("Đã ngắt kết nối trạm cục bộ. Sẽ gửi lệnh hủy ủy quyền khi có mạng.", title=APP_TITLE)
                else:
                    icon.notify("Đã hủy ghép nối trạm thành công.", title=APP_TITLE)
    except Exception as e:
        if icon:
            icon.notify(f"Lỗi khi hủy ghép nối: {e}", title=APP_TITLE)


def run_server_thread(show_window):
    try:
        receiver_server.main(show_window)
    except Exception as e:
        print(f"Lỗi server receiver: {e}")


def main():
    is_silent = ("--silent" in sys.argv) or ("--background" in sys.argv) or ("/SILENT" in sys.argv)

    if is_scanner_healthy():
        if not is_silent:
            notify_foreground_instance()
        return
    if is_port_in_use(8765):
        if not is_silent:
            dialog = tk.Tk()
            dialog.withdraw()
            messagebox.showinfo(
                APP_TITLE,
                "Ứng dụng đang chạy trên cổng 8765. Chọn Thoát từ khay hệ thống rồi mở lại.",
                parent=dialog,
            )
            dialog.destroy()
        return

    foreground = threading.Event()
    requested_tab = [None]
    root = tk.Tk()
    if is_silent:
        root.withdraw()

    camera_settings = EXE_DIR / "camera_settings.json"
    camera_outbox = runtime_dir / "camera_outbox.db"

    window = StationWindow(
        root,
        lambda: (read_scanner_json("/api/workstation/settings"), read_scanner_json("/api/reader-health")),
        [
            ("connect", "Kết nối trạm VietSage", trigger_device_connect),
            ("web", "Mở VietSage", lambda *_: receiver_server.open_vietsage()),
            ("reader", "Kiểm tra đầu đọc", check_hn212),
            ("account", "Liên kết tài khoản", lambda *args: (
                trigger_account_logout(*args) if is_account_logged_in() else trigger_account_connect(*args)
            )),
            ("disconnect", "Ngắt kết nối trạm", trigger_disconnect),
        ],
        camera_settings_path=camera_settings,
        camera_outbox_path=camera_outbox,
    )

    def open_window(tab=None):
        requested_tab[0] = tab
        foreground.set()

    def check_foreground():
        if foreground.is_set():
            foreground.clear()
            tab = requested_tab[0]
            requested_tab[0] = None
            window.show(tab=tab)
        root.after(150, check_foreground)

    def exit_app(icon, _item):
        try:
            window.shutdown()
        except Exception:
            pass
        try:
            if icon:
                icon.stop()
        except Exception:
            pass
        os._exit(0)

    root.after(150, check_foreground)
    threading.Thread(target=run_server_thread, args=(lambda: open_window(None),), daemon=True).start()

    if not is_silent:
        threading.Thread(target=receiver_server.open_foreground, daemon=True).start()

    image = create_tray_icon_image()
    menu = pystray.Menu(
        pystray.MenuItem(f"{APP_TITLE} (Đang chạy)", None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Mở VietSage Trạm lễ tân", lambda *_: open_window(None), default=True),
        pystray.MenuItem("Tab Máy quét CCCD", lambda *_: open_window("scanner")),
        pystray.MenuItem("Tab Camera", lambda *_: open_window("camera")),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Kết nối trạm VietSage", trigger_device_connect),
        pystray.MenuItem("Tự mở VietSage khi vào ca", toggle_auto_open, checked=lambda item: is_auto_open_enabled()),
        pystray.MenuItem("Liên kết tài khoản VietSage", trigger_account_connect, visible=lambda item: not is_account_logged_in()),
        pystray.MenuItem("Đăng xuất tài khoản VietSage", trigger_account_logout, visible=lambda item: is_account_logged_in()),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Kiểm tra kết nối HN-212", check_hn212),
        pystray.MenuItem(
            "Khởi động cùng Windows",
            toggle_startup,
            checked=lambda item: is_startup_enabled(),
            visible=lambda item: os.environ.get("VIETSAGE_SCANNER_LOCAL_TEST") != "1",
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Hủy ghép nối trạm", trigger_disconnect),
        pystray.MenuItem("Thoát (Dừng camera & giữ ghép nối)", exit_app),
    )

    icon = pystray.Icon("VietSageStation", image, "VietSage · Trạm lễ tân (CCCD + Camera)", menu)
    try:
        icon.run_detached()
    except Exception as e:
        print(f"System tray notification: {e}", flush=True)
        root.deiconify()
        root.protocol("WM_DELETE_WINDOW", lambda: exit_app(icon, None))
    root.mainloop()


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()
