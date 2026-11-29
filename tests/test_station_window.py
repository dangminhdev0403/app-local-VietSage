"""UI tests for unified StationWindow (Máy quét CCCD + Camera tabs)."""

import gc
from pathlib import Path
from tempfile import TemporaryDirectory
import tkinter as tk
import unittest

from app.station_window import StationWindow


class StationWindowTests(unittest.TestCase):
    def test_station_window_has_unified_scanner_and_camera_tabs(self):
        with TemporaryDirectory() as tmp:
            root = tk.Tk()
            root.withdraw()
            window = None
            try:
                window = StationWindow(
                    root,
                    lambda: (
                        {"paired": True, "status": "online", "account": {"isLoggedIn": True, "email": "letan@hotel.vn"}},
                        {"pluginConnected": True, "cardRead": False},
                    ),
                    [
                        ("connect", "Kết nối trạm VietSage", lambda *_: None),
                        ("web", "Mở VietSage", lambda *_: None),
                        ("reader", "Kiểm tra đầu đọc", lambda *_: None),
                        ("account", "Liên kết tài khoản", lambda *_: None),
                        ("disconnect", "Ngắt kết nối trạm", lambda *_: None),
                    ],
                    camera_settings_path=Path(tmp) / "camera_settings.json",
                    camera_outbox_path=Path(tmp) / "camera_outbox.db",
                    camera_isolated=False,
                )
                tab_texts = [window.notebook.tab(tab_id, "text") for tab_id in window.notebook.tabs()]
                self.assertEqual(tab_texts, ["Máy quét CCCD", "Camera"])

                window.apply_status((
                    {"paired": True, "status": "online", "account": {"isLoggedIn": True, "email": "letan@hotel.vn"}},
                    {"pluginConnected": True, "cardRead": False},
                ))
                self.assertIn("Đã kết nối VietSage", window.station.get())
                self.assertIn("Đã kết nối VietSage", window.station_badge.get())
                self.assertIn("letan@hotel.vn", window.account.get())
                self.assertEqual(window.buttons["account"].cget("text"), "Đăng xuất tài khoản")

                window.notebook.select(window.camera_panel)
                self.assertEqual(window.notebook.select(), str(window.camera_panel))
                window.shutdown()
            finally:
                window = None
                root.destroy()
                root = None
                gc.collect()


if __name__ == "__main__":
    unittest.main()
