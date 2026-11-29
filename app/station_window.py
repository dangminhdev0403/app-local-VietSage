"""Unified Windows window for VietSage Trạm lễ tân (Máy quét CCCD + Camera)."""

from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

from app.camera.panel import BG, BORDER, CameraPanel, INK, MUTED, SURFACE


GREEN = "#086d58"
GREEN_ACTIVE = "#065545"


class StationWindow:
    """Single reception station window with in-place Scanner and Camera tabs."""

    def __init__(
        self,
        root,
        read_status,
        actions,
        *,
        camera_settings_path: Path | None = None,
        camera_outbox_path: Path | None = None,
        camera_isolated: bool = True,
    ):
        self.root = root
        self.read_status = read_status
        self.messages = queue.SimpleQueue()
        self.checking = False
        self.busy = set()

        self.root.title("VietSage · Trạm lễ tân")
        self.root.geometry("1180x720")
        self.root.minsize(920, 580)
        self.root.protocol("WM_DELETE_WINDOW", self.root.withdraw)
        self.root.configure(background=BG)
        self.root.option_add("*Font", ("Segoe UI", 11))

        self._configure_styles()

        self.station_badge = tk.StringVar(root, "Trạm · Đang kiểm tra")
        self.station = tk.StringVar(root, "Trạm · Đang kiểm tra")
        self.reader = tk.StringVar(root, "Đầu đọc HN-212 · Đang kiểm tra")
        self.account = tk.StringVar(root, "Tài khoản · Đang kiểm tra")
        self.notice = tk.StringVar(root)

        header = tk.Frame(root, bg=BG, padx=18, pady=10)
        header.pack(fill="x")
        tk.Label(
            header, text="VietSage Trạm lễ tân", bg=BG, fg=INK,
            font=("Segoe UI Semibold", 18),
        ).pack(side="left")
        tk.Label(
            header, textvariable=self.station_badge, bg=SURFACE, fg=INK,
            padx=12, pady=5, font=("Segoe UI", 10),
            highlightthickness=1, highlightbackground=BORDER,
        ).pack(side="right")

        self.notebook = ttk.Notebook(root, style="Station.TNotebook")
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        self.scanner_tab = tk.Frame(self.notebook, bg=BG)
        self.camera_panel = CameraPanel(
            self.notebook,
            settings_path=camera_settings_path,
            outbox_path=camera_outbox_path,
            isolated=camera_isolated,
        )
        self.notebook.add(self.scanner_tab, text="Máy quét CCCD")
        self.notebook.add(self.camera_panel, text="Camera")

        self._build_scanner_tab(actions)
        self.root.bind("<Escape>", lambda _: self.camera_panel.cancel_edit())
        self._drain_job = self.root.after(100, self.drain_messages)
        self._refresh_job = self.root.after(0, self.refresh)

    def _configure_styles(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Action.TButton", background=GREEN, foreground="white", bordercolor=GREEN, padding=(12, 8))
        style.map(
            "Action.TButton",
            background=[("disabled", "#dce6e3"), ("active", GREEN_ACTIVE)],
            foreground=[("disabled", "#526b64")],
        )
        style.configure("Tool.TButton", background=SURFACE, foreground=INK, bordercolor="#b5c6c3", padding=(10, 8))
        style.map("Tool.TButton", background=[("active", "#e5eeec")], foreground=[("disabled", "#718784")])
        style.configure("Station.Treeview", rowheight=32, fieldbackground=SURFACE, background=SURFACE, foreground=INK)
        style.map("Station.Treeview", background=[("selected", "#d5ebe5")], foreground=[("selected", INK)])
        style.configure("Station.TNotebook", background=BG, borderwidth=0)
        style.configure("Station.TNotebook.Tab", padding=(16, 8), font=("Segoe UI Semibold", 11))
        style.map(
            "Station.TNotebook.Tab",
            background=[("selected", SURFACE), ("!selected", "#e3eae8")],
            foreground=[("selected", GREEN), ("!selected", MUTED)],
        )

    def _build_scanner_tab(self, actions):
        container = tk.Frame(self.scanner_tab, bg=BG, padx=20, pady=20)
        container.pack(fill="both", expand=True)

        card = tk.Frame(container, bg=SURFACE, padx=24, pady=22, highlightthickness=1, highlightbackground=BORDER)
        card.pack(anchor="nw", fill="x", expand=False)
        card.grid_columnconfigure((0, 1), weight=1, uniform="scanner_actions")

        tk.Label(card, text="Trạng thái kết nối", bg=SURFACE, fg=INK, font=("Segoe UI Semibold", 14)).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 10)
        )
        for row, status_var in enumerate((self.station, self.reader, self.account), start=1):
            tk.Label(
                card, textvariable=status_var, bg=SURFACE, fg=INK, anchor="w", justify="left",
                font=("Segoe UI", 11), wraplength=680,
            ).grid(row=row, column=0, columnspan=2, sticky="w", pady=3)

        ttk.Separator(card).grid(row=4, column=0, columnspan=2, sticky="ew", pady=(14, 6))

        self.buttons = {}
        for index, (key, label, action) in enumerate(actions):
            style_name = "Action.TButton" if key == "connect" else "Tool.TButton"
            button = ttk.Button(
                card, text=label, style=style_name,
                command=lambda name=key, callback=action: self.run_action(name, callback),
            )
            button.grid(
                row=5 + index // 2, column=index % 2, sticky="ew",
                padx=(0, 10) if index % 2 == 0 else (0, 0), pady=(10, 0),
            )
            self.buttons[key] = button

        tk.Label(
            card, textvariable=self.notice, bg=SURFACE, fg=MUTED, anchor="w", justify="left",
            font=("Segoe UI", 10), wraplength=680,
        ).grid(row=9, column=0, columnspan=2, sticky="w", pady=(14, 0))

    def show(self, tab: str | None = None):
        if tab == "scanner":
            self.notebook.select(self.scanner_tab)
        elif tab == "camera":
            self.notebook.select(self.camera_panel)
        self.root.deiconify()
        self.root.lift()
        self.root.focus_set()

    def notify(self, message, title=None):
        self.messages.put(("notice", message))

    def run_action(self, key, action):
        if key == "disconnect" and not messagebox.askyesno(
            "Ngắt kết nối trạm", "Trạm này sẽ dừng nhận lệnh quét từ VietSage.", parent=self.root,
        ):
            return
        self.buttons[key].state(["disabled"])
        self.busy.add(key)
        self.notice.set("")

        def work():
            try:
                action(self, None)
            except (OSError, ValueError):
                self.notify("Chưa thực hiện được. Vui lòng thử lại.")
            finally:
                self.messages.put(("finished", key))

        threading.Thread(target=work, daemon=True).start()

    def refresh(self):
        if not self.checking and self.root.state() != "withdrawn":
            self.checking = True

            def work():
                try:
                    result = self.read_status()
                except (OSError, ValueError):
                    result = None
                self.messages.put(("status", result))

            threading.Thread(target=work, daemon=True).start()
        self._refresh_job = self.root.after(1_500, self.refresh)

    def apply_status(self, result):
        if result is None:
            self.station.set("Trạm · Đang khởi động")
            self.station_badge.set("Trạm · Đang khởi động")
            return
        station, reader = result
        paired = station.get("paired")
        pending = station.get("connectionPending")
        revoking = station.get("pendingRevocation")
        if revoking:
            label = "Đang chờ xác nhận ngắt kết nối"
        elif pending:
            label = "Đang chờ xác nhận trên VietSage"
        elif paired:
            label = "Đã kết nối VietSage" if station.get("status") == "online" else "Đã ghép nối · Ngoại tuyến"
        else:
            label = "Chưa kết nối"
        self.station.set(f"Trạm · {label}")
        self.station_badge.set(f"Trạm · {label}")

        reader_label = "Đã kết nối plugin" if reader.get("pluginConnected") else "Chưa kết nối plugin"
        if reader.get("cardRead"):
            reader_label = "Vừa đọc thẻ CCCD"
        self.reader.set(f"Đầu đọc HN-212 · {reader_label}")

        account = station.get("account") or {}
        signed_in = bool(account.get("isLoggedIn"))
        self.account.set(
            f"Tài khoản · {account.get('email') or 'Đã đăng nhập'}"
            if signed_in else "Tài khoản · Chưa đăng nhập"
        )
        if "account" in self.buttons:
            self.buttons["account"].configure(text="Đăng xuất tài khoản" if signed_in else "Liên kết tài khoản")
        for key, enabled in (
            ("connect", not paired and not pending and not revoking),
            ("disconnect", paired and not revoking),
        ):
            if key in self.buttons:
                self.buttons[key].state(["!disabled"] if enabled and key not in self.busy else ["disabled"])
        if station.get("connectionError"):
            self.notice.set(station["connectionError"])

    def drain_messages(self):
        while True:
            try:
                kind, value = self.messages.get_nowait()
            except queue.Empty:
                break
            if kind == "status":
                self.checking = False
                self.apply_status(value)
            elif kind == "finished":
                self.busy.discard(value)
                if value in self.buttons:
                    self.buttons[value].state(["!disabled"])
            else:
                self.notice.set(value)
        self._drain_job = self.root.after(100, self.drain_messages)

    def shutdown(self):
        for attr in ("_drain_job", "_refresh_job"):
            job = getattr(self, attr, None)
            if job is not None:
                try:
                    self.root.after_cancel(job)
                except tk.TclError:
                    pass
                setattr(self, attr, None)
        self.camera_panel.shutdown()
