"""Reusable in-place Tkinter Camera workspace embedded inside StationWindow."""

from dataclasses import replace
from pathlib import Path
from queue import Empty, Queue
import socket
import subprocess
from threading import Thread
import tkinter as tk
from tkinter import messagebox, ttk
from uuid import uuid4

from PIL import Image, ImageTk

from app.camera.capture import probe_rtsp
from app.camera.geometry import HEIGHT, ROOT, WIDTH, Zone, foot
from app.camera.outbox import CameraOutbox
from app.camera.profiles import (
    CameraProfile, ProfileConfigError, load_profiles, save_profiles, validate_rtsp_url,
)
from app.camera.relay import RelayError, register_stream, remove_stream, stream_name
from app.camera.runtime import CameraRuntime


BG = "#f4f6f5"
SURFACE = "#ffffff"
INK = "#16302d"
MUTED = "#4a615e"
BORDER = "#d4e0dd"
STAGE = "#101f23"
ZONE_COLOR = "#75ecb6"

MODES = {
    "rtsp": "RTSP",
    "demo": "Video mẫu",
    "phone": "Camera điện thoại (scrcpy)",
}
RTSP_MODES = {"rtsp", "rtsp_direct"}
STATES = {
    "idle": "Đã dừng",
    "connecting": "Đang kết nối",
    "live": "Đang chạy",
    "stopping": "Đang dừng",
    "error": "Mất kết nối",
}
GO2RTC = ROOT / "go2rtc" / "go2rtc.exe"
RELAY_URL = "rtsp://127.0.0.1:8554/"


class CameraPanel(tk.Frame):
    """Multi-camera ONNX counting workspace with isolated child worker processes."""

    def __init__(
        self,
        parent,
        *,
        settings_path: Path | None = None,
        outbox_path: Path | None = None,
        isolated: bool = True,
    ):
        super().__init__(parent, bg=BG)
        self.settings_path = Path(settings_path) if settings_path is not None else (ROOT / "camera_settings.json")
        self.outbox = CameraOutbox(outbox_path) if outbox_path is not None else None
        self.isolated = isolated

        self.config_error = False
        try:
            profiles = load_profiles(self.settings_path)
        except (OSError, ProfileConfigError):
            profiles = []
            self.config_error = True

        self.profiles = {profile.id: profile for profile in profiles}
        self.cameras = {
            camera_id: CameraRuntime(camera_id=camera_id, outbox=self.outbox, isolated=self.isolated)
            for camera_id in self.profiles
        }
        self.selected_id = None
        self.relay = None
        self.pending = {}
        self.closing = False
        self.draft = None
        self.editing = False
        self.drag_origin = self.drag_end = None
        self.photo = None
        self.viewport = None
        self._outbox_tick = 0

        self.camera_name = tk.StringVar(self)
        self.camera_source = tk.StringVar(self)
        self.connection = tk.StringVar(self)
        self.status = tk.StringVar(self)
        self.total = tk.StringVar(self)
        self.outbox_status = tk.StringVar(self, "Hàng đợi gửi · 0")
        self.count_mode = tk.StringVar(self)

        self._build()
        first = next(iter(self.profiles), None)
        self.select_camera(first)
        self._refresh_outbox_label()
        self._tick_job = self.after(35, self.tick)

    @property
    def profile(self):
        return self.profiles.get(self.selected_id)

    @property
    def camera(self):
        return self.cameras.get(self.selected_id)

    @property
    def region(self):
        return self.profile.region if self.profile else None

    def _build(self):
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=16, pady=(12, 0))
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        sidebar = tk.Frame(body, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        sidebar.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        side_head = tk.Frame(sidebar, bg=SURFACE, padx=10, pady=8)
        side_head.pack(fill="x")
        tk.Label(side_head, text="Danh sách camera", bg=SURFACE, fg=INK, font=("Segoe UI Semibold", 12)).pack(side="left")
        self.add_button = ttk.Button(side_head, text="Thêm", style="Action.TButton", command=self.edit_profile)
        self.add_button.pack(side="right")

        list_frame = tk.Frame(sidebar, bg=SURFACE)
        list_frame.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.list = ttk.Treeview(
            list_frame, columns=("state",), show="tree headings",
            style="Station.Treeview", selectmode="browse",
        )
        self.list.heading("#0", text="Tên")
        self.list.heading("state", text="Trạng thái")
        self.list.column("#0", width=148, minwidth=110, stretch=False)
        self.list.column("state", width=98, minwidth=86, stretch=False)
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.list.yview)
        self.list.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.list.pack(side="left", fill="both", expand=True)
        self.list.bind("<<TreeviewSelect>>", self.on_selection)
        for camera_id in self.profiles:
            self.update_row(camera_id)

        detail = tk.Frame(body, bg=BG)
        detail.grid(row=0, column=1, sticky="nsew")
        detail.grid_rowconfigure(1, weight=1)
        detail.grid_columnconfigure(0, weight=1)

        toolbar = tk.Frame(detail, bg=SURFACE, padx=10, pady=6, highlightthickness=1, highlightbackground=BORDER)
        toolbar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))
        name_frame = tk.Frame(toolbar, bg=SURFACE)
        name_frame.pack(side="left", fill="x", expand=True)
        tk.Label(
            name_frame, textvariable=self.camera_name, bg=SURFACE, fg=INK, anchor="w",
            font=("Segoe UI Semibold", 12), wraplength=240, justify="left",
        ).pack(fill="x")
        tk.Label(
            name_frame, textvariable=self.camera_source, bg=SURFACE, fg=MUTED, anchor="w",
            font=("Segoe UI", 10), wraplength=240, justify="left",
        ).pack(fill="x")
        self.toggle_button = ttk.Button(toolbar, text="Bắt đầu", style="Action.TButton", command=self.toggle)
        self.toggle_button.pack(side="right", padx=(6, 0))
        self.config_button = ttk.Button(
            toolbar, text="Cấu hình", style="Tool.TButton",
            command=lambda: self.edit_profile(self.profile),
        )
        self.config_button.pack(side="right", padx=(6, 0))

        self.canvas = tk.Canvas(detail, bg=STAGE, highlightthickness=0, takefocus=False, width=1, height=1)
        self.canvas.grid(row=1, column=0, sticky="nsew")
        self.canvas.bind("<Configure>", lambda _: self.paint())
        self.canvas.bind("<ButtonPress-1>", self.begin_drag)
        self.canvas.bind("<B1-Motion>", self.move_drag)
        self.canvas.bind("<ButtonRelease-1>", self.end_drag)

        panel = tk.Frame(detail, bg=SURFACE, padx=12, pady=12, highlightthickness=1, highlightbackground=BORDER)
        panel.grid(row=1, column=1, sticky="nsew", padx=(10, 0))
        panel.grid_columnconfigure((0, 1), weight=1, minsize=78)
        panel.grid_rowconfigure(9, weight=1)

        tk.Label(panel, text="Lượt ra/vào", bg=SURFACE, fg=INK, font=("Segoe UI Semibold", 12)).grid(
            row=0, columnspan=2, sticky="w"
        )
        tk.Label(panel, textvariable=self.connection, bg=SURFACE, fg=MUTED, font=("Segoe UI", 10)).grid(
            row=1, columnspan=2, sticky="w", pady=(1, 10)
        )
        tk.Label(panel, textvariable=self.total, bg=SURFACE, fg=INK, font=("Segoe UI Semibold", 30)).grid(
            row=2, columnspan=2, sticky="w", pady=(0, 6)
        )
        tk.Label(panel, textvariable=self.outbox_status, bg=SURFACE, fg=MUTED, font=("Segoe UI", 10)).grid(
            row=3, columnspan=2, sticky="w", pady=(0, 8)
        )
        ttk.Separator(panel).grid(row=4, columnspan=2, sticky="ew", pady=(0, 8))
        tk.Label(panel, textvariable=self.count_mode, bg=SURFACE, fg=MUTED, font=("Segoe UI", 10)).grid(
            row=5, columnspan=2, sticky="w", pady=(0, 6)
        )
        self.full_button = ttk.Button(
            panel, text="Toàn bộ góc nhìn", style="Tool.TButton",
            command=lambda: self.save_counting_area(None),
        )
        self.full_button.grid(row=6, columnspan=2, sticky="ew", pady=(0, 5))
        self.edit_button = ttk.Button(panel, text="Khoanh vùng", style="Tool.TButton", command=self.edit)
        self.edit_button.grid(row=7, columnspan=2, sticky="ew")
        self.save_button = ttk.Button(panel, text="Lưu vùng", style="Action.TButton", command=self.apply_region)
        self.cancel_button = ttk.Button(panel, text="Hủy", style="Tool.TButton", command=self.cancel_edit)
        self.reset_button = ttk.Button(panel, text="Đặt lại số đếm", style="Tool.TButton", command=self.reset)
        self.reset_button.grid(row=10, columnspan=2, sticky="ew", pady=(12, 0))

        tk.Label(
            self, textvariable=self.status, anchor="w", bg=BG, fg=MUTED, justify="left",
            wraplength=860, font=("Segoe UI", 10),
        ).pack(fill="x", padx=16, pady=8)

    def state(self, camera_id):
        return "connecting" if camera_id in self.pending else self.cameras[camera_id].state

    def update_row(self, camera_id):
        profile = self.profiles[camera_id]
        label = STATES[self.state(camera_id)]
        if not self.list.exists(camera_id):
            self.list.insert("", "end", iid=camera_id, text=profile.name, values=(label,))
        elif self.list.item(camera_id, "text") != profile.name or self.list.set(camera_id, "state") != label:
            self.list.item(camera_id, text=profile.name, values=(label,))

    def on_selection(self, _event=None):
        selected = self.list.selection()
        camera_id = selected[0] if selected else None
        if camera_id == self.selected_id:
            return
        if self.editing:
            self.list.selection_set(self.selected_id)
            self.status.set("Lưu hoặc hủy vùng đang chỉnh trước khi đổi camera.")
            return
        self.select_camera(camera_id)

    def select_camera(self, camera_id):
        self.selected_id = camera_id
        if camera_id:
            self.list.selection_set(camera_id)
            self.list.see(camera_id)
        profile = self.profile
        self.camera_name.set(profile.name if profile else "Chưa có camera")
        if profile:
            source = "RTSP" if profile.mode in RTSP_MODES else MODES.get(profile.mode, "Cần cập nhật nguồn")
            self.camera_source.set(f"{source} · ONNX CPU")
        else:
            self.camera_source.set("")
        self.sync_details()
        self.show_status()
        self.paint()

    def show_status(self):
        if self.config_error:
            self.status.set("Không đọc được cấu hình camera. Kiểm tra tệp camera_settings.json.")
        elif not self.profile:
            self.status.set("Bấm Thêm để cấu hình camera mới.")
        else:
            state = self.state(self.selected_id)
            if state == "live":
                messages = {
                    "demo": "Video mẫu (ONNX CPU).",
                    "phone": "Cam Phone · giữ số người đồng thời lớn nhất, đặt đợt mới sau 60s trống.",
                }
                self.status.set(messages.get(self.profile.mode, "Đang đếm lượt (ONNX CPU tách tiến trình)."))
            elif state == "idle":
                hints = {
                    "ezviz": "Mở Cấu hình và nhập URL RTSP để dùng camera này.",
                    "rtsp": "PC cần truy cập được mạng chứa camera.",
                    "rtsp_direct": "PC cần truy cập được địa chỉ RTSP của camera hoặc đầu ghi.",
                    "demo": "Video mẫu để thử nhận diện ONNX và chỉnh vùng.",
                    "phone": "Cắm điện thoại Android qua USB và bật Gỡ lỗi USB rồi bấm Bắt đầu.",
                }
                self.status.set(hints.get(self.profile.mode, ""))
            else:
                self.status.set(self.camera.message if self.selected_id not in self.pending else "Đang khởi động go2rtc…")

    def _refresh_outbox_label(self):
        if self.outbox is None:
            self.outbox_status.set("Hàng đợi gửi · Tắt")
            return
        try:
            count = self.outbox.pending_count()
            self.outbox_status.set(f"Hàng đợi gửi · {count}")
        except Exception:
            self.outbox_status.set("Hàng đợi gửi · Lỗi đọc")

    def sync_details(self):
        camera = self.camera
        state = self.state(self.selected_id) if camera else None
        busy = camera is not None and (camera.session is not None or self.selected_id in self.pending)
        editing = self.editing
        self.connection.set(STATES[state] if state else "—")
        self.total.set(str(camera.counter.total) if camera else "—")
        self.count_mode.set(
            "Đang khoanh vùng" if editing else "Vùng đã chọn" if self.region
            else "Toàn bộ góc nhìn" if camera else ""
        )
        self.config_button.configure(
            state="normal" if camera and not busy and not editing and not self.config_error else "disabled"
        )
        self.add_button.configure(state="disabled" if self.config_error or editing else "normal")
        self.toggle_button.configure(
            text="Dừng" if busy else "Bắt đầu",
            state="normal" if (
                camera and (self.profile.mode in MODES or self.profile.mode in RTSP_MODES)
                and state != "stopping" and self.selected_id not in self.pending
                and not (state == "error" and busy) and not editing
            ) else "disabled",
        )
        self.edit_button.configure(state="normal" if state == "live" and not editing and not self.config_error else "disabled")
        self.full_button.configure(state="normal" if camera and self.region and not editing and not self.config_error else "disabled")
        self.save_button.configure(state="normal" if editing and self.draft else "disabled")
        self.reset_button.configure(state="normal" if camera and camera.counter.total and not editing else "disabled")

    def persist(self, profiles):
        try:
            save_profiles(self.settings_path, list(profiles.values()))
        except (OSError, ProfileConfigError):
            return False
        self.profiles = profiles
        return True

    def edit_profile(self, profile=None):
        if self.config_error or self.editing:
            return
        top = self.winfo_toplevel()
        dialog = tk.Toplevel(top, bg=SURFACE)
        dialog.title("Cấu hình camera" if profile else "Thêm camera")
        dialog.transient(top)
        dialog.resizable(False, False)
        dialog.grab_set()
        form = tk.Frame(dialog, bg=SURFACE, padx=16, pady=14)
        form.pack(fill="both", expand=True)

        name = tk.StringVar(dialog, value=profile.name if profile else "")
        initial_mode = profile.mode if profile and profile.mode in MODES else "rtsp"
        mode = tk.StringVar(dialog, value=MODES[initial_mode])
        stream = tk.StringVar(dialog, value=profile.stream if profile else "")
        notice = tk.StringVar(dialog)
        source_label = tk.StringVar(dialog)
        reveal = tk.BooleanVar(dialog, value=False)
        probing = False
        saving = False
        active_mode = initial_mode
        addresses = {active_mode: stream.get()}

        controls = [
            ttk.Entry(form, textvariable=name, width=43),
            ttk.Combobox(form, textvariable=mode, values=list(MODES.values()), state="readonly", width=41),
            ttk.Entry(form, textvariable=stream, width=43),
        ]
        for row, (label, control) in enumerate(zip(("Tên camera", "Nguồn hình"), controls)):
            tk.Label(form, text=label, bg=SURFACE, fg=INK).grid(row=row, column=0, sticky="w", padx=(0, 9), pady=5)
            control.grid(row=row, column=1, sticky="ew", pady=5)
        tk.Label(form, textvariable=source_label, bg=SURFACE, fg=INK).grid(row=2, column=0, sticky="w", padx=(0, 9))
        stream_entry = controls[-1]
        stream_entry.grid(row=2, column=1, sticky="ew", pady=5)
        connection_tools = tk.Frame(form, bg=SURFACE)
        connection_tools.grid(row=3, column=1, sticky="w", pady=(2, 3))

        def selected_mode():
            return next(key for key, label in MODES.items() if label == mode.get())

        def show_or_hide():
            stream_entry.configure(show="*" if selected_mode() == "rtsp" and not reveal.get() else "")

        def validate_source():
            kind = selected_mode()
            if kind != "rtsp":
                return kind, ""
            value = stream.get().strip()
            if validate_rtsp_url(value):
                return "rtsp_direct", value
            if profile and profile.mode == "rtsp" and value == profile.stream:
                return "rtsp", value
            notice.set("Dán URL bắt đầu bằng rtsp:// hoặc rtsps://.")
            stream_entry.focus_set()
            return None

        def try_connection():
            nonlocal probing
            source = validate_source()
            if probing or saving or not source:
                return
            kind, value = source
            if kind not in RTSP_MODES:
                return
            probing = True
            test_button.configure(state="disabled")
            notice.set("Đang thử đọc hình qua go2rtc…")

            def check():
                if kind == "rtsp":
                    return probe_rtsp(RELAY_URL + value)[1]
                temporary = stream_name(uuid4().hex)
                endpoint = register_stream(temporary, value)
                try:
                    return probe_rtsp(endpoint)[1]
                finally:
                    try:
                        remove_stream(temporary)
                    except RelayError:
                        pass

            def show_result(message, error):
                nonlocal probing
                if not dialog.winfo_exists():
                    return
                probing = False
                if selected_mode() == "rtsp":
                    test_button.configure(state="normal")
                if selected_mode() == "rtsp" and stream.get().strip() == value:
                    notice.set(error or message)

            self.run_relay_job(check, show_result)

        test_button = ttk.Button(connection_tools, text="Thử kết nối", style="Tool.TButton", command=try_connection)
        reveal_box = ttk.Checkbutton(connection_tools, text="Hiện địa chỉ", variable=reveal, command=show_or_hide)
        test_button.pack(side="left")

        def update_mode(_event=None):
            nonlocal active_mode
            kind = selected_mode()
            if active_mode != kind:
                addresses[active_mode] = stream.get()
                stream.set(addresses.get(kind, ""))
                active_mode = kind
            reveal.set(False)
            show_or_hide()
            reveal_box.pack_forget()
            if kind == "rtsp":
                stream_entry.configure(state="normal")
                connection_tools.grid()
                test_button.configure(state="disabled" if probing else "normal")
                reveal_box.pack(side="left", padx=(10, 0))
                source_label.set("URL RTSP")
                notice.set(
                    "Luồng đã lưu. Dán URL RTSP nếu muốn đổi nguồn."
                    if profile and profile.mode == "rtsp"
                    else "PC cần truy cập được địa chỉ trong URL RTSP."
                )
            else:
                stream_entry.configure(state="disabled")
                connection_tools.grid_remove()
                source_label.set("")
                notice.set("Dùng camera sau Android qua USB (ADB + scrcpy)." if kind == "phone" else "")

        def store():
            nonlocal saving
            if saving:
                return
            camera_name = name.get().strip()
            if not camera_name or len(camera_name) > 60:
                notice.set("Nhập tên camera tối đa 60 ký tự.")
                return
            source = validate_source()
            if not source:
                return
            kind, stream_value = source
            others = [item for item in self.profiles.values() if not profile or item.id != profile.id]
            if any(item.mode == kind and item.stream == stream_value for item in others):
                notice.set("Nguồn hình này đã được gán cho một camera.")
                return
            same_source = profile is not None and (profile.mode, profile.stream) == source
            key = profile.id if profile else uuid4().hex
            new = CameraProfile(
                key, camera_name, profile.area if profile else "", kind, stream_value,
                profile.zones if same_source else None, profile.region if same_source else None,
            )
            if not self.persist({**self.profiles, key: new}):
                notice.set("Không lưu được cấu hình camera.")
                return
            if not same_source:
                self.cameras[key] = CameraRuntime(camera_id=key, outbox=self.outbox, isolated=self.isolated)
            self.update_row(key)

            def finish(_result=None, error=None):
                if dialog.winfo_exists():
                    dialog.destroy()
                    self.select_camera(key)
                    if error:
                        self.status.set("Đã lưu camera. " + error + " Bấm Bắt đầu để thử lại.")
                    elif kind == "rtsp_direct":
                        self.status.set("Đã lưu và đăng ký luồng với go2rtc.")

            if kind == "rtsp_direct":
                saving = True
                notice.set("Đang đăng ký camera với go2rtc…")
                for field in controls:
                    field.configure(state="disabled")
                for widget in actions.winfo_children():
                    widget.configure(state="disabled")
                test_button.configure(state="disabled")
                dialog.protocol("WM_DELETE_WINDOW", lambda: None)
                self.run_relay_job(lambda: register_stream(stream_name(key), stream_value), finish)
            else:
                if profile and profile.mode == "rtsp_direct":
                    self.clean_relay_stream(key)
                finish()

        def remove():
            if not messagebox.askyesno(
                "Xóa cấu hình camera?", f"Xóa cấu hình và vùng đếm của “{profile.name}”?",
                parent=dialog,
            ):
                return
            remaining = {key: item for key, item in self.profiles.items() if key != profile.id}
            if not self.persist(remaining):
                notice.set("Không lưu được thay đổi.")
                return
            self.list.delete(profile.id)
            del self.cameras[profile.id]
            if profile.mode == "rtsp_direct":
                self.clean_relay_stream(profile.id)
            dialog.destroy()
            self.select_camera(next(iter(remaining), None))

        controls[1].bind("<<ComboboxSelected>>", update_mode)
        tk.Label(form, textvariable=notice, bg=SURFACE, fg=MUTED, anchor="w", justify="left", wraplength=440).grid(
            row=4, columnspan=2, sticky="ew", pady=8
        )
        actions = tk.Frame(form, bg=SURFACE)
        actions.grid(row=5, columnspan=2, sticky="ew")
        if profile:
            ttk.Button(actions, text="Xóa cấu hình", style="Tool.TButton", command=remove).pack(side="left")
        ttk.Button(actions, text="Lưu camera", style="Action.TButton", command=store).pack(side="right")
        ttk.Button(actions, text="Hủy", style="Tool.TButton", command=dialog.destroy).pack(side="right", padx=6)
        dialog.bind("<Return>", lambda _event: store())
        dialog.bind("<Escape>", lambda _event: dialog.destroy() if not saving else None)
        update_mode()
        controls[0].focus_set()

    def ensure_relay(self):
        try:
            with socket.create_connection(("127.0.0.1", 1984), timeout=0.15):
                return True
        except OSError:
            pass
        if not (GO2RTC.is_file() and GO2RTC.with_suffix(".yaml").is_file()):
            raise OSError("missing go2rtc")
        if self.relay is None or self.relay.poll() is not None:
            self.relay = subprocess.Popen(
                [str(GO2RTC), "-config", "go2rtc.yaml"], cwd=GO2RTC.parent,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        return False

    def run_relay_job(self, action, done):
        try:
            ready = self.ensure_relay()
        except OSError:
            done(None, "Không khởi động được go2rtc.")
            return
        result = Queue(maxsize=1)

        def work():
            try:
                result.put((action(), None))
            except RelayError as error:
                result.put((None, str(error)))
            except Exception:
                result.put((None, "Không thể kết nối với go2rtc."))

        def poll():
            if self.closing:
                return
            try:
                value, error = result.get_nowait()
            except Empty:
                self.after(80, poll)
            else:
                done(value, error)

        def launch():
            if not self.closing:
                Thread(target=work, daemon=True).start()
                poll()

        if ready:
            launch()
        else:
            self.after(700, launch)

    def clean_relay_stream(self, key):
        def cleanup():
            try:
                remove_stream(stream_name(key))
            except RelayError:
                pass

        Thread(target=cleanup, daemon=True).start()

    def toggle(self):
        key = self.selected_id
        camera, profile = self.camera, self.profile
        if camera is None or key in self.pending:
            return
        if camera.session is not None:
            camera.stop()
        elif profile.mode in RTSP_MODES:
            self.pending[key] = True
            self.run_relay_job(
                lambda: register_stream(stream_name(key), profile.stream)
                if profile.mode == "rtsp_direct" else RELAY_URL + profile.stream,
                lambda endpoint, error: self.start_rtsp(key, endpoint, error),
            )
        elif profile.mode in MODES:
            camera.start(profile.mode, "")
        self.update_row(key)
        self.sync_details()
        self.show_status()
        self.paint()

    def start_rtsp(self, key, endpoint, error):
        self.pending.pop(key, None)
        camera = self.cameras[key]
        if error:
            camera.state, camera.message = "error", error
        else:
            camera.start("rtsp", endpoint)
        self.update_row(key)
        if key == self.selected_id:
            self.sync_details()
            self.show_status()
            self.paint()

    def tick(self):
        if self.closing:
            return
        count_changed = False
        for key, camera in self.cameras.items():
            selected = key == self.selected_id
            previous = (camera.state, camera.message)
            previous_total = camera.counter.total
            previous_session = camera.session
            if not camera.poll(self.profiles[key].region, paused=selected and self.editing) and camera.session is previous_session:
                continue
            if camera.counter.total != previous_total:
                count_changed = True
            self.update_row(key)
            if selected:
                if self.editing and camera.state != "live":
                    self.finish_edit()
                self.sync_details()
                if not self.editing and previous != (camera.state, camera.message):
                    self.show_status()
                self.paint()
        self._outbox_tick += 1
        if count_changed or self._outbox_tick >= 40:
            self._outbox_tick = 0
            self._refresh_outbox_label()
        self._tick_job = self.after(35, self.tick)

    def reset(self):
        if messagebox.askyesno(
            "Đặt lại số đếm?", f"Đưa số lượt hiển thị của “{self.profile.name}” về 0?",
            parent=self.winfo_toplevel(),
        ):
            self.camera.reset()
            self.sync_details()

    def edit(self):
        self.editing = True
        self.draft = self.region
        self.save_button.grid(row=8, column=0, sticky="ew", pady=7, padx=2)
        self.cancel_button.grid(row=8, column=1, sticky="ew", pady=7, padx=2)
        self.status.set("Kéo chuột trên hình để chọn vùng đếm. Camera tạm ngừng đếm khi chỉnh.")
        self.sync_details()
        self.paint()

    def cancel_edit(self):
        if self.editing:
            self.finish_edit()
            self.show_status()

    def finish_edit(self):
        self.editing = False
        self.draft = None
        self.drag_origin = self.drag_end = None
        for widget in (self.save_button, self.cancel_button):
            widget.grid_remove()
        self.sync_details()
        self.paint()

    def apply_region(self):
        if self.editing and self.draft is not None:
            self.save_counting_area(self.draft)

    def save_counting_area(self, region):
        if region == self.region:
            self.cancel_edit()
            return
        if self.camera.counter.total and not messagebox.askyesno(
            "Đổi phạm vi đếm?", "Đổi phạm vi sẽ đặt số lượt hiện tại về 0.",
            parent=self.winfo_toplevel(),
        ):
            return
        updated = replace(self.profile, region=region)
        if not self.persist({**self.profiles, updated.id: updated}):
            self.status.set("Chưa lưu được phạm vi đếm. Kiểm tra quyền ghi.")
            return
        self.camera.reset()
        self.finish_edit()
        self.status.set("Đã lưu vùng đếm." if region else "Đang dùng toàn bộ góc nhìn.")

    def frame_point(self, event, clamp=False):
        if self.viewport is None:
            return None
        left, top, width, height = self.viewport
        x = round((event.x - left) * WIDTH / width)
        y = round((event.y - top) * HEIGHT / height)
        if not clamp and not (0 <= x <= WIDTH and 0 <= y <= HEIGHT):
            return None
        return min(WIDTH, max(0, x)), min(HEIGHT, max(0, y))

    def begin_drag(self, event):
        if self.editing:
            self.drag_origin = self.drag_end = self.frame_point(event)

    def move_drag(self, event):
        if self.drag_origin is not None:
            self.drag_end = self.frame_point(event, clamp=True)
            self.paint()

    def drag_zone(self):
        x1, y1 = self.drag_origin
        x2, y2 = self.drag_end
        return Zone(min(x1, x2), min(y1, y2), max(x1, x2), max(y1, y2))

    def end_drag(self, event):
        if self.drag_origin is None or not self.editing:
            return
        self.drag_end = self.frame_point(event, clamp=True)
        zone = self.drag_zone()
        self.drag_origin = self.drag_end = None
        if zone.right - zone.left < 24 or zone.bottom - zone.top < 24:
            self.status.set("Vùng quá nhỏ. Hãy kéo để vẽ vùng lớn hơn.")
        else:
            self.draft = zone
            self.status.set("Bấm Lưu vùng để áp dụng.")
        self.sync_details()
        self.paint()

    def paint(self):
        self.canvas.delete("all")
        width, height = self.canvas.winfo_width(), self.canvas.winfo_height()
        camera = self.camera
        if camera is None or camera.frame_bytes is None:
            self.viewport = None
            self.photo = None
            text = "Đang kết nối…" if camera and self.state(self.selected_id) == "connecting" else "Chưa có hình camera"
            self.canvas.create_text(
                width / 2, height / 2, text=text, fill="#d4e5e5",
                font=("Segoe UI Semibold", 14),
            )
            return
        ratio = min(width / WIDTH, height / HEIGHT)
        w, h = max(1, int(WIDTH * ratio)), max(1, int(HEIGHT * ratio))
        left, top = (width - w) // 2, (height - h) // 2
        self.viewport = left, top, w, h
        image = Image.frombytes("RGB", (WIDTH, HEIGHT), camera.frame_bytes)
        self.photo = ImageTk.PhotoImage(image.resize((w, h), Image.Resampling.BILINEAR))
        self.canvas.create_image(left, top, image=self.photo, anchor="nw")

        def point(x, y):
            return left + x * w / WIDTH, top + y * h / HEIGHT

        region = self.draft if self.editing else self.region
        if region is not None:
            self.canvas.create_rectangle(
                *point(region.left, region.top), *point(region.right, region.bottom),
                outline=ZONE_COLOR, width=2,
            )
        if self.drag_origin is not None:
            zone = self.drag_zone()
            self.canvas.create_rectangle(
                *point(zone.left, zone.top), *point(zone.right, zone.bottom),
                outline=ZONE_COLOR, width=2, dash=(5, 3),
            )
        if not self.editing:
            for box in camera.boxes.values():
                x1, y1, x2, y2 = box
                x, y = foot(box)
                color = ZONE_COLOR if region is None or region.contains(x, y) else "#e5f0ef"
                self.canvas.create_rectangle(*point(x1, y1), *point(x2, y2), outline=color, width=2)
                px, py = point(x, y)
                self.canvas.create_oval(px - 4, py - 4, px + 4, py + 4, fill=color, width=0)

    def shutdown(self):
        """Stop all isolated camera workers and local go2rtc relay."""
        self.closing = True
        if getattr(self, "_tick_job", None) is not None:
            try:
                self.after_cancel(self._tick_job)
            except tk.TclError:
                pass
            self._tick_job = None
        self.pending.clear()
        for camera in self.cameras.values():
            camera.stop()
        for camera in self.cameras.values():
            if camera.session is not None:
                camera.session.finished.wait(timeout=3.5)
        if self.relay is not None and self.relay.poll() is None:
            try:
                self.relay.terminate()
                self.relay.wait(timeout=2)
            except Exception:
                pass
