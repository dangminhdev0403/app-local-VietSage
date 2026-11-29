import threading
import time
import uuid
from datetime import datetime, timezone

from hn212_client import Hn212Client, LocalState


_SCAN_FRESHNESS_WINDOW = 30.0  # seconds


class HeadlessScannerEngine:
    """
    Headless HN212 scanner engine that runs in the background.
    Keeps scanner usable when the window closes, merges card data,
    guards against multi-guest data mixing, binds collection strictly
    to active fresh requests, and executes exact-once submissions
    without logging CCCD PII.
    """

    def __init__(
        self,
        ws_url: str = "ws://127.0.0.1:8000",
        get_agent_fn=None,
        get_active_command_fn=None,
        consume_command_fn=None,
        ensure_plugin_fn=None,
        build_payload_fn=None,
    ):
        self.ws_url = ws_url
        self.get_agent_fn = get_agent_fn
        self.get_active_command_fn = get_active_command_fn
        self.consume_command_fn = consume_command_fn
        self.ensure_plugin_fn = ensure_plugin_fn
        self.build_payload_fn = build_payload_fn

        self.state = LocalState(online=False, lastSeen=None, error=None)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()

        self._current_scan = None
        self._active_request_id = None
        self._reader_epoch = None
        self._reset_epoch = 0
        self._submitted_request_id = None
        self._last_completed_at = 0.0

        self._client = None
        self._client_thread = None
        self._watchdog_thread = None
        self._plugin_retry_count = 0
        self._max_plugin_retries = 5

    def reset(self):
        """Reset in-progress scan and active request binding."""
        with self.lock:
            self._current_scan = None
            self._active_request_id = None
            self._submitted_request_id = None
            self._reset_epoch += 1

    def start(self):
        """Start the background Hn212Client and watchdog threads."""
        self._client = Hn212Client(
            url=self.ws_url,
            on_message=self._on_message,
            state=self.state,
            stop=self.stop_event,
        )
        self._client_thread = threading.Thread(target=self._client.run, daemon=True)
        self._client_thread.start()

        if self.ensure_plugin_fn:
            self._watchdog_thread = threading.Thread(target=self._watchdog_loop, daemon=True)
            self._watchdog_thread.start()

    def stop(self):
        """Signal all threads to stop."""
        self.stop_event.set()

    def _watchdog_loop(self):
        """Periodically check HN212 plugin availability and recover from crashes with bounded retry."""
        while not self.stop_event.is_set():
            st = self.state.get()
            if not st.get("online"):
                if self._plugin_retry_count < self._max_plugin_retries:
                    self._plugin_retry_count += 1
                    try:
                        if self.ensure_plugin_fn:
                            self.ensure_plugin_fn()
                    except Exception:
                        pass
                else:
                    self.stop_event.wait(10)
                    self._plugin_retry_count = 0
            else:
                self._plugin_retry_count = 0
            with self.lock:
                if self._active_request_id and self.get_active_command_fn and self.get_active_command_fn() is None:
                    self._current_scan = None
                    self._active_request_id = None
            self.stop_event.wait(3)

    def _on_message(self, message: dict):
        """Process incoming HN212 WebSocket message strictly in memory."""
        if not isinstance(message, dict):
            return

        msg_id = str(message.get("id", ""))
        data = message.get("data")

        with self.lock:
            reader_epoch = self.state.get().get("connectedAt")
            if reader_epoch != self._reader_epoch:
                self._current_scan = None
                self._active_request_id = None
                self._reader_epoch = reader_epoch

            # Active scan request guard:
            # Observe active scanRequestId before accepting card fragments.
            # If no command is active or command is expired, drop message and reset partial data.
            active_cmd = self.get_active_command_fn() if self.get_active_command_fn else None
            if not active_cmd:
                self._current_scan = None
                self._active_request_id = None
                return

            cmd_id = active_cmd.get("scanRequestId")
            if not cmd_id or cmd_id == self._submitted_request_id:
                self._current_scan = None
                self._active_request_id = None
                return

            # Reset partial data if active request changed (new command arrived)
            if self._active_request_id and self._active_request_id != cmd_id:
                self._current_scan = None
            self._active_request_id = cmd_id

            # Process card metadata (id == "2")
            if msg_id == "2" and isinstance(data, dict):
                new_id_code = str(data.get("idCode", "")).strip()
                # Multi-guest guard: if different card tapped, reset
                if self._current_scan and self._current_scan.get("idCode"):
                    existing_id = self._current_scan.get("idCode", "")
                    if new_id_code and existing_id and new_id_code != existing_id:
                        self._current_scan = None

                if not self._current_scan:
                    self._current_scan = {
                        "scanId": str(uuid.uuid4()),
                        "scanRequestId": cmd_id,
                        "scannedAt": datetime.now(timezone.utc).isoformat(),
                        "complete": False,
                    }
                self._current_scan.update(data)

            # Process portrait photo (id == "4")
            elif msg_id == "4" and isinstance(data, dict):
                # Reject stale/orphaned portrait:
                # Must have an active card (with idCode) for THIS request before accepting photo
                if not self._current_scan or not self._current_scan.get("idCode"):
                    return
                if self._current_scan.get("scanRequestId") != cmd_id:
                    return

                raw_b64 = data.get("img_data") or data.get("dg2") or ""
                if raw_b64:
                    normalized = raw_b64 if raw_b64.startswith("data:") else f"data:image/jpeg;base64,{raw_b64}"
                    self._current_scan["photo"] = normalized
                    self._current_scan["photoDataUrl"] = normalized

            # Process verification flags
            for key in ("VerifyFace", "ChipAuthen", "VerifySOD"):
                if key in message and self._current_scan and self._current_scan.get("scanRequestId") == cmd_id:
                    val = message[key]
                    if key == "ChipAuthen":
                        self._current_scan["chipAuthenticated"] = (val == 1 or val is True)
                    elif key == "VerifySOD":
                        self._current_scan["sodVerified"] = (val == 1 or val is True)

            # Check completion criteria: idCode, personName, and photo must all be present
            has_name = bool(self._current_scan and self._current_scan.get("personName"))
            has_id = bool(self._current_scan and self._current_scan.get("idCode"))
            has_photo = bool(self._current_scan and self._current_scan.get("photo"))

            complete_scan = None
            if has_name and has_id and has_photo:
                self._current_scan["complete"] = True
                self._last_completed_at = time.time()
                complete_scan = dict(self._current_scan)
                self._current_scan = None
                self._active_request_id = None
                reset_epoch = self._reset_epoch

        if complete_scan:
            self._handle_completed_scan(complete_scan, cmd_id, reset_epoch)

    def _handle_completed_scan(self, scan: dict, expected_request_id: str, reset_epoch: int):
        """
        Evaluate and submit exact-once for the expected scanRequestId.
        Logs contain NO CCCD PII (no name, idCode, or photo).
        """
        agent = self.get_agent_fn() if self.get_agent_fn else None
        if not agent:
            return

        command = (
            self.consume_command_fn(expected_scan_request_id=expected_request_id)
            if self.consume_command_fn
            else None
        )
        if not command:
            return

        scan_request_id = command.get("scanRequestId")
        if not scan_request_id:
            return
        with self.lock:
            if self._reset_epoch != reset_epoch:
                return
            self._submitted_request_id = scan_request_id

        deadline = min(command["expiresAt"] / 1000, time.time() + _SCAN_FRESHNESS_WINDOW)
        payload = self.build_payload_fn(scan) if self.build_payload_fn else scan
        for delay in (0, 0.5, 1):
            if delay and self.stop_event.wait(delay):
                return
            remaining = deadline - time.time()
            if remaining <= 0 or self.stop_event.is_set() or self.get_agent_fn() is not agent:
                return
            with self.lock:
                if self._reset_epoch != reset_epoch:
                    return
            try:
                agent.submit(scan_request_id, payload, timeout=min(5, remaining))
                return
            except ValueError as error:
                status = getattr(error, "status", 0) or 0
                if not (getattr(error, "is_network_error", False) or status in (408, 429) or 500 <= status < 600):
                    return
