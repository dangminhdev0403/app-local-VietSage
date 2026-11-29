import json
import ssl
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from security_push_protocol import parse_ack, parse_rtlog_or_transaction, upload_response
from security_push_store import SecurityPushStore

DEFAULT_PUSH_HOST = "192.168.55.10"
DEFAULT_PUSH_PORT = 18081


class SecurityPushHandler(SimpleHTTPRequestHandler):
    store: SecurityPushStore = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def _text(self, body_str: str, status=200):
        body = body_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = parse_qs(parsed.query)

        sn_list = query.get("SN") or query.get("sn")
        sn = sn_list[0] if sn_list else None

        if sn and self.store:
            self.store.record_push_ping(sn)

        if path in {"/iclock/registry", "/iclock/push"}:
            return self._text("RegistryCode=VietSage\nRealtime=1\nServerVersion=3.0.1")

        if path in {"/iclock/cdata", "/iclock/cdata.php", "/iclock/ping"}:
            return self._text("OK")

        if path in {"/iclock/getrequest", "/iclock/getrequest.php"}:
            if not sn or not self.store:
                return self._text("OK")
            cmd = self.store.next_command(sn)
            return self._text(cmd if cmd else "OK")

        if path == "/iclock/fdata":
            return self._text(upload_response(path, query))

        return self._text("OK")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = parse_qs(parsed.query)

        length = int(self.headers.get("Content-Length", "0"))
        body_bytes = self.rfile.read(length) if length > 0 else b""
        body_str = body_bytes.decode("utf-8", errors="replace")

        sn_list = query.get("SN") or query.get("sn")
        sn = sn_list[0] if sn_list else None

        if sn and self.store:
            self.store.record_push_ping(sn)

        table_list = query.get("table") or query.get("tablename")
        table = table_list[0] if table_list else ""

        if path in {"/iclock/devicecmd", "/iclock/devicecmd.php"}:
            ack_data = parse_ack(body_str)
            if ack_data and sn and self.store:
                self.store.ack(sn, ack_data)
            return self._text("OK")

        if path in {"/iclock/cdata", "/iclock/cdata.php", "/iclock/querydata"}:
            ack_data = parse_ack(body_str)
            if ack_data and sn and self.store:
                self.store.ack(sn, ack_data)
            elif body_str and sn and self.store:
                for line in body_str.strip().split("\n"):
                    line_clean = line.strip()
                    if line_clean:
                        self.store.add_event(
                            sn,
                            parse_rtlog_or_transaction(line_clean, sn=sn, source_table=table),
                        )

            return self._text(upload_response(path, query))

        if path == "/iclock/fdata":
            return self._text("OK")

        return self._text("OK")

    def log_message(self, format, *args):
        pass


class SecurityPushServer:
    """
    HTTPS listener for Security PUSH integration on LAN (192.168.55.10:18081).
    Uses ignored runtime cert/key (.runtime/push_server.crt, .runtime/push_server.key).
    Reports setup-required if certificate files are missing.
    """

    def __init__(self, host: str = DEFAULT_PUSH_HOST, port: int = DEFAULT_PUSH_PORT, store: SecurityPushStore = None):
        self.host = host
        self.port = port
        root = Path(__file__).resolve().parent.parent
        self.crt_path = root / ".runtime" / "push_server.crt"
        self.key_path = root / ".runtime" / "push_server.key"
        self.store = store or SecurityPushStore()
        self.server = None
        self.thread = None
        self._is_running = False

    @property
    def is_setup_required(self) -> bool:
        return not (self.crt_path.exists() and self.key_path.exists())

    def get_status(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "setupRequired": self.is_setup_required,
            "running": self._is_running,
        }

    def start(self) -> bool:
        if self.is_setup_required:
            return False

        try:
            handler_cls = type("ConfiguredPushHandler", (SecurityPushHandler,), {"store": self.store})
            self.server = ThreadingHTTPServer((self.host, self.port), handler_cls)

            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=str(self.crt_path), keyfile=str(self.key_path))
            self.server.socket = ssl_ctx.wrap_socket(self.server.socket, server_side=True)

            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
            self._is_running = True
            return True
        except Exception:
            self._is_running = False
            return False

    def stop(self) -> None:
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        self._is_running = False
