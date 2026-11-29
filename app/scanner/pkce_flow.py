import base64
import hashlib
import hmac
import html
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse


def generate_pkce():
    """Generate PKCE verifier, S256 code challenge, and random state."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii").rstrip("=")
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    state = secrets.token_urlsafe(32)
    return {
        "verifier": verifier,
        "challenge": challenge,
        "state": state,
    }


_SUCCESS_HTML = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>VietSage Scanner · Đã nhận xác nhận</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #f8fafc;
      color: #0f172a;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
    }
    .card {
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 12px;
      padding: 32px;
      max-width: 420px;
      text-align: center;
      box-shadow: 0 4px 6px -1px rgba(0,0,0,0.05);
    }
    .icon {
      width: 48px;
      height: 48px;
      background: #dcfce7;
      color: #15803d;
      border-radius: 50%;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      font-size: 24px;
      margin-bottom: 16px;
    }
    h1 { font-size: 20px; margin: 0 0 8px 0; color: #0f172a; }
    p { font-size: 14px; color: #64748b; margin: 0; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">✓</div>
    <h1>Đã nhận xác nhận</h1>
    <p>Quay lại VietSage Scanner để xem trạng thái kết nối.</p>
  </div>
</body>
</html>"""


class _CallbackHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Do not log raw query params or secrets
        pass

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        server = self.server

        expected_path = getattr(server, "expected_path", "")
        expected_state = getattr(server, "expected_state", "")

        if path != expected_path:
            self.send_error(404, "Not Found")
            return

        if self.headers.get("Host") != f"127.0.0.1:{server.server_port}":
            self.send_error(403)
            return

        params = parse_qs(parsed.query)
        received_state = params.get("state", [""])[0]
        code = params.get("code", [""])[0]
        error = params.get("error", [""])[0]

        if not received_state or not hmac.compare_digest(received_state, expected_state):
            self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write("Lỗi: State không khớp hoặc không hợp lệ.".encode("utf-8"))
            return

        if error or not code:
            self.send_response(400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(f"Lỗi ủy quyền: {error or 'Thiếu authorization code'}".encode("utf-8"))
            return

        with server.result_lock:
            if server.done_event.is_set():
                self.send_error(409)
                return
            server.result = {"code": code, "state": received_state}
            server.done_event.set()

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(_SUCCESS_HTML.encode("utf-8"))))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(_SUCCESS_HTML.encode("utf-8"))



class EphemeralCallbackServer:
    """
    Ephemeral HTTP server bound strictly to 127.0.0.1 for PKCE single callback.
    """

    def __init__(self, callback_path: str, expected_state: str):
        # Bind ONLY to 127.0.0.1 on ephemeral port (0)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _CallbackHandler)
        self.port = self.httpd.server_address[1]
        self.httpd.expected_path = callback_path.rstrip("/")
        self.httpd.expected_state = expected_state
        self.httpd.done_event = threading.Event()
        self.httpd.result_lock = threading.Lock()
        self.httpd.result = None
        self.httpd.timeout = 0.5
        self._thread = None

    def start(self):
        def _serve():
            while not self.httpd.done_event.is_set():
                self.httpd.handle_request()

        self._thread = threading.Thread(target=_serve, daemon=True)
        self._thread.start()

    def wait_for_callback(self, timeout: float = 120.0):
        """Wait up to timeout seconds for single callback, then shut down."""
        try:
            signaled = self.httpd.done_event.wait(timeout)
            if not signaled:
                raise TimeoutError("Hết thời gian chờ xác thực từ trình duyệt (120s)")
            result = self.httpd.result or {}
            if "error" in result:
                raise ValueError(f"Xác thực thất bại: {result['error']}")
            return result
        finally:
            self.close()

    def close(self):
        self.httpd.done_event.set()
        try:
            self.httpd.server_close()
        except Exception:
            pass


def build_device_connect_flow(base_url: str):
    """
    Prepare Device Wire onboarding flow:
    URL: {base_url}/scanner/connect?port=<port>&state=<state>&challenge=<challenge>
    Callback: /vietsage-scanner/connect
    """
    pkce = generate_pkce()
    server = EphemeralCallbackServer(
        callback_path="/vietsage-scanner/connect",
        expected_state=pkce["state"],
    )
    server.start()

    query = urlencode({
        "port": server.port,
        "state": pkce["state"],
        "challenge": pkce["challenge"],
    })
    connect_url = f"{base_url.rstrip('/')}/scanner/connect?{query}"

    return {
        "connectUrl": connect_url,
        "server": server,
        "verifier": pkce["verifier"],
        "state": pkce["state"],
        "port": server.port,
    }


def build_account_connect_flow(base_url: str):
    """
    Prepare Account Wire onboarding flow:
    URL: {base_url}/scanner/account?port=<port>&state=<state>&challenge=<challenge>
    Callback: /vietsage-scanner/account
    """
    pkce = generate_pkce()
    server = EphemeralCallbackServer(
        callback_path="/vietsage-scanner/account",
        expected_state=pkce["state"],
    )
    server.start()

    query = urlencode({
        "port": server.port,
        "state": pkce["state"],
        "challenge": pkce["challenge"],
    })
    connect_url = f"{base_url.rstrip('/')}/scanner/account?{query}"

    return {
        "connectUrl": connect_url,
        "server": server,
        "verifier": pkce["verifier"],
        "state": pkce["state"],
        "port": server.port,
    }
