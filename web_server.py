#!/usr/bin/env python3
"""Stage-1 HUNT web server: loopback-only, one fixed page, token session."""
from __future__ import annotations
import hashlib, hmac, http.cookies, secrets, signal, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SESSION_COOKIE = "hunt_web_session"
SESSION_TTL_SECONDS = 3 * 60 * 60
PAGE = b"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HUNT V2 local web server</title></head>
<body><main><h1>HUNT V2 web server is running</h1>
<p>This is the stage-1 placeholder page. No HUNT actions are available.</p>
</main></body></html>"""

def generate_launch_token() -> str:
    """Return 256 bits from Python's OS-backed cryptographic random source."""
    return secrets.token_urlsafe(32)

def _session_digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("ascii", "strict")).digest()

class HuntWebHTTPServer(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    def __init__(self, port: int, launch_token: str):
        self.port = port
        self._launch_token = launch_token
        self._token_lock = threading.Lock()
        self._token_consumed = False
        self._sessions: dict[bytes, float] = {}
        self._sessions_lock = threading.Lock()
        super().__init__(("127.0.0.1", port), HuntWebRequestHandler)
        self.port = self.server_address[1]
    @property
    def accepted_hosts(self) -> frozenset[str]:
        return frozenset((f"127.0.0.1:{self.port}", f"localhost:{self.port}"))
    def consume_launch_token(self, supplied: str) -> bool:
        with self._token_lock:
            if self._token_consumed or not hmac.compare_digest(supplied, self._launch_token):
                return False
            self._token_consumed = True
            self._launch_token = ""
            return True
    def create_session(self) -> str:
        value = secrets.token_urlsafe(32)
        with self._sessions_lock:
            self._sessions[_session_digest(value)] = time.monotonic() + SESSION_TTL_SECONDS
        return value
    def valid_session(self, value: str | None) -> bool:
        if not value: return False
        try: digest = _session_digest(value)
        except (UnicodeEncodeError, ValueError): return False
        now = time.monotonic()
        with self._sessions_lock:
            expiry = self._sessions.get(digest)
            if expiry is None: return False
            if expiry <= now:
                self._sessions.pop(digest, None)
                return False
            return True

class HuntWebRequestHandler(BaseHTTPRequestHandler):
    server: HuntWebHTTPServer
    protocol_version = "HTTP/1.1"
    server_version = "HUNT-Web"
    sys_version = ""
    def log_message(self, _format: str, *_args: object) -> None:
        # Never log request targets: the first URL carries the launch token.
        return
    def _reply(self, status: int, body: bytes = b"", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if headers:
            for name, value in headers.items(): self.send_header(name, value)
        self.end_headers()
        if body: self.wfile.write(body)
    def _host_is_valid(self) -> bool:
        values = self.headers.get_all("Host", [])
        return len(values) == 1 and values[0] in self.server.accepted_hosts
    def _origin_is_valid(self) -> bool:
        # Address-bar entry has no Origin/Referer. Every supplied value must match.
        candidates = []
        for name in ("Origin", "Referer"): candidates.extend(self.headers.get_all(name, []))
        if not candidates: return True
        for candidate in candidates:
            try:
                parsed = urlsplit(candidate)
                if not (parsed.scheme == "http" and parsed.netloc in self.server.accepted_hosts
                        and parsed.username is None and parsed.password is None):
                    return False
            except ValueError: return False
        return True
    def _cookie_value(self) -> str | None:
        cookie = http.cookies.SimpleCookie()
        try: cookie.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError: return None
        morsel = cookie.get(SESSION_COOKIE)
        return morsel.value if morsel else None
    def do_GET(self) -> None:
        if not self._host_is_valid():
            self._reply(400, b"Bad Request: invalid Host header\n", {"Content-Type":"text/plain; charset=utf-8"})
            return
        parsed = urlsplit(self.path)
        if self.server.valid_session(self._cookie_value()):
            if parsed.path != "/":
                self._reply(404, b"Not Found\n", {"Content-Type":"text/plain; charset=utf-8"})
            elif parsed.query:
                self._reply(303, b"", {"Location":"/"})
            else:
                self._reply(200, PAGE, {"Content-Type":"text/html; charset=utf-8",
                    "Content-Security-Policy":"default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'"})
            return
        if parsed.path != "/":
            self._reply(401, b"Unauthorized\n", {"Content-Type":"text/plain; charset=utf-8"})
            return
        try: query = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True) if parsed.query else {}
        except ValueError:
            self._reply(401, b"Unauthorized\n", {"Content-Type":"text/plain; charset=utf-8"})
            return
        values = query.get("token", [])
        if set(query) != {"token"} or len(values) != 1 or not values[0]:
            self._reply(401, b"Unauthorized\n", {"Content-Type":"text/plain; charset=utf-8"})
            return
        if not self._origin_is_valid():
            self._reply(403, b"Forbidden: invalid Origin or Referer\n", {"Content-Type":"text/plain; charset=utf-8"})
            return
        if not self.server.consume_launch_token(values[0]):
            self._reply(401, b"Unauthorized\n", {"Content-Type":"text/plain; charset=utf-8"})
            return
        session = self.server.create_session()
        cookie = f"{SESSION_COOKIE}={session}; Path=/; Max-Age={SESSION_TTL_SECONDS}; HttpOnly; SameSite=Strict"
        self._reply(303, b"", {"Location":"/", "Set-Cookie":cookie})
    def _unsupported(self, state_changing: bool = False) -> None:
        if not self._host_is_valid():
            self._reply(400, b"Bad Request: invalid Host header\n", {"Content-Type":"text/plain; charset=utf-8"})
        elif state_changing and not self._origin_is_valid():
            self._reply(403, b"Forbidden: invalid Origin or Referer\n", {"Content-Type":"text/plain; charset=utf-8"})
        elif not self.server.valid_session(self._cookie_value()):
            self._reply(401, b"Unauthorized\n", {"Content-Type":"text/plain; charset=utf-8"})
        else: self._reply(404, b"Not Found\n", {"Content-Type":"text/plain; charset=utf-8"})
    def do_POST(self) -> None: self._unsupported(True)
    def do_PUT(self) -> None: self._unsupported(True)
    def do_PATCH(self) -> None: self._unsupported(True)
    def do_DELETE(self) -> None: self._unsupported(True)
    def do_HEAD(self) -> None: self._unsupported(False)
    def do_OPTIONS(self) -> None: self._unsupported(True)
    def do_TRACE(self) -> None: self._unsupported(False)

def run_server(port: int) -> None:
    token = generate_launch_token()
    server = HuntWebHTTPServer(port, token)
    address = f"127.0.0.1:{port}"
    print(f"HUNT Web UI one-time URL: http://{address}/?token={token}", flush=True)
    print(f"HUNT Web UI launch token: {token}", flush=True)
    print(f"Listening on http://{address} (loopback only)", flush=True)
    print(f"Session cookie lifetime: {SESSION_TTL_SECONDS // 3600} hours", flush=True)
    stopping = threading.Event()
    def request_shutdown(_signum: int, _frame: object) -> None:
        if not stopping.is_set():
            stopping.set()
            threading.Thread(target=server.shutdown, name="hunt-web-shutdown", daemon=True).start()
    old_int = signal.signal(signal.SIGINT, request_shutdown)
    old_term = signal.signal(signal.SIGTERM, request_shutdown)
    try: server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)
        print("HUNT Web UI stopped", flush=True)

def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "--web":
        print("Usage: web_server.py --web <port>", file=sys.stderr)
        return 2
    try: port = int(argv[1], 10)
    except ValueError:
        print("Error: port must be an integer from 1 to 65535.", file=sys.stderr)
        return 2
    if not 1 <= port <= 65535:
        print("Error: port must be an integer from 1 to 65535.", file=sys.stderr)
        return 2
    try: run_server(port)
    except OSError as exc:
        print(f"Error: could not start loopback web server ({exc.strerror or 'socket error'}).", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
