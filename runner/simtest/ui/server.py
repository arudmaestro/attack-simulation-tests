"""The local web server behind `simtest ui`, and the rules that keep others out of it.

The pages can start attack tests, so another web page, program or user must not be able to use this server:

- It listens on 127.0.0.1 only, never on the network.
- Every request to /api needs a secret session key in a header. Another website cannot send that header.
- The link in the terminal holds a code that works once, so an old link or a copied one is useless.
- Requests that name another host are refused (DNS rebinding), and so are requests from other origins.
- Pages load nothing from the internet, and a strict content policy stops injected scripts.
"""

from __future__ import annotations

import hmac
import json
import secrets
import signal
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..config import ConfigError
from ..terminal import at_terminal
from .api import Api
from .chat import works
from .errors import ApiError, NotFound

PORT = 8710
HEADER = "X-SimTest-Session"
MAX_BODY = 64 * 1024
MAX_CHAT_BODY = 2 * 1024 * 1024   # a pasted threat report
STATIC = Path(__file__).parent / "static"
TYPES = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".svg": "image/svg+xml"}
PAGE_POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
               "frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
# A report shows output from tested machines. It runs in a sandbox with no access to this app or the network.
REPORT_POLICY = ("sandbox allow-scripts allow-popups; default-src 'none'; style-src 'unsafe-inline'; "
                 "script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")


class Access:
    """The session key, and the one-time codes that hand it to a browser."""

    def __init__(self) -> None:
        self._key = secrets.token_urlsafe(32)
        self._codes: set[str] = set()
        self._reports: dict[str, Path] = {}
        self._lock = threading.Lock()

    def new_code(self) -> str:
        code = secrets.token_urlsafe(24)
        with self._lock:
            self._codes = {code}   # an unused older link stops working
        return code

    def trade(self, code: Any) -> str | None:
        with self._lock:
            if isinstance(code, str) and code in self._codes:
                self._codes.discard(code)
                return self._key
        return None

    def allowed(self, key: str | None) -> bool:
        return bool(key) and hmac.compare_digest(key.encode(), self._key.encode())

    def report_link(self, path: Path) -> str:
        """A secret address for one report, because a browser cannot send the session header when it opens a page."""
        with self._lock:
            known = next((k for k, p in self._reports.items() if p == path), None)
            if known is None:
                known = secrets.token_urlsafe(24)
                self._reports[known] = path
        return f"/report/{known}"

    def report(self, ticket: str) -> Path | None:
        return self._reports.get(ticket)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, api: Api, port: int):
        self.api = api
        self.access = Access()
        self.files = {("/" if p.name == "index.html" else f"/static/{p.name}"): p for p in STATIC.iterdir() if p.suffix in TYPES}
        super().__init__(("127.0.0.1", port), Handler)
        real = self.server_address[1]
        self.origin = f"http://127.0.0.1:{real}"
        self.hosts = {f"127.0.0.1:{real}", f"localhost:{real}"}

    def link(self) -> str:
        # After the #, so the code is never part of a request or a log.
        return f"{self.origin}/#code={self.access.new_code()}"

    def handle_error(self, request, client_address) -> None:
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version = "SimTest"
    sys_version = ""
    timeout = 30

    def log_message(self, *_args) -> None:   # requests would bury the terminal's own messages
        pass

    # -------------------------------------------------------------- answers
    def _send(self, status: int, body: bytes, kind: str, policy: str = "default-src 'none'; frame-ancestors 'none'") -> None:
        self.send_response(status)
        for name, value in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                            "Content-Security-Policy": policy, "X-Content-Type-Options": "nosniff",
                            "Referrer-Policy": "no-referrer", "Cross-Origin-Opener-Policy": "same-origin",
                            "Cross-Origin-Resource-Policy": "same-origin"}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, data: Any, status: int = 200) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    def _refuse(self, status: int, message: str) -> None:
        self.close_connection = True
        self._json({"error": message}, status)

    # -------------------------------------------------------------- requests
    def _from_here(self) -> bool:
        """Whether the request is for this server by its own name, and not sent by another website."""
        origin = self.headers.get("Origin")
        return (self.headers.get("Host") in self.server.hosts
                and (origin is None or origin in {f"http://{h}" for h in self.server.hosts})
                and self.headers.get("Sec-Fetch-Site", "none") in ("same-origin", "none"))

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        if self.headers.get("Host") not in self.server.hosts:
            return self._refuse(403, "Wrong host")
        if url.path in self.server.files:
            path = self.server.files[url.path]
            return self._send(200, path.read_bytes(), TYPES[path.suffix], PAGE_POLICY)
        if not self._from_here():
            return self._refuse(403, "Requests from other sites are not accepted")
        if url.path.startswith("/report/"):
            report = self.server.access.report(url.path.removeprefix("/report/"))
            if report is None or not report.is_file():
                return self._send(404, b"Open the report from the SimTest page.", "text/plain; charset=utf-8")
            return self._send(200, report.read_bytes(), TYPES[".html"], REPORT_POLICY)
        self._api("GET", url.path, dict(parse_qsl(url.query)))

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if not self._from_here():
            return self._refuse(403, "Requests from other sites are not accepted")
        if self.headers.get_content_type() != "application/json":
            return self._refuse(415, "Send JSON")
        try:
            size = int(self.headers.get("Content-Length") or 0)
            if not 0 <= size <= (MAX_CHAT_BODY if urlsplit(self.path).path == "/api/chat" else MAX_BODY):
                return self._refuse(413, "The request is too large")
            data = json.loads(self.rfile.read(size) or b"{}")
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            return self._refuse(400, "The request is not valid JSON")
        path = urlsplit(self.path).path
        if path == "/api/session":
            key = self.server.access.trade(data.get("code"))
            return self._json({"key": key}) if key else self._refuse(401, "This link was already used or has expired")
        self._api("POST", path, data)

    def _api(self, method: str, path: str, data: dict[str, Any]) -> None:
        if not self.server.access.allowed(self.headers.get(HEADER)):
            return self._refuse(401, "Open SimTest from the link in your terminal")
        try:
            answer = self.server.api.handle(method, path, data)
        except NotFound as exc:
            return self._json({"error": str(exc)}, 404)
        except ApiError as exc:
            return self._json({"error": str(exc)}, 400)
        except Exception as exc:  # noqa: BLE001 - the page must show something, and the terminal the details
            print(f"error in {method} {path}: {type(exc).__name__}: {exc}", file=sys.stderr)
            return self._json({"error": "SimTest hit an internal error. The terminal shows the details."}, 500)
        if isinstance(answer, Path):
            answer = {"link": self.server.access.report_link(answer)}
        self._json(answer)


def start(root: Path, config: str | None, port: int | None) -> Server:
    api = Api(root, config)
    try:
        return Server(api, PORT if port is None else port)
    except OSError as exc:
        if port is not None:
            raise ConfigError(f"port {port} cannot be used ({exc.strerror}): choose another with --port") from None
        return Server(api, 0)   # the usual port is taken, so let the system pick one


def serve(root: Path, config: str | None, port: int | None = None, browser: bool = True) -> int:
    if not (STATIC / "index.html").is_file():
        print(f"The pages of the web interface are missing from {STATIC}. Install SimTest again.", file=sys.stderr)
        return 1
    if not at_terminal():
        print("simtest ui needs a terminal: a person opens it, and it closes with that terminal.", file=sys.stderr)
        print(f"AI chat: {'included' if works() else 'not included in this copy'}.", file=sys.stderr)
        return 2
    # Closing the terminal must clean up too, not leave a run half done. A script may have started us with Ctrl-C ignored.
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), signal.default_int_handler)
    server = start(root, config, port)
    threading.Thread(target=server.serve_forever, name="simtest-ui", daemon=True).start()
    threading.Thread(target=server.api.warm_up, name="simtest-library", daemon=True).start()
    try:
        while True:
            link = server.link()
            opened = browser and webbrowser.open(link)
            print(("SimTest is open in your browser. If not, use this link:" if opened else "Open this link in your browser:")
                  + f"\n  {link}\nIt works once and only on this computer. Press Enter for a new link, or Ctrl-C to stop SimTest.")
            if not sys.stdin.readline():
                break
    except KeyboardInterrupt:
        pass
    return finish(server)


def finish(server: Server) -> int:
    """Stop, but never in the middle of a run: the steps that ran are cleaned up first."""
    job = server.api.jobs.current
    asked = False
    running = bool(job and job.active)
    if running:
        print("\nA run is going. Stopping it and cleaning up. Please wait.")
        job.stop()
    while job and job.active:
        try:
            job.thread.join(0.5)
        except KeyboardInterrupt:
            if asked:
                print("Stopped before cleanup was done. Check the target for what is left.")
                return 130
            asked = True
            print("Cleanup is still running. Press Ctrl-C again to leave the rest on the target.")
    if running:
        print(f"The run was stopped. {job.error or 'Its report is in ' + str(job.folder)}")
        time.sleep(1.5)   # an open page asks every second, so it can still show how the run ended
    server.shutdown()
    print("SimTest has stopped.")
    return 0
