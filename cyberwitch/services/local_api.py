"""Local HTTP API used by the CyberWitch browser extension.

* Bound to 127.0.0.1 only: unreachable from the network.
* Only browser-extension origins are accepted (web pages cannot call it,
  thanks to a mandatory custom header that forces a CORS pre-flight which
  is refused for ordinary websites).
* Tiny JSON payloads, strict size limit.

Endpoints
    GET  /api/status        -> protection status
    POST /api/check-url     {"url": "..."} -> verdict for a navigation
    POST /api/proceed       {"url": "..."} -> user chose to continue anyway
"""
from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Protocol

log = logging.getLogger(__name__)

CLIENT_HEADER = "X-CyberWitch-Client"
MAX_BODY = 16 * 1024
EXTENSION_ORIGINS = ("chrome-extension://", "moz-extension://", "edge-extension://",
                     "safari-web-extension://")


class ApiBackend(Protocol):
    def api_status(self) -> dict: ...
    def api_check_url(self, url: str) -> dict: ...
    def api_proceed(self, url: str) -> dict: ...


def _origin_allowed(origin: str | None) -> bool:
    return origin is None or origin.startswith(EXTENSION_ORIGINS)


def make_handler(backend: ApiBackend):
    class Handler(BaseHTTPRequestHandler):
        server_version = "CyberWitch"
        sys_version = ""

        def log_message(self, fmt, *args):  # quiet console
            log.debug("api: " + fmt, *args)

        # ------------------------------------------------------------ utils
        def _cors(self) -> None:
            origin = self.headers.get("Origin")
            if origin and origin.startswith(EXTENSION_ORIGINS):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")

        def _json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._cors()
            self.end_headers()
            self.wfile.write(body)

        def _guard(self) -> bool:
            if not _origin_allowed(self.headers.get("Origin")):
                self._json(403, {"error": "origin not allowed"})
                return False
            if self.headers.get(CLIENT_HEADER) != "extension":
                self._json(403, {"error": "missing client header"})
                return False
            return True

        def _body(self) -> dict | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY:
                self._json(413 if length > MAX_BODY else 400, {"error": "invalid body"})
                return None
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._json(400, {"error": "invalid json"})
                return None
            if not isinstance(data, dict) or not isinstance(data.get("url"), str) \
                    or not data["url"].strip() or len(data["url"]) > 8192:
                self._json(400, {"error": "url required"})
                return None
            return data

        # --------------------------------------------------------- methods
        def do_OPTIONS(self):  # CORS pre-flight
            origin = self.headers.get("Origin") or ""
            if not origin.startswith(EXTENSION_ORIGINS):
                self.send_response(403)
                self.end_headers()
                return
            self.send_response(204)
            self._cors()
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", f"Content-Type, {CLIENT_HEADER}")
            self.send_header("Access-Control-Max-Age", "600")
            self.end_headers()

        def do_GET(self):
            if not self._guard():
                return
            if self.path.split("?")[0] == "/api/status":
                self._json(200, backend.api_status())
            else:
                self._json(404, {"error": "not found"})

        def do_POST(self):
            if not self._guard():
                return
            route = self.path.split("?")[0]
            if route not in ("/api/check-url", "/api/proceed"):
                self._json(404, {"error": "not found"})
                return
            data = self._body()
            if data is None:
                return
            try:
                if route == "/api/check-url":
                    self._json(200, backend.api_check_url(data["url"].strip()))
                else:
                    self._json(200, backend.api_proceed(data["url"].strip()))
            except Exception:
                log.exception("API error")
                self._json(500, {"error": "internal error"})

    return Handler


class LocalApiServer:
    def __init__(self, backend: ApiBackend, host: str, port: int):
        self.backend = backend
        self.host = host
        self.port = port
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.error: str | None = None

    @property
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> bool:
        if self._server:
            return True
        try:
            server = ThreadingHTTPServer((self.host, self.port), make_handler(self.backend))
        except OSError as exc:
            self.error = f"port {self.port} indisponible ({exc.strerror or exc})"
            log.error("Local API not started: %s", self.error)
            return False
        server.daemon_threads = True
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever, name="cw-api", daemon=True)
        self._thread.start()
        self.error = None
        log.info("Local API listening on http://%s:%d", self.host, self.port)
        return True

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
