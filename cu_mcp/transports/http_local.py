"""Localhost-only Streamable HTTP JSON-RPC transport for Tray Apps, SDKs, & local agents."""

from __future__ import annotations

import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from cu_mcp import SERVER_INFO, lifecycle
from cu_mcp.protocol import McpServer, make_error

_ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024  # 2 MB


def is_allowed_origin(origin: Optional[str]) -> bool:
    """Reject non-localhost browser origins to prevent DNS rebinding / CSRF."""
    if not origin:
        return True
    try:
        parsed = urlparse(origin.strip())
        host = (parsed.hostname or "").lower()
        return host in _ALLOWED_LOOPBACK_HOSTS
    except Exception:
        return False


def create_local_http_server(
    server: McpServer,
    state_dir: Path,
    host: str = "127.0.0.1",
    port: int = 38451,
    token: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, str]:
    norm_host = (host or "127.0.0.1").strip().lower()
    if norm_host not in _ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"Refusing non-loopback HTTP bind host '{host}'. Only localhost/127.0.0.1 allowed.")

    eff_token = token or os.environ.get("CU_MCP_HTTP_TOKEN") or secrets.token_urlsafe(32)
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    token_path = state_dir / "mcp_http.token"
    try:
        token_path.write_text(eff_token, encoding="utf-8")
    except OSError:
        pass

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status_code: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _check_origin_and_auth(self, require_auth: bool = True) -> bool:
            origin = self.headers.get("Origin")
            if not is_allowed_origin(origin):
                self._send_json(403, {"ok": False, "error": "FORBIDDEN_ORIGIN"})
                return False
            if require_auth:
                auth = self.headers.get("Authorization") or ""
                expected = f"Bearer {eff_token}"
                if not hmac.compare_digest(auth, expected):
                    self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                    return False
            return True

        def do_GET(self) -> None:
            if self.path.rstrip("/") == "/health":
                if not self._check_origin_and_auth(require_auth=False):
                    return
                self._send_json(200, {"ok": True, "serverInfo": SERVER_INFO, "pid": os.getpid()})
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if self.path.rstrip("/") != "/mcp":
                self._send_json(404, {"ok": False, "error": "NOT_FOUND"})
                return
            if not self._check_origin_and_auth(require_auth=True):
                return
            try:
                clen = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_json(400, make_error(None, -32700, "Invalid Content-Length"))
                return
            if clen <= 0 or clen > _MAX_HTTP_BODY_BYTES:
                self._send_json(400, make_error(None, -32600, "Invalid request body size"))
                return
            body = self.rfile.read(clen)
            try:
                msg = json.loads(body.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, make_error(None, -32700, f"Parse error: {exc}"))
                return
            if not isinstance(msg, dict):
                self._send_json(400, make_error(None, -32600, "Invalid Request"))
                return
            resp = server.handle_request(msg)
            if resp is None:
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(200, resp)

    httpd = ThreadingHTTPServer((norm_host, int(port)), _Handler)
    return httpd, eff_token


def serve_http(
    server: McpServer,
    state_dir: Optional[Path] = None,
    host: str = "127.0.0.1",
    port: int = 38451,
    token: Optional[str] = None,
    keep_daemon: bool = False,
) -> int:
    lifecycle.set_keep_daemon(keep_daemon)
    if state_dir is None:
        state_dir, _ = server.backend.ensure_ready(False)
    sd = Path(state_dir)
    lifecycle.register_client_lease(sd, client_name="http_local")

    httpd, eff_token = create_local_http_server(server, sd, host=host, port=port, token=token)
    actual_port = httpd.server_address[1]
    sys.stderr.write(
        f"[cu_mcp] Streamable HTTP listening on http://{host}:{actual_port}/mcp "
        f"(token saved to {sd / 'mcp_http.token'})\n"
    )
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        lifecycle.unregister_client_lease(sd, os.getpid())
        lifecycle.shutdown_if_owned(keep_daemon=keep_daemon)
    return 0
