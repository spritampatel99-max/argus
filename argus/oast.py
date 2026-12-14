#!/usr/bin/env python3
"""
OAST: out-of-band callback listener for blind vulnerabilities.

Blind SSRF/XXE/RCE/SQLi only show up when the target calls back to us.
This starts a small HTTP listener, hands out unique token URLs, and records
any request that arrives - proving the target can be made to reach us.
"""
from __future__ import annotations

import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional


def local_ip(probe_host: str = "192.0.2.1") -> str:
    """Best-effort local VPN IP (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((probe_host, 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
_MAX_HITS = 500


class _Handler(BaseHTTPRequestHandler):
    server: "_Server"

    def _record(self):
        token = self.path.strip("/").split("/")[0]
        headers = {k: ("***redacted***" if k.lower() in _SECRET_HEADERS else v) for k, v in self.headers.items()}
        self.server.hits.append(
            {
                "token": token,
                "path": self.path,
                "method": self.command,
                "client": self.client_address[0],
                "headers": headers,
                "time": time.time(),
            }
        )
        # Cap retained hits: an unauthenticated listener must not be an
        # unbounded memory sink for anyone who can reach the port.
        if len(self.server.hits) > _MAX_HITS:
            del self.server.hits[: len(self.server.hits) - _MAX_HITS]
        body = b"argus-oast-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _record
    do_POST = _record
    do_PUT = _record

    def log_message(self, *args):
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, handler):
        super().__init__(addr, handler)
        self.hits: List[Dict[str, Any]] = []


class OastServer:
    def __init__(self, port: int = 8888, host: str = "0.0.0.0", probe_host: str = "192.0.2.1"):
        self.port = port
        self.host = host
        self.ip = local_ip(probe_host)
        self._server: Optional[_Server] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> bool:
        try:
            self._server = _Server((self.host, self.port), _Handler)
        except OSError:
            return False
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def token(self) -> str:
        return uuid.uuid4().hex  # full token: short prefixes are guessable/spoofable

    def url(self, token: str) -> str:
        return f"http://{self.ip}:{self.port}/{token}"

    def hits(self) -> List[Dict[str, Any]]:
        return list(self._server.hits) if self._server else []

    def poll(self, token: str, timeout: float = 5.0) -> Optional[Dict[str, Any]]:
        """Wait up to timeout seconds for a callback carrying this token."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            for hit in self.hits():
                if hit["token"] == token:
                    return hit
            time.sleep(0.25)
        return None
