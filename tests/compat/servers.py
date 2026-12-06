"""Loopback servers that let real clients fail in realistic ways without external services."""

from __future__ import annotations

import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CLOSED_PORT = 1  # tcpmux: nothing listens on loopback in CI or developer machines


class _Rejecting(BaseHTTPRequestHandler):
    """Reply 401 with a JSON body that echoes the Authorization header, as some APIs do."""

    def _reply(self) -> None:
        body = json.dumps(
            {
                "error": "unauthorized",
                "request_id": "req-41",
                "seen": self.headers.get("Authorization"),
            }
        ).encode()
        self.send_response(401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _reply

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


class _Resp(socketserver.BaseRequestHandler):
    """A Redis-protocol endpoint that rejects every command like a server with ACLs."""

    def handle(self) -> None:
        try:
            while self.request.recv(65536):
                self.request.sendall(
                    b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"
                )
        except OSError:
            pass


class Loopback:
    def __init__(self, kind: str) -> None:
        if kind == "http":
            self._server: socketserver.BaseServer = ThreadingHTTPServer(
                ("127.0.0.1", 0), _Rejecting
            )
        elif kind == "redis":
            socketserver.ThreadingTCPServer.allow_reuse_address = True
            self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Resp)
        else:
            raise ValueError(kind)
        self._server.daemon_threads = True
        self.port: int = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> Loopback:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
