"""Loopback filtering proxy that every connection of a managed browser goes through.

Checking a URL before navigation is not enough: Chromium follows redirects and opens WebSockets without
asking again. The worker therefore launches Chromium with this proxy, which applies the same site policy
to each connection and then connects to the address it checked, so a second DNS answer is never used.
TLS is not intercepted: an ``https`` or WebSocket connection is a CONNECT tunnel, checked by host and port.
"""

from __future__ import annotations

import contextlib
import socket
import socketserver
import threading
from urllib.parse import urlsplit

from .browser import resolve_addresses, validate_url
from .policy import BrowserPolicy, PolicyViolation

_MAX_HEADER_BYTES = 64 * 1024
_HOP_HEADERS = (b"connection:", b"proxy-connection:", b"proxy-authorization:", b"keep-alive:")


def _pump(src: socket.socket, dst: socket.socket) -> None:
    with contextlib.suppress(OSError):
        while chunk := src.recv(65536):
            dst.sendall(chunk)
    with contextlib.suppress(OSError):
        dst.shutdown(socket.SHUT_WR)


class _Handler(socketserver.StreamRequestHandler):
    server: _Server
    timeout = 30.0  # for the request head only; an open tunnel may stay idle

    def _refuse(self, status: str) -> None:
        with contextlib.suppress(OSError):
            self.connection.sendall(f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode())

    def _read_head(self) -> tuple[bytes, list[bytes]] | None:
        lines: list[bytes] = []
        size = 0
        while True:
            line = self.rfile.readline(_MAX_HEADER_BYTES + 1)
            size += len(line)
            if size > _MAX_HEADER_BYTES or not line.endswith(b"\n"):
                return None
            if line in (b"\r\n", b"\n"):
                return (lines[0], lines[1:]) if lines else None
            lines.append(line)

    def _connect(self, url: str) -> socket.socket | None:
        """Connect to ``url``'s host if the policy allows it; otherwise answer the browser and return None."""
        policy = self.server.policy
        try:
            scheme, host, port = validate_url(policy, url, resolve_dns=False)
            port = port or (443 if scheme == "https" else 80)
            addresses = resolve_addresses(policy, host, port)
        except PolicyViolation:
            self._refuse("403 Forbidden")
            return None
        except OSError:
            addresses = []
        for address in addresses:
            with contextlib.suppress(OSError):
                return socket.create_connection((address, port), timeout=policy.timeout_seconds)
        self._refuse("502 Bad Gateway")
        return None

    def handle(self) -> None:
        try:
            head = self._read_head()
            method, target, _version = head[0].decode("ascii").split() if head else ("", "", "")
        except (OSError, ValueError):
            return
        if not head:
            return
        if method == "CONNECT":
            upstream = self._connect(f"https://{target}/")
            opening = b""
        else:
            upstream = self._connect(target)
            parts = urlsplit(target) if upstream is not None else urlsplit("")
            path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
            # One request per connection, so a later request always gets its own check.
            headers = [h for h in head[1] if not h.lower().startswith(_HOP_HEADERS)]
            opening = b"".join([f"{method} {path} HTTP/1.1\r\n".encode(), *headers, b"Connection: close\r\n\r\n"])
        if upstream is None:
            return
        with upstream:
            try:
                upstream.settimeout(None)
                self.connection.settimeout(None)
                if method == "CONNECT":
                    self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                upstream.sendall(opening + self._buffered())
            except OSError:
                return
            sender = threading.Thread(target=_pump, args=(self.connection, upstream), daemon=True)
            sender.start()
            _pump(upstream, self.connection)
            with contextlib.suppress(OSError):
                self.connection.shutdown(socket.SHUT_RDWR)
            sender.join(timeout=5)

    def _buffered(self) -> bytes:
        """Body bytes already read along with the head, without waiting for more."""
        self.connection.setblocking(False)
        try:
            return self.rfile.peek() or b""
        except OSError:
            return b""
        finally:
            self.connection.setblocking(True)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False
    policy: BrowserPolicy

    def handle_error(self, request: object, client_address: object) -> None:
        """A dropped browser connection is normal; stderr is not read, so nothing is printed there."""


class BrowserProxy:
    """The proxy, listening on a free loopback port until :meth:`close`."""

    def __init__(self, policy: BrowserPolicy) -> None:
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.policy = policy
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, name="browser-proxy", daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
