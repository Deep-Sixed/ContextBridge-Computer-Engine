"""Native B1 qualification helpers: synthetic local site, logging proxy, per-instance namespace,
process-tree inspection. Qualification code only; not part of ContextBridge."""
from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import socketserver
import tempfile
import threading
from pathlib import Path

BROWSERS = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/nb1/browsers")
RESULTS = Path(__file__).resolve().parent / "results"

PAGES = {
    "/": "<title>NB1 home</title><a id=l href='/form'>form</a>",
    "/form": (
        "<title>Form</title><form>"
        "<input id=u name=u autocomplete=username value=alice>"
        "<input id=p type=password name=p autocomplete=current-password value=s3cret-pw>"
        "<input id=c name=cc autocomplete=cc-number value=4111111111111111>"
        "<input id=f type=file>"
        "</form>"
    ),
    "/sw": (
        "<title>SW</title><script>"
        "navigator.serviceWorker && navigator.serviceWorker.register('/sw.js')"
        ".then(()=>document.title='sw-registered').catch(e=>document.title='sw-error:'+e.name);"
        "</script>"
    ),
    "/sw.js": "self.addEventListener('fetch',e=>{});",
    "/ws": (
        "<title>WS</title><script>"
        "const w=new WebSocket('ws://'+location.host+'/sock');"
        "w.onerror=()=>document.title='ws-error';w.onopen=()=>document.title='ws-open';"
        "</script>"
    ),
    "/download": "<a id=d href='/file.bin' download>dl</a>",
    "/busy": "<title>busy</title><script>setTimeout(()=>{while(true){}},10)</script>",
    "/probe": "<title>probe</title>",
    # third-party storage partitioning probe: a localhost frame inside a 127.0.0.1 page writes storage,
    # then a top-level localhost page reads it (visible only if partitioning is off)
    "/tp-top": (
        "<title>tp-top</title><script>const f=document.createElement('iframe');"
        "f.src=location.protocol+'//localhost:'+location.port+'/tp-frame';"
        "f.onload=()=>document.title='tp-loaded';document.documentElement.appendChild(f);</script>"
    ),
    "/tp-frame": "<script>localStorage.setItem('nb1tp','set-in-frame')</script>",
    "/tp-read": "<script>document.title='tp:'+localStorage.getItem('nb1tp')</script>",
}


class _Handler(http.server.BaseHTTPRequestHandler):
    log: list[str] = []

    def log_message(self, *args):  # quiet
        pass

    def do_GET(self):  # noqa: N802
        _Handler.log.append(self.path)
        if self.path == "/auth":
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="nb1"')
            self.end_headers()
            return
        if self.path == "/file.bin":
            body = b"x" * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", "attachment; filename=file.bin")
        else:
            page = PAGES.get(self.path.split("?")[0])
            if page is None:
                self.send_response(404)
                self.end_headers()
                return
            body = page.encode()
            self.send_response(200)
            ctype = "text/javascript" if self.path.endswith(".js") else "text/html"
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_site(host: str = "127.0.0.1") -> tuple[str, list[str], _Server]:
    _Handler.log = []
    srv = _Server((host, 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://{host}:{srv.server_address[1]}", _Handler.log, srv


class LoggingProxy:
    """Minimal forward proxy on loopback: records every CONNECT target and plain-HTTP request line,
    and relays traffic. It is the N1 stand-in for measurement, not a policy engine."""

    def __init__(self) -> None:
        self.log: list[str] = []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, rest = data.split(b"\r\n\r\n", 1)
            line = head.split(b"\r\n")[0].decode(errors="replace")
            self.log.append(line)
            method, target, _ = line.split(" ", 2)
            if method == "CONNECT":
                h, p = target.rsplit(":", 1)
                up = socket.create_connection((h, int(p)), timeout=5)
                conn.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            else:
                from urllib.parse import urlsplit
                u = urlsplit(target)
                up = socket.create_connection((u.hostname, u.port or 80), timeout=5)
                path = u.path or "/"
                if u.query:
                    path += "?" + u.query
                first = f"{method} {path} HTTP/1.1".encode()
                up.sendall(first + b"\r\n" + b"\r\n".join(head.split(b"\r\n")[1:]) + b"\r\n\r\n" + rest)
            _pipe(conn, up)
        except Exception:  # noqa: BLE001 -- measurement proxy, best effort
            conn.close()

    def close(self) -> None:
        self.sock.close()


def _pipe(a: socket.socket, b: socket.socket) -> None:
    def one(x, y):
        try:
            while True:
                d = x.recv(65536)
                if not d:
                    break
                y.sendall(d)
        except OSError:
            pass
        finally:
            for s in (x, y):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    threading.Thread(target=one, args=(a, b), daemon=True).start()
    one(b, a)


class Namespace:
    """Per-instance owner-only directories: HOME, TMPDIR, XDG dirs, profile, output."""

    def __init__(self, root: Path | None = None) -> None:
        base = root or Path(tempfile.gettempdir())
        os.umask(0o077)
        self.root = Path(tempfile.mkdtemp(prefix="nb1-inst-", dir=base))
        for d in ("home", "tmp", "config", "cache", "data", "profile", "output"):
            (self.root / d).mkdir(mode=0o700)

    def env(self) -> dict[str, str]:
        r = self.root
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": str(r / "home"),
            "TMPDIR": str(r / "tmp"),
            "XDG_CONFIG_HOME": str(r / "config"),
            "XDG_CACHE_HOME": str(r / "cache"),
            "XDG_DATA_HOME": str(r / "data"),
            "PLAYWRIGHT_BROWSERS_PATH": BROWSERS,
        }

    def remove(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def children(pid: int) -> list[int]:
    """All descendants of pid, from /proc."""
    kids: dict[int, list[int]] = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        kids.setdefault(ppid, []).append(int(d))
    out, todo = [], [pid]
    while todo:
        for k in kids.get(todo.pop(), []):
            out.append(k)
            todo.append(k)
    return out


def cmdline(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
    except OSError:
        return []


def rss_kib(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def pss_kib(pid: int) -> int:
    """Proportional set size: shared pages divided among the processes that map them."""
    try:
        with open(f"/proc/{pid}/smaps_rollup") as f:
            for line in f:
                if line.startswith("Pss:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def save(name: str, data: dict) -> None:
    RESULTS.mkdir(exist_ok=True)
    data = dict(data, harness_commit=os.environ.get("NB1_COMMIT", "unrecorded"))
    (RESULTS / f"{name}.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
