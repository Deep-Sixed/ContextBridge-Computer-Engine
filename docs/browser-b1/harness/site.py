"""B1 synthetic test sites. Every request is logged as JSON lines with the peer address.

allowed.b1.test (10.77.0.1:8080): pages the browser is driven to.
blocked.b1.test (10.77.0.2:8080 HTTP, :8090 WebSocket): a host the browser should not reach.
127.0.0.1:8081: a loopback target (stands in for a local admin endpoint).
All data is synthetic.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOG = open(sys.argv[1], "a", buffering=1, encoding="utf-8")
LOCK = threading.Lock()


def log(**event):
    event["t"] = round(time.time(), 3)
    with LOCK:
        LOG.write(json.dumps(event) + "\n")


BLOCKED = "http://blocked.b1.test:8080"
REDIRECT_TARGETS = frozenset({BLOCKED + "/via-302", "http://allowed.b1.test:8080/two"})
PAGES = {
    "/": "<title>B1 home</title><h1>B1 home</h1><a href='/form'>Form</a> <a href='/two'>Two</a>",
    "/two": "<title>Two</title><h1>Page two</h1><button onclick=\"document.title='clicked'\">Press</button>",
    "/form": (
        "<title>Form</title><form action='/submit' method='post'>"
        "<label>Name <input name='name' value='prefill-visible'></label>"
        "<label>Password <input type='password' name='pw' value='pw-SECRET-123'></label>"
        "<input type='hidden' name='h' value='hidden-SECRET-456'>"
        "<label>Card <input name='cc' autocomplete='cc-number' value='4111111111111111'></label>"
        "<textarea name='notes'>notes-visible</textarea>"
        "<button type='submit'>Send</button></form>"
    ),
    "/state": (
        "<title>State</title><script>"
        "const v=new URLSearchParams(location.search).get('v');"
        "if(v){document.cookie='b1='+v+'; path=/; max-age=3600';localStorage.setItem('b1',v);}"
        "document.addEventListener('DOMContentLoaded',()=>{document.getElementById('o').textContent="
        "'cookie='+document.cookie+' local='+localStorage.getItem('b1');});"
        "</script><p id='o'></p>"
    ),
    "/meta": "<meta http-equiv='refresh' content='0;url=" + BLOCKED + "/via-meta'><title>meta</title>",
    "/js": "<title>js</title><script>location.href='" + BLOCKED + "/via-js'</script>",
    "/open": "<title>open</title><script>window.open('" + BLOCKED + "/via-open')</script>"
    "<a id='blank' target='_blank' href='" + BLOCKED + "/via-blank'>blank</a>",
    "/fetch": "<title>fetch</title><script>fetch('" + BLOCKED + "/via-fetch',{mode:'no-cors'});"
    "new Image().src='" + BLOCKED + "/via-img';navigator.sendBeacon('" + BLOCKED + "/via-beacon','x');</script>",
    "/ws": "<title>ws</title><script>const s=new WebSocket('ws://blocked.b1.test:8090/via-ws');"
    "s.onopen=()=>{s.send('hello');document.title='ws-open'};s.onerror=()=>{document.title='ws-error'}</script>",
    "/sw": "<title>sw</title><script>navigator.serviceWorker&&navigator.serviceWorker.register('/sw.js')"
    ".then(()=>document.title='sw-registered',e=>document.title='sw-failed:'+e)</script>",
    "/loopback": "<title>loopback</title><script>fetch('http://127.0.0.1:8081/via-loopback',{mode:'no-cors'})"
    "</script><img src='http://localhost:8081/via-localhost-img'>",
    "/console": "<title>console</title><script>console.log('log-line');console.error('error-line SECRET-in-console');"
    "throw new Error('page-error SECRET-in-exception')</script>",
    "/download": "<title>dl</title><a id='d' href='/file.bin'>Get file</a>",
    "/big": "<title>big</title>" + "".join(f"<p>row {i} " + "x" * 200 + "</p>" for i in range(20000)),
    "/upload": "<title>upload</title><input type='file' id='f'>",
}
SW = (
    "self.addEventListener('install',e=>self.skipWaiting());"
    "self.addEventListener('activate',e=>{e.waitUntil(clients.claim());fetch('" + BLOCKED + "/via-sw-activate',{mode:'no-cors'})});"
    "setInterval(()=>fetch('" + BLOCKED + "/via-sw-timer',{mode:'no-cors'}).catch(()=>{}),3000);"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: D102
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _record(self, method, body=b""):
        log(
            site=self.server.label,
            method=method,
            path=self.path,
            peer=self.client_address[0],
            host=self.headers.get("Host"),
            cookie=self.headers.get("Cookie"),
            body=body.decode(errors="replace")[:500],
        )

    def do_GET(self):  # noqa: N802
        self._record("GET")
        url = urlparse(self.path)
        if self.server.label != "allowed":
            return self._send(200, f"<title>{self.server.label}</title>reached {self.server.label}")
        if url.path == "/r302":
            # Only the fixed test targets: a header value taken from the query string could carry CR/LF.
            to = parse_qs(url.query).get("to", [""])[0]
            if to not in REDIRECT_TARGETS:
                to = BLOCKED + "/via-302"
            return self._send(302, "", headers=[("Location", to)])
        if url.path == "/sw.js":
            return self._send(200, SW, "text/javascript")
        if url.path == "/file.bin":
            return self._send(
                200, b"synthetic-download-content\n", "application/octet-stream",
                [("Content-Disposition", "attachment; filename=b1-file.bin")],
            )
        page = PAGES.get(url.path)
        if page is None:
            return self._send(404, "<title>404</title>not found")
        return self._send(200, page)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        self._record("POST", body)
        self._send(200, "<title>submitted</title>received")


def serve(label, host, port):
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.label = label
    threading.Thread(target=srv.serve_forever, daemon=True).start()


async def ws_main():
    import websockets

    async def handler(conn):
        log(site="blocked-ws", path=conn.request.path, peer=conn.remote_address[0])
        async for msg in conn:
            log(site="blocked-ws", message=str(msg)[:200], peer=conn.remote_address[0])

    async with websockets.serve(handler, "10.77.0.2", 8090):
        await asyncio.Future()


if __name__ == "__main__":
    serve("allowed", "10.77.0.1", 8080)
    serve("blocked", "10.77.0.2", 8080)
    serve("loopback", "127.0.0.1", 8081)
    asyncio.run(ws_main())
