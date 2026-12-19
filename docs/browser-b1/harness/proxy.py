"""Logging forward proxy for B1 (HTTP and CONNECT). Allows everything; only records.

Upstream connections are opened from source address 10.77.0.9, so in a packet capture any
connection to the test sites from another source did not go through this proxy.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time

LOG = open(sys.argv[1], "a", buffering=1, encoding="utf-8")
SOURCE = ("10.77.0.9", 0)


def log(**event):
    event["t"] = round(time.time(), 3)
    LOG.write(json.dumps(event) + "\n")


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except Exception:  # noqa: BLE001
        pass
    finally:
        writer.close()


async def handle(reader, writer):
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except Exception:  # noqa: BLE001
        writer.close()
        return
    line = head.split(b"\r\n", 1)[0].decode(errors="replace")
    method, target, _ = (line.split(" ") + ["", ""])[:3]
    if method == "CONNECT":
        host, _, port = target.rpartition(":")
        log(kind="connect", host=host, port=int(port))
        try:
            ur, uw = await asyncio.open_connection(host, int(port), local_addr=SOURCE)
        except Exception as exc:  # noqa: BLE001
            log(kind="connect_failed", host=host, error=str(exc)[:200])
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            writer.close()
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await asyncio.gather(pipe(reader, uw), pipe(ur, writer))
        return
    # Plain HTTP: absolute-form target.
    from urllib.parse import urlsplit

    url = urlsplit(target)
    host, port = url.hostname or "", url.port or 80
    log(kind="http", method=method, url=target)
    try:
        ur, uw = await asyncio.open_connection(host, port, local_addr=SOURCE)
    except Exception as exc:  # noqa: BLE001
        log(kind="http_failed", url=target, error=str(exc)[:200])
        writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        writer.close()
        return
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    rest = head.split(b"\r\n", 1)[1]
    # Force one request per connection so every request is logged.
    lines = [h for h in rest.split(b"\r\n") if h and not h.lower().startswith((b"proxy-connection", b"connection"))]
    uw.write(f"{method} {path} HTTP/1.1\r\n".encode() + b"\r\n".join(lines) + b"\r\nConnection: close\r\n\r\n")
    await asyncio.gather(pipe(reader, uw), pipe(ur, writer))


async def main():
    server = await asyncio.start_server(handle, "127.0.0.1", 3128)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
