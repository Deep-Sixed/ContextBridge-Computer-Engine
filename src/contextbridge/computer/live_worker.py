"""The two ends of an AI's live view of a screen, over WebRTC (docs/webrtc-desktop-design.md, milestone W1).

``python -m contextbridge.computer.live_worker send`` runs on the device: it captures the whole screen, hides sensitive
windows, encodes and sends. ``... receive`` runs on the gateway: it keeps only the newest picture and gives it out when
asked. Each runs in a process of its own (started by :mod:`.live`), so a driver crash or a malformed packet can't reach
the agent or the gateway, and killing the process ends the picture at once.

Both speak JSON lines on stdin and stdout, end when stdin closes, and write no picture anywhere else. The connection
carries one video track from the device to the gateway and nothing else: there is no way to send input through it.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import io
import ipaddress
import json
import math
import re
import sys
import threading
import time
from collections.abc import Callable
from fractions import Fraction
from typing import Any

CONNECT_SECONDS = 15.0
IDLE_SECONDS = 60.0  # the receiver ends, and with it the capture, when nobody has looked for this long
FRESH_SECONDS = 1.0  # a picture older than this is never given out: the device sends all the time while it may
STALLED_SECONDS = 20.0  # the sender ends when the screen could not be shown for this long
JPEG_QUALITY = 85
VISIBLE_CHANGE = 24  # of 255, on a quarter-size grey picture: more than encoding noise, less than a letter
MAX_LINE = 1024 * 1024
RTP_CLOCK = 90_000
_CANDIDATE = re.compile(r"a=candidate:(\S+) 1 udp \d+ (\S+) (\d+) typ host\b.*", re.IGNORECASE)


# --------------------------------------------------------------------------------------------------- the connection

def with_public_address(sdp: str, address: str | None) -> str:
    """``sdp`` with the peer's public address added beside each of its own, keeping the port.

    The gateway sees the address a device connects from. Most home routers keep a program's port number, so this finds
    the device without asking an outside (STUN) server. A router that doesn't needs ``desktop.live.stun_servers``."""
    try:
        public = ipaddress.ip_address(address or "")
    except ValueError:
        return sdp
    if public.version != 4 or not public.is_global:
        return sdp
    lines, ports = [], set()
    for line in sdp.split("\r\n"):
        lines.append(line)
        found = _CANDIDATE.fullmatch(line)
        if found is None or ":" in found[2] or found[2] == str(public) or found[3] in ports:
            continue
        ports.add(found[3])
        lines.append(f"a=candidate:cb{found[3]} 1 udp 1677721855 {public} {found[3]} typ srflx raddr 0.0.0.0 rport 0")
    return "\r\n".join(lines)


def _connection(stun: list[str]) -> Any:
    from aiortc import RTCConfiguration, RTCIceServer, RTCPeerConnection

    # An empty list, not None: aiortc would otherwise use a public STUN server.
    return RTCPeerConnection(RTCConfiguration(iceServers=[RTCIceServer(urls=stun)] if stun else []))


def _h264() -> list[Any]:
    from aiortc import RTCRtpSender

    return [c for c in RTCRtpSender.getCapabilities("video").codecs if c.mimeType == "video/H264"]


async def _connected(pc: Any) -> bool:
    deadline = time.monotonic() + CONNECT_SECONDS
    while pc.connectionState in ("new", "connecting") and time.monotonic() < deadline:
        await asyncio.sleep(0.02)
    return pc.connectionState == "connected"


# ------------------------------------------------------------------------------------------------------- the device

class Capturer:
    """Takes a picture ``fps`` times a second, on a thread of its own; the newest encoded one waits to be sent."""

    def __init__(self, picture: Callable[[], Any], fps: int, kbit: int, ready: Callable[[bytes, int], None],
                 ended: Callable[[str], None]) -> None:
        self._picture, self._fps, self._kbit, self._ready, self._ended = picture, fps, kbit, ready, ended
        self.key = True
        self.stop = False
        self._thread = threading.Thread(target=self._run, name="live-capture", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        import av

        from .stream_worker import Encoder

        encoder: Encoder | None = None
        shown = time.monotonic()
        due = shown
        why = "the capture stopped"
        try:
            while not self.stop:
                image = self._picture()
                if image is not None:
                    shown = time.monotonic()
                    if encoder is None:
                        encoder = Encoder(image.width, image.height, self._fps, self._kbit)
                    if encoder.size != (image.width, image.height):
                        why = "the screen changed size"
                        break
                    key, self.key = self.key, False
                    stamp = int(shown * RTP_CLOCK)
                    for _, data in encoder.encode(av.VideoFrame.from_image(image), key=key, kbit=self._kbit):
                        self._ready(data, stamp)
                elif time.monotonic() - shown > STALLED_SECONDS:
                    why = "the screen could not be shown"
                    break
                due = max(due + 1 / self._fps, time.monotonic())
                time.sleep(max(0.0, due - time.monotonic()))
        except Exception as exc:  # noqa: BLE001 -- the process ends; the gateway asks again and hears why
            why = f"{type(exc).__name__}: {exc}"[:200]
        self._ended(why)


def screen_source(config: dict[str, Any]) -> tuple[Callable[[], Any], dict[str, Any]]:
    """What to capture: a function giving the next picture (None when it can't be shown now), and its place."""
    max_pixels = int(config["max_pixels"])
    source, _, every = str(config["source"]).partition(":")
    if source == "pattern":  # a generated picture, for tests; "pattern:0.5" changes every half second
        return _pattern(float(every or 0)), {"monitor": int(config["monitor"]), "monitors": 1, "origin": {"x": 0, "y": 0},
                                  "screen_width": 640, "screen_height": 360}
    from . import capture

    screen = capture._windows_screen()
    chooser = capture.Chooser(
        applications=frozenset(), sensitive_processes=frozenset(config["sensitive_processes"]),
        sensitive_titles=tuple(config["sensitive_titles"]),
    )
    monitors = screen.monitors()
    index = int(config["monitor"])
    if not 0 <= index < len(monitors):
        raise ValueError(f"monitor {index} does not exist; this computer has {len(monitors)}")
    area = monitors[index]
    whole = capture.WholeScreen(screen, chooser, area)
    size = fitted(area.width, area.height, max_pixels)

    def picture() -> Any:
        if screen.monitors() != monitors:
            raise RuntimeError("the monitors changed")
        image = whole.picture()
        return image if image is None or image.size == size else image.resize(size)

    return picture, {"monitor": index, "monitors": len(monitors), "origin": {"x": area.left, "y": area.top},
                     "screen_width": area.width, "screen_height": area.height}


def fitted(width: int, height: int, max_pixels: int) -> tuple[int, int]:
    """The size to send: within ``max_pixels``, and even, as H.264's colour needs."""
    scale = min(1.0, math.sqrt(max_pixels / (width * height)))
    return max(2, int(width * scale) & ~1), max(2, int(height * scale) & ~1)


def _pattern(every: float) -> Callable[[], Any]:
    from PIL import Image

    colours = [(200, 40, 40), (40, 200, 40), (40, 40, 200)]
    began = time.monotonic()

    def picture() -> Any:
        step = int((time.monotonic() - began) / every) if every else 0
        return Image.new("RGB", (640, 360), colours[step % len(colours)])

    return picture


async def send(config: dict[str, Any], say: Callable[[dict[str, Any]], None], closed: asyncio.Event) -> None:
    import av
    from aiortc import MediaStreamTrack, RTCSessionDescription

    loop = asyncio.get_running_loop()
    waiting: asyncio.Queue[tuple[bytes, int]] = asyncio.Queue()
    picture, place = await asyncio.to_thread(screen_source, config)

    def ended(why: str) -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(closed.set)

    capturer = Capturer(picture, int(config["fps"]), int(config["kbit"]),
                        lambda data, stamp: loop.call_soon_threadsafe(waiting.put_nowait, (data, stamp)), ended)

    class Track(MediaStreamTrack):
        kind = "video"

        async def recv(self) -> Any:
            data, stamp = await waiting.get()
            packet = av.Packet(data)
            packet.pts, packet.time_base = stamp, Fraction(1, RTP_CLOCK)
            return packet

    pc = _connection(list(config.get("stun") or []))
    try:
        await pc.setRemoteDescription(RTCSessionDescription(str(config["offer"]), "offer"))
        sender = pc.addTrack(Track())
        for transceiver in pc.getTransceivers():
            transceiver.setCodecPreferences(_h264())
        await pc.setLocalDescription(await pc.createAnswer())
        say({"answer": pc.localDescription.sdp, **place})
        if not await _connected(pc):
            return
        # Nothing is captured before someone is there to receive it.
        capturer.start()
        while pc.connectionState == "connected" and not closed.is_set():
            # aiortc doesn't pass a request for a keyframe on when it is given finished frames, so look for it here:
            # without one, a lost packet would spoil the picture for good.
            if getattr(sender, "_RTCRtpSender__force_keyframe", False):
                sender._RTCRtpSender__force_keyframe = False
                capturer.key = True
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(closed.wait(), 0.05)
    finally:
        capturer.stop = True
        await pc.close()


# ------------------------------------------------------------------------------------------------------ the gateway

class Newest:
    """The newest picture, numbered: the number goes up only when the picture visibly changes."""

    def __init__(self) -> None:
        self.frame: Any = None
        self.number = 0
        self.received = 0.0
        self._seen: Any = None

    def take(self, frame: Any) -> None:
        from PIL import Image, ImageChops

        size = max(1, frame.width // 4), max(1, frame.height // 4)
        small: Image.Image = frame.reformat(width=size[0], height=size[1], format="gray").to_image().convert("L")
        if (self._seen is None or self._seen.size != small.size
                or ImageChops.difference(small, self._seen).getextrema()[1] > VISIBLE_CHANGE):
            self.number += 1
            self._seen = small
        self.frame, self.received = frame, time.monotonic()

    @property
    def fresh(self) -> bool:
        return self.frame is not None and time.monotonic() - self.received <= FRESH_SECONDS


async def receive(commands: asyncio.Queue[dict[str, Any] | None], say: Callable[[dict[str, Any]], None],
                  closed: asyncio.Event) -> None:
    from aiortc import RTCSessionDescription

    first = await commands.get()
    if first is None:
        return
    pc = _connection(list(first.get("stun") or []))
    newest = Newest()

    async def pull(track: Any) -> None:
        with contextlib.suppress(Exception):  # the track ended
            while True:
                frame = await track.recv()
                await asyncio.to_thread(newest.take, frame)

    pulling: list[Any] = []
    pc.on("track", lambda track: pulling.append(asyncio.ensure_future(pull(track))))
    try:
        pc.addTransceiver("video", direction="recvonly").setCodecPreferences(_h264())
        await pc.setLocalDescription(await pc.createOffer())
        say({"offer": pc.localDescription.sdp})
        while True:
            try:
                command = await asyncio.wait_for(commands.get(), IDLE_SECONDS)
            except asyncio.TimeoutError:
                return
            if command is None:
                return
            if command.get("op") == "answer":
                sdp = with_public_address(str(command["sdp"]), command.get("address"))
                await pc.setRemoteDescription(RTCSessionDescription(sdp, "answer"))
                say({"connected": await _connected(pc)})
            elif command.get("op") == "view":
                say(await _view(pc, newest, command))
    finally:
        for task in pulling:
            task.cancel()
        await pc.close()


async def _view(pc: Any, newest: Newest, command: dict[str, Any]) -> dict[str, Any]:
    """The newest picture, waiting up to ``wait`` seconds for one that differs from frame ``after``."""
    after = command.get("after")
    deadline = time.monotonic() + float(command.get("wait") or 0)
    grace = time.monotonic() + float(command.get("grace") or 0)  # for the first picture, or a gap on the way
    while True:
        now = time.monotonic()
        if pc.connectionState != "connected":
            return {"closed": True}
        if newest.fresh and (after is None or newest.number != after or now >= deadline):
            frame, number, age = newest.frame, newest.number, now - newest.received
            data = await asyncio.to_thread(_jpeg, frame)
            return {"frame": number, "changed": after is None or number != after, "age_ms": round(age * 1000),
                    "width": frame.width, "height": frame.height,
                    "image": {"mime_type": "image/jpeg", "data": base64.b64encode(data).decode("ascii")}}
        if not newest.fresh and now >= max(deadline, grace):
            return {"stalled": True}
        await asyncio.sleep(0.02)


def _jpeg(frame: Any) -> bytes:
    out = io.BytesIO()
    frame.to_image().save(out, "JPEG", quality=JPEG_QUALITY)
    return out.getvalue()


# --------------------------------------------------------------------------------------------------------- the process

async def run(role: str) -> None:
    loop = asyncio.get_running_loop()
    commands: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
    closed = asyncio.Event()

    def say(message: dict[str, Any]) -> None:
        out.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")
        out.flush()

    def read() -> None:
        while True:
            line = sys.stdin.buffer.readline(MAX_LINE)
            if not line:
                break
            loop.call_soon_threadsafe(commands.put_nowait, json.loads(line))
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(commands.put_nowait, None)
            loop.call_soon_threadsafe(closed.set)

    threading.Thread(target=read, name="commands", daemon=True).start()
    try:
        if role == "send":
            config = await commands.get()
            if config is not None:
                await send(config, say, closed)
        else:
            await receive(commands, say, closed)
    except Exception as exc:  # noqa: BLE001 -- the parent hears why
        say({"error": f"{type(exc).__name__}: {exc}"[:300]})


def main() -> None:
    global out
    role = sys.argv[1] if len(sys.argv) == 2 else ""
    if role not in ("send", "receive"):
        raise SystemExit("usage: live_worker send|receive")
    out = sys.stdout.buffer
    sys.stdout = sys.stderr  # nothing a library prints may reach the JSON lines
    if role == "send" and sys.platform == "win32":  # windows, monitors and pixels all in physical pixels
        import ctypes

        with contextlib.suppress(AttributeError, OSError):
            ctypes.WinDLL("user32").SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    asyncio.run(run(role))


out: Any = None

if __name__ == "__main__":
    main()
