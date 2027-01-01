"""The two ends of an AI's live view of a screen, over WebRTC (docs/webrtc-desktop-design.md, milestone W1).

``python -m contextbridge.computer.live_worker send`` runs on the device: it captures the whole screen, hides sensitive
windows, encodes and sends. ``... receive`` runs on the gateway: it keeps only the newest picture and gives it out when
asked, and passes the assistant's actions on. Each runs in a process of its own (started by :mod:`.live`), so a driver crash or a malformed packet can't reach
the agent or the gateway, and killing the process ends the picture at once.

Both speak JSON lines on stdin and stdout, end when stdin closes, and write no picture anywhere else. The connection
carries one video track from the device to the gateway, and one channel for actions the other way. The device's worker
plays no input itself: it hands each action to the agent, which decides, and only where the person allowed control.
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
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, replace
from fractions import Fraction
from typing import Any

CONNECT_SECONDS = 15.0
IDLE_SECONDS = 60.0  # the receiver ends, and with it the capture, when nobody has looked for this long
FRESH_SECONDS = 1.0  # a picture older than this is never given out: the device sends all the time while it may
STALLED_SECONDS = 20.0  # the sender ends when the screen could not be shown for this long
JPEG_QUALITY = 85
VISIBLE_CHANGE = 24  # of 255 in brightness, on a quarter-size picture: more than encoding noise, less than a letter
COLOUR_CHANGE = 48  # of 255 in any one colour: red and blue can be equally bright, and colour is encoded more coarsely
MAX_LINE = 1024 * 1024
BEAT_SECONDS = 0.5  # how often the device hears that someone still waits for an action
MAX_ACTION = 16 * 1024  # bytes of one action's JSON
ACT_SECONDS = 30.0
LOST_SECONDS = 2.0  # without a picture for this long, the device is gone or someone pressed Stop
SETTLE_SECONDS, CALM_SECONDS = 1.5, 0.3  # after an action: how long to wait for its effect, and for it to finish
REMEMBERED = 32  # pictures given out that an action may still refer to
AROUND = 16  # quarter-size pixels around a target that must not have changed since
RTP_CLOCK = 90_000
# A page that changes all at once is some 400 packets. Sent in one go they overflow the gateway's receive buffer, which
# Linux keeps to about 180 of them (net.core.rmem_max), and the picture stops until they have been sent again. So no more
# than PACE_BURST bytes leave at once, and the rest at PACE_KBIT, or at three times the picture's bitrate if that is more.
PACE_KBIT, PACE_BURST = 25_000, 64 * 1024
# The packets the gateway can hold while it puts a picture together, a power of 2. aiortc's 512 are too few for a page
# from a graphics card's encoder (up to 870 seen at 1080p and 4 Mbit/s): such a picture was thrown away every time.
PICTURE_PACKETS = 4096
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


class Pace:
    """When each packet may leave: up to ``burst`` bytes at once, then at ``kbit``."""

    def __init__(self, kbit: int, burst: int = PACE_BURST) -> None:
        self._second = kbit * 1000 / 8  # bytes
        self._ahead = burst / self._second
        self._due = 0.0

    def delay(self, size: int, now: float) -> float:
        """How long a packet of ``size`` bytes has to wait. Those after it wait for it too."""
        self._due = max(self._due, now - self._ahead) + size / self._second
        return max(0.0, self._due - now)


def pace(transport: Any, kbit: int) -> None:
    """Spread out what leaves through aiortc's ``transport``, which sends every packet of a picture at once. Reports
    about the connection (RTCP) don't wait."""
    from aiortc.rtp import is_rtcp

    send, paced = transport._send_rtp, Pace(max(PACE_KBIT, 3 * kbit))

    async def send_paced(data: bytes) -> None:
        if not is_rtcp(data) and (delay := paced.delay(len(data), time.monotonic())) > 0:
            await asyncio.sleep(delay)
        await send(data)

    transport._send_rtp = send_paced


def make_room(receiver: Any) -> None:
    """Let aiortc's ``receiver`` put pictures of up to ``PICTURE_PACKETS`` together."""
    from aiortc.jitterbuffer import JitterBuffer

    class Room(JitterBuffer):
        """aiortc goes through every packet it holds each time one arrives, which for a large picture takes longer than
        the packets take to arrive. No picture is complete without its last packet, so there is no need before that."""

        last: tuple[Any, ...] = ()  # the last packets of pictures, while they are held
        adding: Any = None  # aiortc may look for pictures before it stores this one, when the sender starts again

        def add(self, packet: Any, *args: Any, **kwargs: Any) -> Any:
            if packet.marker:
                self.last = (*self.last, packet)
            self.adding = packet
            return super().add(packet, *args, **kwargs)

        def _remove_frames(self, keep: int) -> Any:
            self.last = tuple(p for p in self.last
                              if p is self.adding or self._packets[p.sequence_number % self._capacity] is p)
            return super()._remove_frames(keep) if self.last else []

    # A private name: were it another one in some aiortc, setting it would do nothing, and nobody would notice.
    if not isinstance(getattr(receiver, "_RTCRtpReceiver__jitter_buffer", None), JitterBuffer):
        raise RuntimeError("this version of aiortc keeps its packets elsewhere; the live view needs aiortc 1.18")
    receiver._RTCRtpReceiver__jitter_buffer = Room(capacity=PICTURE_PACKETS, is_video=True)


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
        self.pictures = self.bytes = 0  # so far, for the bar on the computer
        self._thread = threading.Thread(target=self._run, name="live-capture", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        import av

        from .stream_worker import Encoder

        encoder: Encoder | None = None
        waiting = 0  # pictures the encoder still has, as it may keep one back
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
                    front, used = image.info.get("front", 0), encoder.name
                    packets = encoder.encode(av.VideoFrame.from_image(image), key=key, kbit=self._kbit)
                    if encoder.name != used:
                        waiting = 0  # another encoder took over, and what the first still had is lost
                    # Only with nothing kept back is it certain that what comes out is what went in.
                    certain = waiting == 0 and len(packets) == 1
                    waiting = max(0, waiting + 1 - len(packets))
                    for _, data in packets:
                        if front and certain:
                            data = with_front(data, front)
                        self.bytes += len(data)
                        self._ready(data, stamp)
                    self.pictures += 1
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
        return _pattern(float(every or 0), int(config.get("control") is True)), {"monitor": int(config["monitor"]), "monitors": 1, "origin": {"x": 0, "y": 0},
                                  "screen_width": 640, "screen_height": 360}
    from . import capture
    from .remote_input import window_in_front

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
    next_picture = capture.from_settled(whole)
    notes = config.get("control") is True  # only an AI that may use the keyboard needs to be held to it
    size = fitted(area.width, area.height, max_pixels)

    def picture() -> Any:
        if screen.monitors() != monitors:
            raise RuntimeError("the monitors changed")
        front = window_in_front() if notes else 0
        image = next_picture()
        if image is not None:
            image = image if image.size == size else image.resize(size)
            image.info["front"] = front if front and window_in_front() == front and whole.shows(front) else 0
        return image

    return picture, {"monitor": index, "monitors": len(monitors), "origin": {"x": area.left, "y": area.top},
                     "screen_width": area.width, "screen_height": area.height}


def fitted(width: int, height: int, max_pixels: int) -> tuple[int, int]:
    """The size to send: within ``max_pixels``, and even, as H.264's colour needs."""
    scale = min(1.0, math.sqrt(max_pixels / (width * height)))
    return max(2, int(width * scale) & ~1), max(2, int(height * scale) & ~1)


def _pattern(every: float, front: int = 0) -> Callable[[], Any]:
    from PIL import Image

    colours = [(200, 40, 40), (40, 200, 40), (40, 40, 200)]
    began = time.monotonic()

    def picture() -> Any:
        step = int((time.monotonic() - began) / every) if every else 0
        image = Image.new("RGB", (640, 360), colours[step % len(colours)])
        image.info["front"] = front
        return image

    return picture


async def send(config: dict[str, Any], say: Callable[[dict[str, Any]], None], closed: asyncio.Event,
               commands: asyncio.Queue[dict[str, Any] | None] | None = None) -> None:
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
    channels: list[Any] = []

    @pc.on("datachannel")
    def opened(channel: Any) -> None:
        if channel.label != "input" or channels or config.get("control") is not True or commands is None:
            return  # without control nothing listens
        channels.append(channel)
        channel.on("message", lambda raw: _hand_over(raw, say))

    async def answer() -> None:
        assert commands is not None
        while (command := await commands.get()) is not None:
            if command.get("op") == "acted" and channels and channels[0].readyState == "open":
                channels[0].send(json.dumps({"id": command["id"], "result": command["result"]}))

    answering = asyncio.ensure_future(answer()) if commands is not None else None
    try:
        await pc.setRemoteDescription(RTCSessionDescription(str(config["offer"]), "offer"))
        sender = pc.addTrack(Track())
        for transceiver in pc.getTransceivers():
            transceiver.setCodecPreferences(_h264())
        await pc.setLocalDescription(await pc.createAnswer())
        say({"answer": pc.localDescription.sdp, **place})
        if not await _connected(pc):
            return
        pace(sender.transport, int(config["kbit"]))
        # Nothing is captured before someone is there to receive it.
        capturer.start()
        measured = (loop.time(), 0, 0)
        while pc.connectionState == "connected" and not closed.is_set():
            # aiortc doesn't pass a request for a keyframe on when it is given finished frames, so look for it here:
            # without one, a lost packet would spoil the picture for good.
            if getattr(sender, "_RTCRtpSender__force_keyframe", False):
                sender._RTCRtpSender__force_keyframe = False
                capturer.key = True
            if loop.time() - measured[0] >= 1:
                since, measured = measured, (loop.time(), capturer.pictures, capturer.bytes)
                seconds = measured[0] - since[0]
                say({"figures": {"Connection": "Direct", "Latency": await _latency(sender),
                                 "Bitrate": f"{(measured[2] - since[2]) * 8 / seconds / 1e6:.1f} Mbit/s",
                                 "FPS": str(round((measured[1] - since[1]) / seconds))}})
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(closed.wait(), 0.05)
    finally:
        capturer.stop = True
        if answering is not None:
            answering.cancel()
        await pc.close()


async def _latency(sender: Any) -> str:
    """The round trip to the gateway, as it reported it back; a dash until it has."""
    times = [getattr(entry, "roundTripTime", None) for entry in (await sender.getStats()).values()]
    return next((f"{round(t * 1000)} ms" for t in times if t is not None), "\u2013")


def _hand_over(raw: Any, say: Callable[[dict[str, Any]], None]) -> None:
    """Pass an action from the gateway on to the agent, which checks and plays it."""
    if not isinstance(raw, str) or len(raw) > MAX_ACTION:
        return
    with contextlib.suppress(ValueError):
        message = json.loads(raw)
        if not isinstance(message, dict):
            return
        for what in ("beat", "cancel"):
            if isinstance(message.get(what), int):
                say({what: message[what]})
                return
        if isinstance(message.get("id"), int) and isinstance(message.get("action"), dict):
            say({"input": message["id"], "action": message["action"], "front": message.get("front")})


# ------------------------------------------------------------------------------------------------------ the gateway

def changed_pixels(one: Any, other: Any) -> Any:
    """Where two pictures of the same size visibly differ, in brightness or in colour: 255 there, 0 elsewhere."""
    from PIL import ImageChops

    colours = ImageChops.difference(one, other).split()
    strongest = ImageChops.lighter(ImageChops.lighter(colours[0], colours[1]), colours[2])
    brightness = ImageChops.difference(one.convert("L"), other.convert("L"))
    return ImageChops.lighter(strongest.point(lambda v: 255 if v > COLOUR_CHANGE else 0),
                              brightness.point(lambda v: 255 if v > VISIBLE_CHANGE else 0))


_FRONT = bytes.fromhex("5f2c1b0e6d1a4e599a770c5b7f0e2d31")  # marks the note as this program's


def with_front(data: bytes, window: int) -> bytes:
    """An encoded picture with a note of the window that was in front when it was taken; 0 if that isn't known.

    It is an H.264 SEI message, before the picture's first slice, so it arrives with this very picture or not at all."""
    note = _FRONT + str(int(window)).encode()  # digits only, so nothing in it can look like a start code
    for found in re.finditer(rb"\x00\x00\x00?\x01", data):
        if found.end() < len(data) and data[found.end()] & 31 in (1, 5):
            at = found.start()
            return data[:at] + b"\x00\x00\x00\x01\x06\x05" + bytes([len(note)]) + note + b"\x80" + data[at:]
    return data


def front_of(frame: Any) -> int:
    """The window :func:`with_front` noted in a picture; 0 if there is none."""
    from av.sidedata.sidedata import Type

    with contextlib.suppress(Exception):
        note = bytes(frame.side_data[Type.SEI_UNREGISTERED])
        if note.startswith(_FRONT):
            return int(note[len(_FRONT):])
    return 0


@dataclass(frozen=True)
class Picture:
    """One that arrived, with all that is known of it: never changed, so nothing of two can mix."""

    frame: Any
    small: Any
    change: int  # goes up only when it visibly changes
    front: int
    received: float


class Newest:
    """The newest picture. The number one is given out under goes up when it visibly changed, and also when it looks the
    same but another window is in front. What a number stands for never changes."""

    def __init__(self) -> None:
        self.now: Picture | None = None  # replaced as a whole, by the thread that takes them
        self._numbers = 0
        self._given: OrderedDict[int, Picture] = OrderedDict()

    def take(self, frame: Any) -> None:
        size = max(1, frame.width // 4), max(1, frame.height // 4)
        small = frame.reformat(width=size[0], height=size[1], format="rgb24").to_image()
        if (self._seen is None or self._seen.size != small.size
                or changed_pixels(small, self._seen).getbbox() is not None):
            self._seen, self._change = small, self._change + 1
        self.now = Picture(frame, small, self._change, front_of(frame), time.monotonic())

    _seen: Any = None
    _change = 0

    @property
    def received(self) -> float:
        now = self.now
        return now.received if now is not None else 0.0

    @property
    def change(self) -> int:
        now = self.now
        return now.change if now is not None else 0

    @property
    def fresh(self) -> Picture | None:
        now = self.now
        return now if now is not None and time.monotonic() - now.received <= FRESH_SECONDS else None

    def give(self, picture: Picture) -> int:
        """Remember the picture the assistant is given now, for the action it may decide on, and number it."""
        last = self._given.get(self._numbers)
        if last is not None and (last.change, last.front) == (picture.change, picture.front):
            return self._numbers  # the same, in all that an action depends on
        self._numbers += 1
        self._given[self._numbers] = replace(picture, frame=None)
        while len(self._given) > REMEMBERED:
            self._given.popitem(last=False)
        return self._numbers

    def given(self, number: Any) -> Picture | None:
        return self._given.get(number) if isinstance(number, int) else None

    def objection(self, number: Any, action: dict[str, Any]) -> str | None:
        """Why ``action``, decided on picture ``number``, must not run now; None when it may."""
        given = self.given(number)
        if given is None:
            return "frame must be the number of a picture you were given recently; look with live_view first"
        now = self.now
        if now is None:
            return "there is no picture now; look with live_view first"
        then = given.small
        if then.size != now.small.size:
            return "the screen changed size since; look again"
        width, height = then.size
        for x, y in (("x", "y"), ("to_x", "to_y")):
            if x in action:
                at = int(action[x] * width), int(action[y] * height)
                box = (max(0, at[0] - AROUND), max(0, at[1] - AROUND), min(width, at[0] + AROUND), min(height, at[1] + AROUND))
                counts = changed_pixels(then.crop(box), now.small.crop(box)).histogram()
                if counts[255] * 4 > sum(counts):  # over a quarter: not a caret or a highlight
                    return "the screen has changed there since that picture; look again"
        return None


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
    replies: dict[int, asyncio.Future[dict[str, Any]]] = {}
    pc.on("track", lambda track: pulling.append(asyncio.ensure_future(pull(track))))
    try:
        video = pc.addTransceiver("video", direction="recvonly")
        video.setCodecPreferences(_h264())
        make_room(video.receiver)
        channel = pc.createDataChannel("input")

        @channel.on("message")
        def replied(raw: Any) -> None:
            with contextlib.suppress(ValueError, TypeError, KeyError, AttributeError):
                message = json.loads(raw)
                future = replies.pop(message["id"], None)
                if future is not None and not future.done() and isinstance(message["result"], dict):
                    future.set_result(message["result"])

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
            elif command.get("op") == "act":
                say(await _act(pc, newest, channel, replies, command))
    finally:
        for task in pulling:
            task.cancel()
        await pc.close()


async def _view(pc: Any, newest: Newest, command: dict[str, Any]) -> dict[str, Any]:
    """The newest picture, waiting up to ``wait`` seconds for one that differs from frame ``after``, or from ``change``."""
    seen = command.get("change")
    if seen is None and (after := newest.given(command.get("after"))) is not None:
        seen = after.change
    deadline = time.monotonic() + float(command.get("wait") or 0)
    grace = time.monotonic() + float(command.get("grace") or 0)  # for the first picture, or a gap on the way
    while True:
        now = time.monotonic()
        if pc.connectionState != "connected":
            return {"closed": True}
        picture = newest.fresh
        if picture is not None and (seen is None or picture.change != seen or now >= deadline):
            frame, change, age, number = picture.frame, picture.change, now - picture.received, newest.give(picture)
            data = await asyncio.to_thread(_jpeg, frame)
            return {"frame": number, "changed": seen is None or change != seen, "age_ms": round(age * 1000),
                    "width": frame.width, "height": frame.height,
                    "image": {"mime_type": "image/jpeg", "data": base64.b64encode(data).decode("ascii")}}
        if picture is None and now >= max(deadline, grace):
            return {"stalled": True}
        await asyncio.sleep(0.02)


async def _act(pc: Any, newest: Newest, channel: Any, replies: dict[int, asyncio.Future[dict[str, Any]]],
               command: dict[str, Any]) -> dict[str, Any]:
    """Send one action to the device, and give back what became of it with the picture that followed."""
    action = command["action"]
    if pc.connectionState != "connected" or channel.readyState != "open" or not newest.fresh:
        return {"result": {"outcome": "refused", "reason": "the live view stopped; look with live_view first"}}
    objection = newest.objection(command.get("frame"), action)
    if objection is not None:
        return {"result": {"outcome": "refused", "reason": objection}}
    number = int(command["id"])
    replies[number] = future = asyncio.get_running_loop().create_future()
    before, decided = newest.change, newest.given(command["frame"])
    channel.send(json.dumps({"id": number, "action": action, "front": decided.front if decided else 0}))
    beat = time.monotonic()
    deadline = beat + ACT_SECONDS
    while not future.done():
        now = time.monotonic()
        if pc.connectionState != "connected" or now > deadline or now - newest.received > LOST_SECONDS:
            replies.pop(number, None)
            with contextlib.suppress(Exception):
                channel.send(json.dumps({"cancel": number}))  # and if it doesn't arrive, neither do the beats
            return {"result": {"outcome": "indeterminate", "reason": "the connection was lost, so it may have run or not"}}
        if now - beat >= BEAT_SECONDS:  # without these the device stops: nobody would see what it does
            beat = now
            with contextlib.suppress(Exception):
                channel.send(json.dumps({"beat": number}))
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(asyncio.shield(future), 0.1)
    result = future.result()
    if result.get("outcome") != "completed":
        return {"result": result}
    settled, last, since = time.monotonic() + SETTLE_SECONDS, before, time.monotonic()
    while time.monotonic() < settled:
        if newest.change != last:
            last, since = newest.change, time.monotonic()
        elif last != before and time.monotonic() - since >= CALM_SECONDS:
            break
        await asyncio.sleep(0.02)
    return {"result": result, **await _view(pc, newest, {"change": before, "grace": 2})}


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
                await send(config, say, closed, commands)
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
