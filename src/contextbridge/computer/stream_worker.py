"""Captures and encodes the screen for a remote desktop session, in a process of its own (docs/remote-desktop-design.md).

``python -m contextbridge.computer.stream_worker <source> <fps> <kbit>``, started and supervised by
:mod:`.remote_desktop`. It has no network, no device key and no input: commands arrive on stdin, frames leave on
stdout, and it ends when stdin closes. Nothing it captures is written anywhere else.

Commands, one per line: ``f <n>`` may send n more frames; ``k`` next frame a keyframe; ``b <kbit>`` new bitrate;
``r <n>`` forget earlier credit, then n frames starting with a keyframe (a viewer reconnected).

Each record on stdout is ``HEADER`` (payload length, kind, capture time in microseconds by
``time.perf_counter``, which every process on the computer shares; Windows' ``time.monotonic`` moves in 16 ms steps
before Python 3.13) and the payload: an H.264 Annex B frame, or a JSON status.

``source`` is ``screen``, or ``pattern`` for a generated moving picture, used by tests.
"""

from __future__ import annotations

import contextlib
import json
import struct
import sys
import threading
import time
from collections.abc import Callable, Iterator
from fractions import Fraction
from typing import Any, BinaryIO

HEADER = struct.Struct(">IBQ")
DELTA, KEY, STATUS = 0, 1, 2
RETRY_SECONDS = 0.5
# In order of preference: encoder, pixel format it takes, options. A GPU encoder is a quarter of the work.
ENCODERS: tuple[tuple[str, str, dict[str, str]], ...] = (
    ("h264_nvenc", "bgra", {"preset": "p3", "tune": "ull", "rc": "cbr", "delay": "0", "zerolatency": "1",
                            "forced-idr": "1"}),
    ("h264_qsv", "nv12", {"preset": "veryfast", "async_depth": "1", "low_power": "0", "forced_idr": "1"}),
    ("h264_amf", "nv12", {"usage": "ultralowlatency", "quality": "speed", "forced_idr": "1"}),
    ("libx264", "yuv420p", {"preset": "ultrafast", "tune": "zerolatency", "forced-idr": "1"}),
)


class Commands:
    """What the agent has asked for, read on one thread and used on another."""

    def __init__(self, kbit: int) -> None:
        self._changed = threading.Condition()
        self._credit = 0
        self._key = True
        self.kbit = kbit
        self.closed = False

    def feed(self, line: str) -> None:
        name, _, value = line.strip().partition(" ")
        with self._changed:
            if name == "f":
                self._credit += int(value)
            elif name == "k":
                self._key = True
            elif name == "b":
                self.kbit = int(value)
            elif name == "r":
                self._credit, self._key = int(value), True
            self._changed.notify_all()

    def close(self) -> None:
        with self._changed:
            self.closed = True
            self._changed.notify_all()

    def wait(self) -> bool:
        """Wait until a frame may be sent; False when the worker should end."""
        with self._changed:
            self._changed.wait_for(lambda: self.closed or self._credit > 0)
            return not self.closed

    def take(self) -> bool:
        """Use one credit; returns whether this frame must be a keyframe."""
        with self._changed:
            self._credit -= 1
            key, self._key = self._key, False
            return key

    def refund(self) -> None:
        """The encoder kept this frame back, so nothing left for its credit."""
        with self._changed:
            self._credit += 1


def frames(source: str, fps: int) -> Iterator[Any]:
    """Pictures from the screen, paced to ``fps``. Ends or raises when the capture is lost (a UAC prompt, a lock, a
    changed resolution); the caller starts again."""
    from av.filter import Graph

    graph = Graph()
    if source == "screen":
        chain = [("ddagrab", f"output_idx=0:draw_mouse=1:framerate={fps}"), ("hwdownload", None), ("format", "bgra")]
    else:
        chain = [("testsrc2", f"size=1920x1080:rate={fps}"), ("format", "bgra")]
    nodes = [graph.add(name, args) if args else graph.add(name) for name, args in (*chain, ("buffersink", None))]
    for a, b in zip(nodes, nodes[1:]):
        a.link_to(b)
    graph.configure()
    due = time.monotonic()
    while True:
        frame = nodes[-1].pull()
        if source != "screen":  # ddagrab keeps time itself
            due = max(due + 1 / fps, time.monotonic() - 1 / fps)
            time.sleep(max(0.0, due - time.monotonic()))
        yield frame


class Capture:
    """Takes pictures on a thread of its own, so the next one is captured while the last is encoded: done in turn, the
    two don't fit in a frame's time on an older computer. Only the newest picture is kept."""

    def __init__(self, source: str, fps: int) -> None:
        self._source, self._fps = source, fps
        self._changed = threading.Condition()
        self._newest: tuple[Any, int] | None = None
        self._error: BaseException | None = None
        self._stop = False
        self._thread = threading.Thread(target=self._run, name="capture", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        pictures = None
        try:
            with _physical_pixels(self._source):
                pictures = frames(self._source, self._fps)
                while not self._stop:
                    frame = next(pictures)
                    taken = time.perf_counter_ns() // 1000
                    with self._changed:
                        self._newest = (frame, taken)
                        self._changed.notify_all()
        except BaseException as exc:  # noqa: BLE001 -- raised again by take()
            with self._changed:
                self._error = exc
                self._changed.notify_all()
        finally:
            if pictures is not None:
                pictures.close()

    def take(self) -> tuple[Any, int]:
        """The newest picture not taken yet, and when it was captured. Waits for one; raises what ended the capture."""
        with self._changed:
            self._changed.wait_for(lambda: self._newest is not None or self._error is not None)
            if self._newest is None:
                assert self._error is not None
                raise self._error
            newest, self._newest = self._newest, None
            return newest

    def close(self) -> None:
        """Windows allows one capture of a screen per process, so this one must be gone before the next starts."""
        self._stop = True
        self._thread.join(5)
        with self._changed:
            self._newest = None


def _physical_pixels(source: str) -> Any:
    """Physical pixels on this thread, whatever the display scaling."""
    if source != "screen":
        return contextlib.nullcontext()
    from .desktop import per_monitor_dpi

    return per_monitor_dpi()


class Encoder:
    def __init__(self, width: int, height: int, fps: int, kbit: int) -> None:
        self.size = (width, height)
        self._fps = fps
        self._index = 0
        self._candidates = list(ENCODERS)
        self._context: Any = None
        self.name = ""
        self._format = ""
        self._kbit = kbit

    def _open(self) -> None:
        import av

        name, pixels, options = self._candidates[0]
        context = av.CodecContext.create(name, "w")
        # 4:2:0 needs even sizes; the last odd row or column is dropped.
        context.width, context.height = self.size[0] & ~1, self.size[1] & ~1
        context.framerate, context.time_base = Fraction(self._fps), Fraction(1, self._fps)
        context.pix_fmt, context.bit_rate = pixels, self._kbit * 1000
        context.gop_size, context.max_b_frames = 1_000_000, 0  # keyframes only when asked for
        context.options = options
        self._context, self.name, self._format = context, name, pixels

    def encode(self, frame: Any, *, key: bool, kbit: int) -> list[tuple[bool, bytes]]:
        from av.video.frame import PictureType

        while True:
            try:
                if self._context is None:
                    self._open()
                    key = True
                if kbit != self._kbit:
                    self._kbit = kbit
                    self._context.bit_rate = kbit * 1000
                picture = frame.reformat(width=self._context.width, height=self._context.height, format=self._format)
                picture.pts, picture.time_base = self._index, self._context.time_base
                picture.pict_type = PictureType.I if key else PictureType.NONE
                packets = [(p.is_keyframe, bytes(p)) for p in self._context.encode(picture)]
                self._index += 1
                return packets
            except Exception:  # noqa: BLE001 -- no such GPU, a full encoder, a driver error: try the next one
                self._context = None
                if len(self._candidates) == 1:
                    raise
                self._candidates.pop(0)


def run(source: str, fps: int, commands: Commands, write: Callable[[int, int, bytes], None]) -> None:
    encoder: Encoder | None = None
    capturing: bool | None = None

    def status(ok: bool, **fields: Any) -> None:
        nonlocal capturing
        if ok is not capturing:
            capturing = ok
            write(STATUS, 0, json.dumps({"capturing": ok, **fields}).encode())

    while commands.wait():
        capture = Capture(source, fps)
        try:
            while commands.wait():
                frame, taken = capture.take()
                if encoder is None or encoder.size != (frame.width, frame.height):
                    encoder = Encoder(frame.width, frame.height, fps, commands.kbit)
                key = commands.take() or not capturing
                packets = encoder.encode(frame, key=key, kbit=commands.kbit)
                if not packets:
                    commands.refund()
                for is_key, data in packets:
                    status(True, width=frame.width, height=frame.height, encoder=encoder.name)
                    write(KEY if is_key else DELTA, taken, data)
                del frame
        except BrokenPipeError:
            return
        except Exception as exc:  # noqa: BLE001 -- the screen can't be read now (UAC, lock, mode change); keep trying
            status(False, reason=f"{type(exc).__name__}: {exc}"[:200])
            time.sleep(RETRY_SECONDS)
        finally:
            capture.close()


def main() -> None:
    source, fps, kbit = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    if source not in ("screen", "pattern"):
        raise SystemExit("source must be screen or pattern")
    out: BinaryIO = sys.stdout.buffer
    commands = Commands(kbit)

    def read() -> None:
        try:
            for line in sys.stdin:
                commands.feed(line)
        finally:
            commands.close()

    def write(kind: int, taken: int, data: bytes) -> None:
        out.write(HEADER.pack(len(data), kind, taken) + data)
        out.flush()

    threading.Thread(target=read, name="commands", daemon=True).start()
    run(source, fps, commands, write)


if __name__ == "__main__":
    main()
