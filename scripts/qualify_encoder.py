"""Qualify one of the remote desktop's encoders on real hardware (docs/remote-desktop-design.md).

    python scripts/qualify_encoder.py h264_nvenc [--json report.json] [--seconds 4] [--unpaced]

Uses the stream worker's own ``Encoder`` with only the named encoder allowed, so nothing falls back to another one.
It captures no screen and opens no network connection. Needs PyAV. It reports, and judges:

* bitrate: encoded bytes after each of 4 -> 12 -> 2 -> 8 -> 1.5 Mbit/s, leaving out the first second of each;
* keyframes: none but the first and those asked for, also when the rate moves every second as ``Flow.adjust`` does. An
  encoder that can only change its rate with one may do so when the rate has moved by a quarter since the last;
* latency: the time in ``encode``, and that every picture comes straight out;
* continuity: one decoder reads the whole stream, and each picture is whole and is the one due: every picture carries
  its number as six black or white squares.

Exit status: 0 passed, 1 a check failed, 2 the encoder can't be opened here (it stays unqualified).
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from contextbridge.computer import stream_worker as W  # noqa: E402

FPS = 30
RATES = (4000, 12_000, 2000, 8000, 1500)
# What Flow.adjust asks for, second by second: climbing by 8%, then a slow route.
ADJUSTING = (8000, 8640, 9331, 10_078, 7055, 3528, 3810, 4115)
TOLERANCE = 0.25
LARGE_CHANGE = 0.25  # worth a keyframe, if the encoder can't do without
MIN_PSNR = 20.0  # dB; a broken picture is far below it, a merely coarse one is not
SMALL = (96, 54)  # pictures are compared at this size
BITS = 6


def pictures(count: int) -> list[Any]:
    """A moving pattern with fresh noise in every picture, so that even the highest rate has something to spend on, and
    its number (modulo 64) along the top."""
    from av.filter import Graph

    graph = Graph()
    nodes = [graph.add("testsrc2", f"size=1920x1080:rate={FPS}"), graph.add("noise", "alls=12:allf=t"),
             graph.add("format", "bgra"), graph.add("drawbox", f"x=0:y=0:w={BITS * 160}:h=160:color=black:t=fill")]
    nodes += [graph.add("drawbox", f"x={bit * 160}:y=0:w=160:h=160:color=white:t=fill:"
                                   f"enable='mod(floor(n/{2 ** bit}),2)'") for bit in range(BITS)]
    nodes.append(graph.add("buffersink"))
    for a, b in zip(nodes, nodes[1:]):
        a.link_to(b)
    graph.configure()
    return [nodes[-1].pull() for _ in range(count)]


def luma(frame: Any) -> bytes:
    small = frame.reformat(width=SMALL[0], height=SMALL[1], format="gray", interpolation="AREA")
    plane, wide = bytes(small.planes[0]), small.planes[0].line_size
    return b"".join(plane[row * wide:row * wide + SMALL[0]] for row in range(SMALL[1]))


def number(small: bytes) -> int:
    """The number a picture carries, read from the middle of each square (8 by 8 at the small size)."""
    return sum(2 ** bit for bit in range(BITS) if small[4 * SMALL[0] + bit * 8 + 4] > 127)


def psnr(a: bytes, b: bytes) -> float:
    return round(10 * math.log10(65025 / max(sum((x - y) ** 2 for x, y in zip(a, b)) / len(a), 1e-3)), 1)


def codec_of(data: bytes) -> str:
    """The codec string in a sequence header, whatever importance the encoder gives it; empty if there is none."""
    at = data.find(b"\x00\x00\x01")
    while at >= 0 and len(data) > at + 6:
        if data[at + 3] & 31 == 7:
            return "avc1." + data[at + 4:at + 7].hex()
        at = data.find(b"\x00\x00\x01", at + 3)
    return ""


class Stream:
    """One encoder and one decoder, fed one picture at a time."""

    def __init__(self, source: list[Any], kbit: int, paced: bool) -> None:
        import av

        self.source, self.paced = source, paced
        self.small = [luma(frame) for frame in source]
        self.encoder = W.Encoder(source[0].width, source[0].height, FPS, kbit)
        self.decoder = av.CodecContext.create("h264", "r")
        self.frames: list[dict[str, Any]] = []
        self.psnr: list[float] = []
        self.errors: list[str] = []
        self.wrong: list[int] = []
        self.codecs: list[str] = []
        self.due = time.perf_counter()

    def send(self, kbit: int, key: bool = False) -> None:
        import av

        index = len(self.frames)
        if self.paced:
            self.due = max(self.due + 1 / FPS, time.perf_counter() - 1 / FPS)
            time.sleep(max(0.0, self.due - time.perf_counter()))
        began = time.perf_counter()
        packets = self.encoder.encode(self.source[index % len(self.source)], key=key, kbit=kbit)
        self.frames.append({"ms": (time.perf_counter() - began) * 1000, "packets": len(packets),
                            "bytes": sum(len(d) for _, d in packets), "key": any(k for k, _ in packets),
                            "asked": key or index == 0, "kbit": kbit})
        for _, data in packets:
            if (codec := codec_of(data)) and codec not in self.codecs:
                self.codecs.append(codec)
            self._decode(av.Packet(data))

    def _decode(self, packet: Any) -> None:
        try:
            decoded = self.decoder.decode(packet)
        except Exception as exc:  # noqa: BLE001 -- a broken stream is a finding, not a crash
            self.errors.append(f"frame {len(self.frames) - 1}: {type(exc).__name__}: {exc}")
            return
        for frame in decoded:
            small, due = luma(frame), self.small[len(self.psnr) % len(self.small)]
            if number(small) != number(due):
                self.wrong.append(len(self.psnr))
            self.psnr.append(psnr(small, due))

    def finish(self) -> None:
        self._decode(None)

    def unasked(self) -> tuple[list[list[int]], list[list[int]]]:
        """Keyframes nobody asked for, as [frame, KB]: those at a large change of rate, and the rest."""
        large: list[list[int]] = []
        rest: list[list[int]] = []
        since = self.frames[0]["kbit"]
        for index, frame in enumerate(self.frames):
            if frame["key"]:
                if not frame["asked"]:
                    moved = abs(frame["kbit"] - since) >= LARGE_CHANGE * since
                    (large if moved else rest).append([index, frame["bytes"] // 1024])
                since = frame["kbit"]
        return large, rest

    def report(self) -> dict[str, Any]:
        ms = sorted(f["ms"] for f in self.frames[1:])  # opening the encoder is reported by itself
        changes = [f["ms"] for before, f in zip(self.frames, self.frames[1:]) if before["kbit"] != f["kbit"]]
        large, rest = self.unasked()
        return {
            "frames": len(self.frames), "decoded": len(self.psnr), "decoder_errors": self.errors, "codecs": self.codecs,
            "wrong_pictures": self.wrong[:10],
            "psnr_min": min(self.psnr, default=0.0), "psnr_median": statistics.median(self.psnr or [0.0]),
            "held_back": sum(f["packets"] != 1 for f in self.frames),
            "keyframes_at_large_changes": large, "unasked_keyframes": rest,
            "missed_keyframes": [i for i, f in enumerate(self.frames) if f["asked"] and not f["key"]],
            "largest_keyframe_kb": max((f["bytes"] // 1024 for f in self.frames if f["key"]), default=0),
            "ms": {"open": round(self.frames[0]["ms"], 1), "median": round(statistics.median(ms), 1),
                   "p95": round(ms[int(len(ms) * 0.95)], 1), "max": round(ms[-1], 1),
                   "at_a_change": [round(m, 1) for m in changes]},
        }


def mbit(frames: list[dict[str, Any]]) -> float:
    return round(sum(f["bytes"] for f in frames) * 8 * FPS / len(frames) / 1e6, 2)


def measure(seconds: int, paced: bool) -> dict[str, Any]:
    source = pictures(2 * FPS)
    steps = Stream(source, RATES[0], paced)
    found: list[dict[str, Any]] = []
    for kbit in RATES:
        start = len(steps.frames)
        for _ in range(seconds * FPS):
            steps.send(kbit)
        sent = steps.frames[start:]
        fresh = Stream(source, kbit, False)  # what the encoder makes of this rate when opened at it
        for _ in range(2 * FPS):
            fresh.send(kbit)
        found.append({"asked": kbit / 1000, "got": mbit(sent[FPS:]), "opened_at_it": mbit(fresh.frames[FPS:]),
                      "each_second": [mbit(sent[i:i + FPS]) for i in range(0, len(sent), FPS)]})
        steps.due = time.perf_counter()
    steps.finish()

    adjusting = Stream(source, ADJUSTING[0], paced)
    for kbit in ADJUSTING:
        for _ in range(FPS):
            adjusting.send(kbit)
    for n in range(FPS):  # and a keyframe when one is asked for
        adjusting.send(ADJUSTING[-1], key=n == FPS // 2)
    adjusting.finish()
    return {"rates": found, "steps": steps.report(), "adjusting": adjusting.report()}


def judge(found: dict[str, Any]) -> dict[str, list[str]]:
    """What is wrong, by check; an empty list is a pass."""
    wrong: dict[str, list[str]] = {"bitrate": [], "keyframes": [], "latency": [], "continuity": []}
    for rate in found["rates"]:
        if abs(rate["got"] - rate["asked"]) > TOLERANCE * rate["asked"]:
            wrong["bitrate"].append(f"asked for {rate['asked']} Mbit/s, got {rate['got']}")
    for name in ("steps", "adjusting"):
        run = found[name]
        if run["unasked_keyframes"]:
            wrong["keyframes"].append(f"{name}: {len(run['unasked_keyframes'])} not asked for, "
                                      f"at frames {[i for i, _ in run['unasked_keyframes'][:10]]}")
        if run["missed_keyframes"]:
            wrong["keyframes"].append(f"{name}: asked for at frames {run['missed_keyframes']} and not made")
        if run["held_back"]:
            wrong["latency"].append(f"{name}: {run['held_back']} pictures did not come straight out")
        if run["ms"]["p95"] > 1000 / FPS:
            wrong["latency"].append(f"{name}: 95th percentile {run['ms']['p95']} ms is over a frame's time")
        if run["decoder_errors"] or run["decoded"] != run["frames"]:
            wrong["continuity"].append(f"{name}: {run['decoded']} of {run['frames']} pictures decoded, "
                                       f"{len(run['decoder_errors'])} errors")
        if run["wrong_pictures"]:
            wrong["continuity"].append(f"{name}: another picture than the one due, from {run['wrong_pictures'][0]} on")
        if run["psnr_min"] < MIN_PSNR:
            wrong["continuity"].append(f"{name}: a picture is only {run['psnr_min']} dB from the one sent")
    return wrong


def main(argv: list[str] | None = None) -> int:
    names = [e[0] for e in W.ENCODERS]
    parser = argparse.ArgumentParser(description="Qualify a remote desktop encoder on this computer.")
    parser.add_argument("encoder", choices=names)
    parser.add_argument("--json", type=Path, help="also write the report here")
    parser.add_argument("--seconds", type=int, default=4, help="at each bitrate, 2 or more (default 4)")
    parser.add_argument("--unpaced", action="store_true", help="as fast as it goes; latency is then not realistic")
    options = parser.parse_args(argv)
    if options.seconds < 2:
        parser.error("--seconds must be 2 or more: the first second is left out")
    import av

    W.ENCODERS = tuple(e for e in W.ENCODERS if e[0] == options.encoder)
    report: dict[str, Any] = {"encoder": options.encoder, "options": W.ENCODERS[0][2], "system": platform.platform(),
                              "pyav": av.__version__, "ffmpeg": av.ffmpeg_version_info, "paced": not options.unpaced}
    try:
        probe = W.Encoder(1920, 1080, FPS, RATES[0])
        probe.encode(pictures(1)[0], key=True, kbit=RATES[0])
        del probe
    except Exception as exc:  # noqa: BLE001 -- no such GPU, or its driver is too old
        report |= {"result": "unqualified", "reason": f"{type(exc).__name__}: {exc}"}
        status = 2
    else:
        found = measure(options.seconds, not options.unpaced)
        wrong = judge(found)
        report |= {**found, "wrong": wrong, "result": "failed" if any(wrong.values()) else "passed"}
        status = 1 if any(wrong.values()) else 0
    text = json.dumps(report, indent=1)
    if options.json:
        options.json.write_text(text, encoding="utf-8")
    print(text)
    return status


if __name__ == "__main__":
    sys.exit(main())
