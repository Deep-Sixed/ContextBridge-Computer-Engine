"""The hardware qualification script (scripts/qualify_encoder.py), without the hardware."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "qualify_encoder.py"


@pytest.fixture
def qualify(monkeypatch):
    pytest.importorskip("av")
    spec = importlib.util.spec_from_file_location("qualify_encoder", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.W, "ENCODERS", module.W.ENCODERS)  # main() narrows it
    return module


def good():
    run = {"frames": 9, "decoded": 9, "decoder_errors": [], "wrong_pictures": [], "psnr_min": 27.0, "held_back": 0, "unasked_keyframes": [],
           "settling_keyframes": [], "missed_keyframes": [], "ms": {"p95": 5.0}}
    settling = {**run, "settling_keyframes": [[121, 200, 2.02]], "held_and_changed": [8.0, 9.6]}
    return {"rates": [{"asked": 4.0, "got": 3.9}, {"asked": 12.0, "got": 10.0}], "steps": dict(run),
            "adjusting": dict(run), "settling": dict(settling), "settling_slow": dict(settling), "oscillating": dict(run),
            "oscillating_slow": dict(run)}


def test_each_kind_of_fault_is_named(qualify):
    assert not any(qualify.judge(good()).values())
    for check, run, change in (("keyframes", "adjusting", {"unasked_keyframes": [[30, 200, 0.0]]}),
                               ("keyframes", "adjusting", {"missed_keyframes": [255]}),
                               ("keyframes", "oscillating", {"unasked_keyframes": [[30, 200, 0.0]]}),
                               ("keyframes", "oscillating_slow", {"unasked_keyframes": [[10, 200, 0.0]]}),
                               ("keyframes", "settling_slow", {"settling_keyframes": [[80, 200, 6.0]]}),
                               ("bitrate", "settling_slow", {"held_and_changed": [8.2, 8.2]}),
                               ("latency", "steps", {"held_back": 2}),
                               ("latency", "steps", {"ms": {"p95": 40.0}}),
                               ("continuity", "steps", {"decoded": 8}),
                               ("continuity", "steps", {"decoder_errors": ["x"]}),
                               ("continuity", "steps", {"wrong_pictures": [5]}),
                               ("continuity", "steps", {"psnr_min": 12.0})):
        found = good()
        found[run].update(change)
        assert [name for name, wrong in qualify.judge(found).items() if wrong] == [check], change
    found = good()
    found["rates"][1]["got"] = 4.0  # stayed where it was
    assert [name for name, wrong in qualify.judge(found).items() if wrong] == ["bitrate"]


def test_a_stream_is_decoded_back_and_a_lost_picture_is_seen(qualify):
    qualify.W.ENCODERS = tuple(e for e in qualify.W.ENCODERS if e[0] == "libx264")
    source = qualify.pictures(12)
    stream = qualify.Stream(source, 4000, False)
    for number in range(12):
        stream.send(4000, key=number == 6)
    stream.finish()
    report = stream.report()
    assert report["frames"] == report["decoded"] == 12 and not report["decoder_errors"] + report["wrong_pictures"]
    assert [i for i, f in enumerate(stream.frames) if f["key"]] == [0, 6] and not report["unasked_keyframes"]
    assert report["psnr_min"] > qualify.MIN_PSNR and len(report["codecs"]) == 1

    skipping = qualify.Stream(source, 4000, False)
    for number in range(8):
        if number == 5:
            skipping.source = source[1:] + source[:1]  # number 5 never goes in, and 6 takes its place
        skipping.send(4000)
    assert skipping.report()["wrong_pictures"] == [5, 6, 7]


def test_what_excuses_a_keyframe_nobody_asked_for(qualify):
    def unasked(*frames):
        stream = qualify.Stream(qualify.pictures(1), 4000, False)
        for at, kbit, key, asked in frames:
            stream.frames.append({"at": at, "kbit": kbit, "key": key, "asked": asked, "bytes": 2048})
        return {kind: [i for i, *_ in found] for kind, found in stream.unasked().items() if found}

    first = (0.0, 8000, True, True)
    assert unasked(first, (1.0, 8640, True, False)) == {"rest": [1]}
    # Small changes add up to a large one; the next is counted from there.
    assert unasked(first, (1, 8640, False, False), (2, 9331, False, False), (3, 10_078, True, False),
                   (4, 10_884, True, False), (5, 5000, True, False)) == {"large": [3, 5], "rest": [4]}
    # A small one that lasts two seconds by the clock is good for one, however few pictures there were.
    assert unasked(first, (1, 9600, False, False), (2.5, 9600, True, False)) == {"rest": [2]}
    assert unasked(first, (1, 9600, False, False), (3, 9600, True, False), (6, 9600, True, False)) == {
        "settled": [2], "rest": [3]}
    # To and fro starts the time again, and a rate that never moved excuses nothing.
    assert unasked(first, (1, 9600, False, False), (2, 8000, False, False), (3, 9600, True, False)) == {"rest": [3]}
    assert unasked(first, (5, 8000, True, False)) == {"rest": [1]}
    assert unasked(first, (1, 8640, True, True)) == {}


def test_every_scenario_is_run_and_judged(qualify, monkeypatch):
    made = []

    class Dry(qualify.Stream):
        def __init__(self, source, kbit, paced, fps=qualify.FPS):
            super().__init__(source, kbit, False, fps)
            made.append((self, paced, fps))

        def send(self, kbit, key=False):
            first = not self.frames
            self.frames.append({"ms": 1.0, "packets": 1, "bytes": 1, "key": key or first, "asked": key or first,
                                "kbit": kbit, "at": 0.0})

    monkeypatch.setattr(qualify, "Stream", Dry)
    found = qualify.measure(2, False)
    assert set(found) == {"rates", *qualify.RUNS}
    paced = [(fps, tuple(dict.fromkeys(f["kbit"] for f in run.frames)), len(run.frames)) for run, by_time, fps in made if by_time]
    assert paced == [(30, (8000, 9600), 210), (10, (8000, 9600), 70), (30, (8000, 9600, 8640), 210),
                     (10, (8000, 9600, 8640), 70)]


def test_the_codec_is_read_from_any_sequence_header(qualify):
    for header in (0x67, 0x27):  # Intel's encoder writes the second
        assert qualify.codec_of(b"\0\0\0\1\x09\x10\0\0\0\1" + bytes([header, 0x64, 0, 0x28, 1])) == "avc1.640028"
    assert qualify.codec_of(b"\0\0\0\1\x61\x88\x84\0\0\0") == ""


def test_an_encoder_that_cannot_open_stays_unqualified(qualify, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(qualify.W, "ENCODERS", (("h264_nvenc", "no_such_format", {}),))
    assert qualify.main(["h264_nvenc", "--json", str(tmp_path / "r.json")]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["result"] == "unqualified" and report == json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
