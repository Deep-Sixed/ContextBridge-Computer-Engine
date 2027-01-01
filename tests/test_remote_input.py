"""Mouse and keyboard in the owner's remote desktop, milestone R2a (docs/remote-desktop-design.md)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import threading
import time

import pytest
from test_remote import events, wait_for
from test_remote_desktop import DEVICE, close_reason, frames, pattern, run, setup, signed_in, start

from contextbridge.computer import remote_desktop as R
from contextbridge.computer import remote_input as I
from contextbridge.computer import stream_worker as W

SCREEN = (0, 0, 1920, 1080)
LEFT = (-2560, -200, 2560, 1440)  # a second monitor, left of and above the primary one
MOVE = {"type": "move", "x": 0.5, "y": 0.5}
A = I.KEYS["KeyA"]


def down(button=0, **at):
    return {"type": "button", "button": button, "down": True, "x": 0.5, "y": 0.5, **at}


def key(code="KeyA", pressed=True):
    return {"type": "key", "code": code, "down": pressed}


class FakeBackend:
    def __init__(self):
        self.played, self.person, self.closed, self.admin, self.at = [], False, False, False, (960, 540, "default")

    def play(self, found):
        self.played += found

    def someone_else(self):
        return self.person

    def blocked(self):
        return self.admin

    def pointer(self):
        return self.at

    def close(self):
        self.closed = True


def until(check, seconds=5.0):
    deadline = time.monotonic() + seconds
    while not check():
        assert time.monotonic() < deadline, "never happened"
        time.sleep(0.01)


# ----------------------------------------------------------------------------------------------- what a message means

@pytest.mark.parametrize("bounds, x, y, pixel", [
    (SCREEN, 0, 0, (0, 0)), (SCREEN, 1, 1, (1919, 1079)), (SCREEN, 0.5, 0.5, (960, 540)),
    (LEFT, 0, 0, (-2560, -200)), (LEFT, 1, 1, (-1, 1239)), (LEFT, 0.25, 0.75, (-1920, 880)),
])
def test_a_position_lands_on_its_monitor(bounds, x, y, pixel):
    assert I.InputState().events({"type": "move", "x": x, "y": y}, bounds) == [("move", *pixel)]


@pytest.mark.parametrize("message", [
    {}, {"type": "click"}, {"type": "move", "x": 1.01, "y": 0}, {"type": "move", "x": float("nan"), "y": 0},
    {"type": "move", "x": True, "y": 0}, {"type": "move", "x": "0", "y": 0}, down(5), down(-1), down(True), down(x=2),
    {**down(), "down": 1}, key("Power"), key(["KeyA"]), key(pressed=1), {"type": "wheel", "y": "9"},
    {"type": "text", "text": ""},
    {"type": "text", "text": "a" * (I.MAX_TEXT + 1)}, {"type": "text", "text": "\x1b\x00"}, {"type": "text", "text": 5},
    key(pressed=False), {**down(), "down": False},
])
def test_malformed_and_unmatched_messages_do_nothing(message):
    state = I.InputState()
    assert state.events(message, SCREEN) == [] and not state.keys and not state.buttons


def test_no_click_while_nothing_is_shown():
    state = I.InputState()
    assert state.events(down(), None) == state.events(MOVE, None) == [] and not state.buttons


def test_a_locked_mouse_moves_by_steps_and_keeps_the_fractions():
    state = I.InputState()
    assert state.events({"type": "by", "x": 30, "y": -7}, SCREEN) == [("by", 30, -7)]
    assert state.events({"type": "by", "x": 0.6, "y": -0.6}, SCREEN) == []
    assert state.events({"type": "by", "x": 0.6, "y": -0.6}, SCREEN) == [("by", 1, -1)]
    assert I.InputState().events({"type": "by", "x": 1e9, "y": -1e9}, SCREEN) == [("by", I.BY_LIMIT, -I.BY_LIMIT)]
    for message, bounds in (({"type": "by", "x": 5, "y": 5}, None), ({"type": "by", "x": 5}, SCREEN),
                            ({"type": "by", "x": float("nan"), "y": 5}, SCREEN), ({"type": "by", "x": True, "y": 5}, SCREEN)):
        assert I.InputState().events(message, bounds) == []


def test_a_locked_mouse_presses_where_the_pointer_is():
    state, here = I.InputState(), {"type": "button", "button": 1, "down": True, "here": True}
    assert state.events(here, None) == state.events({**here, "here": 1}, SCREEN) == []
    assert state.events(here, SCREEN) == [("button", "middle", True)] and state.events(here, SCREEN) == []
    assert state.events({**here, "down": False}, SCREEN) == [("button", "middle", False)] and state.clicks == 1


def test_everything_held_is_let_go_once():
    state = I.InputState()
    state.events(key("ShiftLeft"), SCREEN)
    state.events(key(), SCREEN)
    assert state.events(key(), SCREEN) == [("key", *A, True)]  # key repeat
    state.events(down(), SCREEN)
    assert state.release() == [("button", "left", False), ("key", *A, False), ("key", *I.KEYS["ShiftLeft"], False)]
    assert state.release() == [] and (state.clicks, state.presses) == (1, 2)


def test_the_wheel_adds_up_small_steps_and_is_limited():
    state = I.InputState()
    assert state.events({"type": "wheel", "y": 0.6}, SCREEN) == []
    assert state.events({"type": "wheel", "y": 0.6}, SCREEN) == [("wheel", "y", 1)]
    assert state.events({"type": "wheel", "x": -1e9, "y": 0}, SCREEN) == [("wheel", "x", -I.WHEEL_LIMIT)]


def test_text_lets_go_of_keys_first_and_drops_control_characters():
    state = I.InputState()
    state.events(key("ControlLeft"), SCREEN)
    assert state.events({"type": "text", "text": "é😀\r\n\x07"}, SCREEN) == [
        ("key", *I.KEYS["ControlLeft"], False), ("text", "é😀\n")]


# -------------------------------------------------------------------------------------------------------- the thread

def test_a_silent_viewer_lets_go():
    now, backend = [0.0], FakeBackend()
    thread = I.InputThread(backend, clock=lambda: now[0])
    thread.put(key(), SCREEN)
    until(lambda: backend.played == [("key", *A, True)])
    now[0] = I.QUIET_SECONDS + 0.1
    until(lambda: backend.played[-1] == ("key", *A, False))
    thread.close()
    assert backend.closed and len(backend.played) == 2


@pytest.mark.parametrize("why", ["person", "prompt"])
def test_someone_at_the_device_or_an_ai_request_stops_remote_input(why):
    backend, asking = FakeBackend(), []
    thread = I.InputThread(backend, refused=lambda: bool(asking))
    thread.put(key(), SCREEN)
    until(lambda: backend.played)
    if why == "person":
        backend.person = True
    else:
        asking.append(1)
    until(lambda: backend.played[-1] == ("key", *A, False))  # without another message
    before = len(backend.played)
    for message in (MOVE, down(), key("KeyB"), {"type": "text", "text": "yes"}, {"type": "wheel", "y": 120},
                    {"type": "by", "x": 9, "y": 9}, {"type": "button", "button": 0, "down": True, "here": True}):
        thread.put(message, SCREEN)
    time.sleep(0.4)
    assert thread.yielding and len(backend.played) == before
    backend.person = False
    asking.clear()
    if why == "person":  # not at once: they may only have paused
        thread.put(MOVE, SCREEN)
        time.sleep(0.2)
        assert len(backend.played) == before
        time.sleep(I.YIELD_SECONDS)
    thread.put(MOVE, SCREEN)
    until(lambda: backend.played[-1] == ("move", 960, 540))
    thread.close()


def test_every_step_of_a_locked_mouse_is_played():
    backend, release = FakeBackend(), threading.Event()
    slow = backend.play
    backend.play = lambda found: (release.wait(5), slow(found))
    thread = I.InputThread(backend)
    for _ in range(50):  # more waiting than are played: moves to a place replace each other, steps must not
        thread.put({"type": "by", "x": 3, "y": -2}, SCREEN)
    release.set()
    until(lambda: len(backend.played) == 50)
    thread.close()
    assert backend.played == [("by", 3, -2)] * 50


@pytest.mark.parametrize("at", [(-5, 500, "default"), (1920, 500, "default"), None])
def test_a_locked_mouse_presses_nothing_on_a_monitor_nobody_is_shown(at):
    backend, here = FakeBackend(), {"type": "button", "button": 0, "down": True, "here": True}
    thread, backend.at = I.InputThread(backend), at
    thread.put(here, SCREEN)
    thread.put(MOVE, SCREEN)
    until(lambda: backend.played)
    assert backend.played == [("move", 960, 540)]
    backend.at = (5, 5, "none")
    thread.put(here, SCREEN)
    until(lambda: backend.played[-1] == ("button", "left", True))
    thread.close()


def test_remote_clicks_go_through_the_bar_until_someone_is_there():
    backend, order = FakeBackend(), []
    play = backend.play
    backend.play = lambda found: (order.append("play"), play(found))

    class Bar:
        def let_through(self):
            order.append("through")

        def solid(self):
            order.append("solid")

    thread = I.InputThread(backend, bar=Bar())
    thread.put(down(), SCREEN)
    thread.put(key(), SCREEN)  # keys don't go where the pointer is
    until(lambda: len(order) == 3)
    assert order == ["through", "play", "play"]
    thread.put({"type": "by", "x": 3, "y": -2}, SCREEN)  # a locked mouse
    until(lambda: len(order) == 5)
    assert order[3:] == ["through", "play"]
    backend.person = True
    thread.put(MOVE, SCREEN)
    until(lambda: "solid" in order)
    assert "through" not in order[5:]
    thread.close()


def test_a_bar_that_fails_does_not_stop_the_input():
    backend = FakeBackend()
    thread = I.InputThread(backend, bar=object())
    thread.put(down(), SCREEN)
    until(lambda: backend.played)
    thread.close()


def test_a_failing_check_counts_as_someone_there():
    backend = FakeBackend()
    backend.someone_else = lambda: 1 / 0
    thread = I.InputThread(backend)
    thread.put(down(), SCREEN)
    until(lambda: thread.yielding)
    thread.close()
    assert backend.played == []


# -------------------------------------------------------------------------------------------------------- end to end

def controlled(s):
    backend = FakeBackend()
    s.service._input_backend = lambda: backend
    return backend


def test_the_owner_controls_the_device(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, mode="control") as s:
            backend, token = controlled(s), await signed_in(s)
            assert "<h5>Control " in (await s.http.get(f"/devices/desktop?device={DEVICE}")).text
            ws, welcome, _ = await start(s, token)
            assert welcome["control"] is True
            prompt = s.ui.prompts[0]
            assert prompt.allow_label == "Allow control" and "control your computer" in prompt.heading
            assert "use your mouse and keyboard" in " ".join(prompt.paragraphs)
            await wait_for(lambda: s.ui.banners)
            assert s.ui.banners[0].title == R.CONTROL_BANNER_TITLE and "controlling" in s.ui.text()
            assert s.ui.banners[0].told == []
            await frames(ws, 3)
            for message in (down(), {**down(), "down": False}, key(), key("ShiftLeft")):
                await ws.send(json.dumps(message))
            await wait_for(lambda: len(backend.played) == 5)
            assert set(s.ui.banners[0].told) == {"let_through"}  # the viewer doesn't see the bar, so can't press it
            left, top, width, height = s.service._bounds()
            assert backend.played[:3] == [("move", left + width // 2, top + height // 2), ("button", "left", True),
                                          ("button", "left", False)]
            ws.transport.abort()  # in the middle of a key press
            await wait_for(lambda: backend.played[-1] == ("key", *A, False))
            assert ("key", *I.KEYS["ShiftLeft"], False) in backend.played
            s.ui.stop("stop_button")
            await wait_for(lambda: s.service._session is None)
            assert backend.closed and s.service._input is None
            ended = [e for e in events(s.agent_audit) if e["event"] == "remote_desktop_ended"][0]
            assert (ended["clicks"], ended["keys"]) == (1, 2)
            for log in (s.agent_audit, s.gw.audit_path):
                assert "KeyA" not in log.read_text()

    run(scenario())


def test_the_viewer_hears_the_pointer_and_why_input_is_held_back(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, mode="control") as s:
            backend = controlled(s)
            backend.admin = True
            ws, _, _ = await start(s)
            heard = {}
            while not {"pointer", "stats", "capture"} <= set(heard):
                raw = await asyncio.wait_for(ws.recv(), 10)
                if isinstance(raw, str):
                    heard[json.loads(raw)["type"]] = json.loads(raw)
            assert heard["stats"]["input"] == "administrator" and heard["pointer"]["shape"] == "default"
            assert heard["capture"]["monitors"] == 1
            await ws.send(json.dumps({"type": "bye"}))
            assert await close_reason(ws) == (4000, "disconnected")

    run(scenario())


def test_a_device_that_only_allows_viewing_drops_all_input(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            backend = controlled(s)
            ws, welcome, _ = await start(s)
            assert welcome["control"] is False and s.ui.prompts[0].allow_label == "Allow viewing"
            await frames(ws, 1)
            for message in (MOVE, down(), key(), {"type": "text", "text": "x"}, {"type": "by", "x": 9, "y": 9}):
                await ws.send(json.dumps(message))
            await frames(ws, 5)
            assert backend.played == [] and s.service._input is None

    run(scenario())


def test_only_a_monitor_that_exists_can_be_chosen(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await frames(ws, 1)
            told = []
            tell = s.service._worker.tell
            s.service._worker.tell = lambda text: (told.append(text), tell(text))
            s.service.capture = {**s.service.capture, "monitors": [list(SCREEN), list(LEFT)]}
            for wanted in (2, -1, True, "1", 1):
                await ws.send(json.dumps({"type": "monitor", "t": wanted}))
            await wait_for(lambda: "m 1" in told)
            assert [t for t in told if t[0] == "m"] == ["m 1"]

    run(scenario())


def test_switching_monitors_restarts_capture_and_an_unplugged_one_falls_back(monkeypatch):
    pytest.importorskip("av")
    from av import VideoFrame

    opened, wrote, commands = [], [], W.Commands(4000)

    def pictures(source, fps, monitor=0, pointer=True):
        opened.append((monitor, pointer))
        if monitor == 1 and opened.count((1, False)) > 1:
            raise OSError("unplugged")
        while True:
            time.sleep(0.01)
            yield VideoFrame(320 + 160 * monitor, 240, "yuv420p")

    monkeypatch.setattr(W, "frames", pictures)
    monkeypatch.setattr(W, "_physical_pixels", lambda source: contextlib.nullcontext())
    monkeypatch.setattr(W, "monitors", lambda source: [[0, 0, 320, 240], [-480, 0, 480, 240]])

    def write(kind, taken, data):
        if kind != W.STATUS:
            return
        wrote.append(json.loads(data))
        shown = [w.get("monitor") for w in wrote if w["capturing"]]
        if shown == [0]:
            commands.feed("m 1")
        elif shown == [0, 1]:
            commands.feed("m 0")
        elif shown == [0, 1, 0]:
            commands.feed("m 1")  # fails this time
        else:
            commands.close()

    commands.feed("r 500")
    W.run("screen", 30, commands, write, pointer=False)
    good = [(w["monitor"], w["width"]) for w in wrote if w["capturing"]]
    assert good[:3] == [(0, 320), (1, 480), (0, 320)] and wrote[3]["capturing"] is False
    assert opened[0] == (0, False) and commands.monitor == 0


# ------------------------------------------------------------------------------------------------- a Windows that fails

class User32:
    """``SendInput`` that takes only the next ``takes`` events, then says so, and remembers what is down."""

    def __init__(self, takes):
        self.takes, self.down, self.calls = takes, set(), []

    def SendInput(self, count, array, size):  # noqa: N802
        taken = min(count, self.takes.pop(0)) if self.takes else count
        self.calls.append((count, taken))
        for item in array[:taken]:
            key = item.body.ki.wScan, item.body.ki.dwFlags & ~0x0002
            (self.down.discard if item.body.ki.dwFlags & 0x0002 else self.down.add)(key)
        return taken


@pytest.fixture
def native(monkeypatch):
    import ctypes

    monkeypatch.setattr("contextbridge.computer.desktop.per_monitor_dpi", lambda: contextlib.nullcontext())

    def make(*takes):
        backend = I.WindowsBackend.__new__(I.WindowsBackend)
        backend._c, backend._u, backend._owed, backend._listener = ctypes, User32(list(takes)), [], 0
        backend._MOUSE, backend._KEY, backend._INPUT = I._input_types()
        return backend
    return make


@pytest.mark.parametrize("text", ["\n", "\t", "a", "ab\n", "\U0001f642"])
def test_typing_that_stops_half_way_leaves_no_key_down(native, text):
    whole = native()
    whole.play([("text", text)])
    total = whole._u.calls[0][0]
    assert not whole._u.down
    for takes in range(total):
        backend = native(takes)
        with pytest.raises(OSError, match=f"only {takes} of {total}"):
            backend.play([("text", text)])
        assert not backend._u.down and backend.let_go()
        assert len(backend._u.calls) == 1 + takes % 2  # a release only for a press that was taken


def test_nothing_more_is_typed_after_a_failure(native):
    backend = native(64, 3)
    with pytest.raises(OSError, match="only 67 of 200"):
        backend.play([("text", "x" * 100)])
    assert backend._u.calls == [(64, 64), (64, 3), (1, 1)] and not backend._u.down


def test_a_typed_key_that_stays_stuck_is_known_and_tried_again(native):
    backend = native(1, 0, 0)  # Enter goes down; its release fails, at once and when asked again
    with pytest.raises(OSError):
        backend.play([("text", "\n")])
    assert backend._u.down and not backend.let_go()
    backend.play([])  # the next time anything is played
    assert not backend._u.down and backend.let_go()
    backend = native(1, 0)
    with pytest.raises(OSError):
        backend.play([("text", "\n")])
    backend.close()
    assert not backend._u.down


def test_a_program_that_runs_as_administrator_is_known_also_to_an_agent_that_does(native):
    backend = native()
    import ctypes.wintypes as w

    backend._w, backend._own = w, True
    backend._u.GetWindowThreadProcessId = lambda window, pid: window != 5
    backend._elevated = lambda pid: True
    assert backend.elevated(1) and backend.elevated(5)
    backend._elevated = lambda pid: False
    assert not backend.elevated(1) and backend.elevated(5)  # whose program can't be told


# ------------------------------------------------------------------------------------------------------ real Windows

@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_windows_plays_input_and_does_not_take_it_for_a_person():
    import ctypes
    from ctypes import wintypes

    from contextbridge.computer.desktop import per_monitor_dpi

    user = ctypes.WinDLL("user32", use_last_error=True)
    point = wintypes.POINT()
    backend = I.WindowsBackend()
    try:
        with per_monitor_dpi():
            width, height = user.GetSystemMetrics(0), user.GetSystemMetrics(1)
            if not user.GetCursorPos(ctypes.byref(point)):
                pytest.skip("this session has no input desktop")
            for x, y in ((0, 0), (width - 1, height - 1), (width // 2, height // 2), (101, 77)):
                backend.play([("move", x, y)])
                user.GetCursorPos(ctypes.byref(point))
                assert (point.x, point.y) == (x, y)
        assert backend.pointer()[:2] == (101, 77)
        backend.play([("by", 0, 40)])  # how far depends on the mouse speed this computer is set to
        user.GetCursorPos(ctypes.byref(point))
        assert point.x == 101 and point.y > 77
        if front := backend.window_in_front():
            assert I.window_in_front() == front and set(backend.windows_with_focus()) <= {front}
            assert isinstance(backend.windows_holding_mouse(), list) and isinstance(backend.window_with_menu(), int)
        shift = I.KEYS["ShiftLeft"]
        backend.play([("key", *shift, True)])
        assert user.GetAsyncKeyState(0xA0) & 0x8000
        backend.play([("key", *shift, False)])
        assert not user.GetAsyncKeyState(0xA0) & 0x8000
        time.sleep(0.2)
        assert backend.hears_person and not backend.someone_else()
        assert isinstance(backend.blocked(), bool)
    finally:
        backend.close()


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_windows_lists_monitors_in_physical_pixels():
    found = W.monitors("screen")
    assert all(len(m) == 4 and m[2] > 0 and m[3] > 0 for m in found)


def test_the_pattern_worker_reports_where_its_picture_is():
    assert pattern()[3] == "pattern" and W.monitors("pattern") == [list(SCREEN)]
