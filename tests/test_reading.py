"""Milestone 2.3b: on-screen text and controls (docs/phase-2-desktop-design.md)."""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import anyio
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import capture, reading, reading_windows
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import HostScopeDenied, host_authorize, needs_explicit_authorization, required_scopes
from contextbridge.computer.capture import FILL, CaptureError, Captures, Rect
from contextbridge.computer.dispatch import SCREEN_TOOLS, Engine, available_tools
from contextbridge.computer.reading import (
    MAX_DEPTH,
    MAX_ELEMENT_NAME,
    MAX_ELEMENTS,
    MAX_VISITED,
    Line,
    Node,
    read_elements,
    read_text,
    walk,
)
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_DESKTOP_APP_CAPTURE,
    SCOPE_DESKTOP_CONSENT_REQUEST,
)
from contextbridge.computer.server import create_computer_server
from test_capture import CHOOSER, EXCEL, NOTEPAD, _allow, desktop_policy, screen, started, win  # noqa: F401 -- fixture

READING = ("read_screen_text", "get_ui_elements")


@pytest.fixture(autouse=True)
def windows_with_the_packages(monkeypatch):
    monkeypatch.setattr(capture, "writable_location", lambda path: None)
    monkeypatch.setattr(capture, "capture_supported", lambda: True)
    monkeypatch.setattr(reading, "ocr_installed", lambda: True)
    monkeypatch.setattr(reading, "ui_automation_installed", lambda: True)


# ------------------------------------------------------------------------------------------------------- text

def test_hidden_parts_are_filled_before_recognition(started):
    seen = []

    def recognize(image):
        seen.append(image)
        return "en-US", [Line("Total 12", Rect(5, 6, 45, 16))]

    windows = [win(2, (50, 20, 80, 60), exe=NOTEPAD, title="secret"), win(1, (0, 0, 100, 100))]
    result = read_text(screen(windows), CHOOSER, recognize, max_chars=1000, captures=Captures())
    image = seen[0]
    assert image.size == (200, 100)
    assert image.getpixel((60, 30)) == FILL and image.getpixel((150, 50)) == FILL  # covered; the desktop
    assert image.getpixel((10, 10)) != FILL
    assert result["lines"] == [{"text": "Total 12", "x": 5, "y": 6, "width": 40, "height": 10}]
    assert result["language"] == "en-US" and result["truncated"] is False
    assert result["windows"] == [{"id": "1", "application": EXCEL}]


def test_text_positions_are_relative_to_the_origin(started):
    captures = Captures()
    result = read_text(screen([win(1, (30, 20, 100, 90))]), CHOOSER, lambda image: ("en", []), max_chars=1000,
                       window="1", captures=captures)
    assert result["origin"] == {"x": 30, "y": 20} and result["scale"] == 1.0
    assert captures.get(result["capture_id"]).window == 1


def test_text_is_bounded(started):
    lines = [Line("a" * 40, Rect(0, 0, 1, 1))] * 5
    result = read_text(screen([win(1, (0, 0, 100, 100))]), CHOOSER, lambda image: ("en", lines), max_chars=100,
                       captures=Captures())
    assert len(result["lines"]) == 2 and result["truncated"] is True


def test_nothing_is_recognized_when_nothing_may_be_shown(started):
    def recognize(image):
        raise AssertionError("must not run")

    for windows, usable in (([win(1, (0, 0, 100, 100), exe=NOTEPAD)], True), ([win(1, (0, 0, 100, 100))], False)):
        with pytest.raises(CaptureError):
            read_text(screen(windows, usable=usable), CHOOSER, recognize, max_chars=1000, captures=Captures())


# --------------------------------------------------------------------------------------------------- elements

class FakeTree:
    """``shape`` maps a node's name to its children."""

    def __init__(self, root, shape=None):
        self._root, self.shape, self.incomplete, self.asked = root, shape or {}, False, []

    def root(self, window):
        return self._root

    def children(self, node):
        self.asked.append(node.name)
        return iter(self.shape.get(node.name, ()))


def node(name, rect=(0, 0, 100, 100), pid=7, **kw):
    return Node("button", name, Rect(*rect), pid, **kw)


def names(walked):
    return [n.name for n, _ in walked.nodes]


def run_walk(tree, visible=(Rect(0, 0, 100, 100),), **kw):
    kw = {"may_read": lambda pid: pid == 7, "top_level": lambda handle: 1, "max_chars": 10_000, **kw}
    return walk(tree, 1, visible, **kw)


def test_only_controls_in_a_visible_part_are_listed():
    tree = FakeTree(node("root"), {
        "root": [node("shown", (10, 10, 20, 20)), node("covered", (60, 60, 70, 70)), node("edge", (40, 40, 60, 60)),
                 node("scrolled", (10, 500, 20, 510)), node("flagged", (10, 10, 20, 20), offscreen=True)],
        "covered": [node("inside covered", (61, 61, 62, 62))],
    })
    walked = run_walk(tree, visible=(Rect(0, 0, 50, 50),))
    assert names(walked) == ["root", "shown", "edge"]
    assert "covered" not in tree.asked and "scrolled" not in tree.asked


def test_an_empty_group_does_not_hide_its_children():
    tree = FakeTree(node("root"), {"root": [node("group", (0, 0, 0, 0))], "group": [node("child", (1, 1, 5, 5))]})
    walked = run_walk(tree)
    assert names(walked) == ["root", "child"] and walked.nodes[1][1] == 0  # its parent is the closest listed one


def test_other_programs_are_left_out_with_everything_in_them():
    tree = FakeTree(node("root"), {"root": [node("plug-in", pid=8), node("own")], "plug-in": [node("own inside")]})
    walked = run_walk(tree)
    assert names(walked) == ["root", "own"] and walked.other_programs == 1


def test_a_dialog_the_window_owns_is_a_window_of_its_own():
    # It may be sensitive, and its own id lets it be checked.
    tree = FakeTree(node("root", window=1), {"root": [node("Online Banking", window=50), node("child control", window=60)]})
    assert names(run_walk(tree, top_level=lambda h: 50 if h == 50 else 1)) == ["root", "child control"]


def test_the_list_is_bounded():
    wide = FakeTree(node("root"), {"root": [node(f"n{i}") for i in range(MAX_ELEMENTS + 5)]})
    walked = run_walk(wide)
    assert len(walked.nodes) == MAX_ELEMENTS and walked.truncated

    hidden = FakeTree(node("root"), {"root": (node(f"n{i}", (0, 900, 1, 901)) for i in range(10**9))})
    assert run_walk(hidden).truncated  # stops after MAX_VISITED, not a thousand million

    class Endless(FakeTree):
        def children(self, n):
            return iter([node("deeper")])

    walked = run_walk(Endless(node("root")))
    assert len(walked.nodes) == MAX_DEPTH and walked.truncated
    assert MAX_VISITED > MAX_ELEMENTS

    chatty = FakeTree(node("root"), {"root": [node("x" * 900), node("y" * 60)]})
    walked = run_walk(chatty, max_chars=250)
    assert len(walked.nodes[1][0].name) == MAX_ELEMENT_NAME and walked.truncated


def test_reading_stops_at_the_deadline_and_when_access_ends():
    ticks = iter(range(0, 10_000, 3))
    tree = FakeTree(node("root"), {"root": [node(f"n{i}") for i in range(100)]})
    assert run_walk(tree, clock=lambda: next(ticks)).truncated

    def ended():
        raise CaptureError("consent_required")

    with pytest.raises(CaptureError, match="consent_required"):
        run_walk(FakeTree(node("root")), check=ended)


def test_a_tree_that_stopped_answering_is_marked_incomplete():
    tree = FakeTree(node("root"))
    tree.incomplete = True
    assert run_walk(tree).truncated


def elements_of(windows, tree, *, window="1", captures=None, later=None, programs=None):
    from dataclasses import replace

    real = replace(screen(windows, later=later), program=lambda pid: (programs or {7: EXCEL}).get(pid),
                   top_level=lambda h: 1)
    return read_elements(real, CHOOSER, lambda fn: fn(tree), window=window, max_chars=10_000,
                         captures=captures or Captures())


def test_elements_result(started):
    captures = Captures()
    tree = FakeTree(node("Book1", (20, 10, 120, 90)), {"Book1": [
        Node("check_box", "Bold", Rect(30, 20, 50, 40), 7, states={"checked": True}, runtime_id=(42, 5)),
        Node("list", "Long", Rect(30, 50, 60, 500), 7)]})
    result = elements_of([win(1, (20, 10, 120, 90))], tree, captures=captures)
    root, bold, long = result["elements"]
    assert bold == {"id": bold["id"], "parent": root["id"], "role": "check_box", "name": "Bold", "x": 10, "y": 10,
                    "width": 20, "height": 20, "checked": True}
    assert "parent" not in root and long["height"] == 40  # cut to the window
    assert result["origin"] == {"x": 20, "y": 10} and result["window"] == {"id": "1", "application": EXCEL}
    record = captures.get(result["capture_id"])
    assert record.elements[bold["id"]] == (42, 5) and record.window == 1


def test_elements_only_of_a_chosen_visible_window(started):
    tree = FakeTree(node("root"))
    for windows, message in (
        ([win(1, (0, 0, 100, 100), exe=NOTEPAD)], "does not belong to a chosen application"),
        ([win(1, (0, 0, 100, 100), title="ContextBridge approval")], "sensitive window"),
        ([win(2, (0, 0, 200, 100), exe=NOTEPAD), win(1, (0, 0, 100, 100))], "no part of window 1 is visible"),
        ([win(2, (0, 0, 100, 100))], "not open"),
    ):
        with pytest.raises(CaptureError, match=message):
            elements_of(windows, tree)
    assert tree.asked == []


def test_another_chosen_window_on_top_hides_too(started):
    # It is chosen as well, but what is under it can't be seen.
    tree = FakeTree(node("root"), {"root": [node("under", (60, 10, 70, 20)), node("beside", (10, 10, 20, 20))]})
    result = elements_of([win(2, (50, 0, 100, 100)), win(1, (0, 0, 100, 100))], tree)
    assert [e["name"] for e in result["elements"]] == ["root", "beside"]


def test_a_sensitive_program_inside_a_window_is_left_out(started):
    tree = FakeTree(node("root"), {"root": [node("prompt", pid=9), node("unknown", pid=10)]})
    result = elements_of([win(1, (0, 0, 100, 100))], tree,
                         programs={7: EXCEL, 9: r"C:\Windows\System32\CredentialUIBroker.exe"})
    assert [e["name"] for e in result["elements"]] == ["root"] and result["other_programs_hidden"] == 2


def test_a_window_that_changed_is_read_again(started):
    states = [[win(1, (0, 0, 100, 100))], [win(1, (5, 0, 105, 100))]]
    calls = []

    class Counting(FakeTree):
        def root(self, window):
            calls.append(window)
            return super().root(window)

    from dataclasses import replace

    real = replace(screen(states[0]), program=lambda pid: EXCEL, top_level=lambda h: 1,
                   windows=lambda: states[min(len(calls), 1)])
    result = read_elements(real, CHOOSER, lambda fn: fn(Counting(node("root"))), window="1", max_chars=10_000,
                           captures=Captures())
    assert len(calls) == 2 and result["origin"]["x"] == 5

    moving = iter(range(100))
    real = replace(real, windows=lambda: [win(1, (next(moving), 0, 150, 100))])
    with pytest.raises(CaptureError, match="kept changing"):
        read_elements(real, CHOOSER, lambda fn: fn(FakeTree(node("root"))), window="1", max_chars=10_000,
                      captures=Captures())


def test_states_say_only_what_is_unusual():
    quiet = {"enabled": True, "focused": False, "password": False, "toggled": object(), "selected": None, "expanded": 3}
    assert reading_windows.states(**quiet) == {}
    assert reading_windows.states(**{**quiet, "enabled": False, "password": True, "toggled": 0, "selected": True,
                                     "expanded": 1}) == {
        "enabled": False, "password": True, "checked": False, "selected": True, "expanded": True}
    assert reading_windows.states(**{**quiet, "toggled": 2}) == {}


def test_boxes_are_turned_back_by_the_detected_tilt():
    straighten = reading_windows.straighten
    assert straighten(80, 60, 360, 100, 0.0, (1400, 240), 2.0) == Rect(40, 30, 180, 50)
    # Measured on Windows 11: text drawn around (1569, 1010) of a 1920x1080 picture came back around (1549, 1034).
    box = straighten(1480, 1025, 1619, 1044, -2.4, (1920, 1080), 1.0)
    assert abs((box.left + box.right) / 2 - 1569) <= 3 and abs((box.top + box.bottom) / 2 - 1010) <= 3
    assert straighten(-5, -5, 20, 10, 0.0, (100, 50), 1.0) == Rect(0, 0, 20, 10)


def test_every_try_shares_one_deadline(started):
    from dataclasses import replace

    moving, deadlines = iter(range(100)), []
    real = replace(screen([]), program=lambda pid: EXCEL, windows=lambda: [win(1, (next(moving), 0, 150, 100))])

    class Clocked(FakeTree):
        def root(self, window):
            deadlines.append(time.monotonic())
            time.sleep(0.05)
            return super().root(window)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(reading, "WALK_SECONDS", 0.01)
        with pytest.raises(CaptureError, match="kept changing"):
            read_elements(real, CHOOSER, lambda fn: fn(Clocked(node("root"), {"root": [node("late")]})), window="1",
                          max_chars=10_000, captures=Captures())
    assert len(deadlines) == 3 and deadlines[-1] - deadlines[0] < 1


def test_role_names():
    assert [reading_windows.role_name(t) for t in (50000, 50004, 50030, 50040, 50041, 0)] == [
        "button", "edit", "document", "app_bar", "custom", "custom"]


# ------------------------------------------------------------------------------------------ policy and scopes

@pytest.mark.parametrize("tool", READING)
def test_reading_needs_the_capture_scope(tool):
    assert required_scopes(tool) == (SCOPE_DESKTOP_APP_CAPTURE,)
    assert needs_explicit_authorization(tool)
    with pytest.raises(HostScopeDenied):
        host_authorize(tool, {"window": "1"}, ceiling=ALL_SCOPES, authorized=LEGACY_SCOPES)


def test_tools_are_offered_only_with_their_packages(monkeypatch):
    on = desktop_policy(capture="application", applications=[{"path": EXCEL}])
    assert SCREEN_TOOLS <= available_tools(on)
    assert not SCREEN_TOOLS & available_tools(desktop_policy(observe=True))
    monkeypatch.setattr(reading, "ocr_installed", lambda: False)
    assert SCREEN_TOOLS & available_tools(on) == {"capture_screen", "get_ui_elements"}
    monkeypatch.setattr(reading, "ui_automation_installed", lambda: False)
    assert SCREEN_TOOLS & available_tools(on) == {"capture_screen"}


def test_missing_packages_are_named(monkeypatch):
    monkeypatch.setattr(reading, "ocr_installed", lambda: False)
    monkeypatch.setattr(reading, "ui_automation_installed", lambda: False)
    with pytest.raises(CaptureError, match=r"contextbridge\[desktop\]"):
        reading.read_screen_text(CHOOSER, max_chars=1000)
    with pytest.raises(CaptureError, match=r"contextbridge\[desktop\]"):
        reading.get_ui_elements(CHOOSER, window="1", max_chars=1000)


def test_max_text_chars_loads():
    assert desktop_policy().desktop.max_text_chars == 20_000
    assert desktop_policy(max_text_chars=5000).desktop.max_text_chars == 5000


def test_desktop_session_says_which_backends_are_in_use(tmp_path, monkeypatch):
    from contextbridge.computer import desktop

    monkeypatch.setattr(desktop, "get_desktop_session", lambda **_: {
        "platform": "windows", "backends": {n: {"enabled": False} for n in ("capture", "ocr", "accessibility")}})
    monkeypatch.setattr(reading, "ocr_installed", lambda: False)
    engine = Engine(desktop_policy(observe=True, capture="application", applications=[{"path": EXCEL}]),
                    transfer_dir=tmp_path / "t")
    backends = engine.execute("get_desktop_session", {})["backends"]
    assert (backends["capture"]["enabled"], backends["ocr"]["enabled"], backends["accessibility"]["enabled"]) == (
        True, False, True)


class PersonUI:
    """The person at the computer clicks Allow; ``stop`` is their Stop button."""

    stop = None

    def session(self):
        return {"usable": True, "interactive": True, "state": "active", "session_id": 1, "user": "ann"}

    def hotkey_available(self):
        return True

    def ask(self, prompt, timeout, cancelled):
        return "allow"

    def show_banner(self, text, on_stop):
        PersonUI.stop = staticmethod(on_stop)
        return type("Banner", (), {"close": lambda self: None})()


def test_reading_needs_consent_and_is_audited_without_its_contents(tmp_path, monkeypatch):
    monkeypatch.setattr("contextbridge.computer.consent_windows.WindowsConsentUI", PersonUI)
    calls = []

    def text(chooser, *, max_chars, monitor=None, window=None):
        calls.append(("text", max_chars, monitor, window))
        return {"capture_id": "cap_1", "lines": [{"text": "Salary 90,000"}], "truncated": False}

    def elements(chooser, *, window, max_chars, check):
        calls.append(("elements", max_chars, window))
        check()
        if window == "2":
            PersonUI.stop("stop_button")  # pressed while the window is being read
        return {"capture_id": "cap_2", "elements": [{"name": "Salary field"}], "truncated": False}

    monkeypatch.setattr(reading, "read_screen_text", text)
    monkeypatch.setattr(reading, "get_ui_elements", elements)
    policy = desktop_policy(capture="application", applications=[{"path": EXCEL}], max_text_chars=5000)
    log = tmp_path / "audit.jsonl"
    server = create_computer_server(policy, audit=ComputerAuditLog(log, echo=False),
                                    authorize=_allow(SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST))

    async def run():
        async with Client(server) as client:
            assert set(READING) <= {t.name for t in await client.list_tools()}
            for tool, args in (("read_screen_text", {}), ("get_ui_elements", {"window": "1"})):
                with pytest.raises(ToolError, match="consent_required"):
                    await client.call_tool(tool, args)
            assert calls == []
            await client.call_tool("request_desktop_access", {"reason": "Test"})
            got = await client.call_tool("read_screen_text", {"monitor": 0})
            assert got.structured_content["lines"][0]["text"] == "Salary 90,000"
            got = await client.call_tool("get_ui_elements", {"window": "1"})
            assert got.structured_content["elements"][0]["name"] == "Salary field"
            with pytest.raises(ToolError, match="consent_required"):
                await client.call_tool("get_ui_elements", {"window": "2"})

    anyio.run(run)
    assert calls == [("text", 5000, 0, None), ("elements", 5000, "1"), ("elements", 5000, "2")]
    assert "Salary" not in Path(log).read_text(encoding="utf-8")


def test_the_audit_counts_and_never_quotes(tmp_path):
    from contextbridge.computer.audit import CallAudit, bind_call, unbind_call

    log = tmp_path / "audit.jsonl"
    call = CallAudit(ComputerAuditLog(log, echo=False), "r1", "read_screen_text", "c")
    token = bind_call(call)
    try:
        read_text(screen([win(1, (0, 0, 100, 100))]), CHOOSER,
                  lambda image: ("en", [Line("Salary", Rect(0, 0, 9, 9))]), max_chars=1000, captures=Captures())
        elements_of([win(1, (0, 0, 100, 100))], FakeTree(node("Salary field")))
    finally:
        unbind_call(token)
    entries = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert entries[0]["lines"] == 1 and entries[0]["characters"] == 6
    assert "Salary" not in log.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------- real Windows

@pytest.fixture
def real_packages(monkeypatch):
    monkeypatch.undo()  # the real checks
    pytest.importorskip("comtypes")
    if not reading.ocr_installed():
        pytest.skip("the desktop extra is not installed")


@pytest.mark.skipif(os.name != "nt", reason="Windows text recognition")
def test_real_windows_recognizes_text(real_packages):
    from PIL import Image, ImageDraw, ImageFont

    # Windows misjudges the tilt of this picture; positions must be right all the same.
    image, font = Image.new("RGB", (1920, 1080), "white"), ImageFont.truetype("arial.ttf", 16)
    drawn = {f"Quarterly total 128{i}": at for i, at in enumerate([(900, 400), (1500, 1000), (300, 700)])}
    for text, at in drawn.items():
        ImageDraw.Draw(image).text(at, text, "black", font)
    try:
        language, lines = reading_windows.recognize(image)
    except CaptureError as exc:
        pytest.skip(str(exc))  # no recognition language on this machine
    found = {line.text: line.box for line in lines}
    assert language and set(found) == set(drawn)
    for text, at in drawn.items():
        left, top, right, bottom = ImageDraw.Draw(image).textbbox(at, text, font)
        box = found[text]
        assert abs((box.left + box.right) - (left + right)) <= 8 and abs((box.top + box.bottom) - (top + bottom)) <= 8


@pytest.mark.skipif(os.name != "nt", reason="Windows UI Automation")
def test_real_windows_reads_its_own_window(real_packages):
    # Shows a small window of its own for a moment, and reads only that one.
    import ctypes
    from ctypes import wintypes

    from contextbridge.computer.capture import Chooser, real_screen

    ready, done, handles = threading.Event(), threading.Event(), []

    def window():
        user32 = ctypes.WinDLL("user32")
        user32.CreateWindowExW.restype = ctypes.c_void_p
        user32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                           *[ctypes.c_int] * 4, *[ctypes.c_void_p] * 4]
        user32.DestroyWindow.argtypes = [ctypes.c_void_p]
        top = user32.CreateWindowExW(0x8, "#32770", "Reading test", 0x10CF0000, 100, 100, 400, 260, *[None] * 4)
        for kind, text, style, y in (("Button", "Save file", 0, 10), ("Button", "Tick me", 3, 50),
                                     ("Edit", "typed text", 0x800000, 90), ("Edit", "hidden word", 0x800020, 130),
                                     ("Button", "Scrolled away", 0, 900)):
            user32.CreateWindowExW(0, kind, text, 0x50000000 | style, 10, y, 200, 28, top, *[None] * 3)
        handles.append(top)
        ready.set()
        message = wintypes.MSG()
        while not done.is_set():
            while user32.PeekMessageW(ctypes.byref(message), None, 0, 0, 1):
                user32.TranslateMessage(ctypes.byref(message))
                user32.DispatchMessageW(ctypes.byref(message))
            time.sleep(0.01)
        user32.DestroyWindow(top)

    thread = threading.Thread(target=window)
    thread.start()
    try:
        assert ready.wait(10)
        time.sleep(0.5)
        with real_screen("test") as real:
            if not real.session().get("usable"):
                pytest.skip("no usable desktop")
            own = next(w.executable for w in real.windows() if w.handle == handles[0])
        chosen = Chooser(applications=frozenset({own.lower()}))
        result = reading.get_ui_elements(chosen, window=str(handles[0]), max_chars=5000)
        with pytest.raises(CaptureError, match="chosen application"):
            reading.get_ui_elements(CHOOSER, window=str(handles[0]), max_chars=5000)
        text = reading.read_screen_text(chosen, max_chars=5000, window=str(handles[0]))
    finally:
        done.set()
        thread.join(10)
    found = {e["name"]: e for e in result["elements"]}
    assert found["Save file"]["role"] == "button" and found["Tick me"]["checked"] is False
    assert "Scrolled away" not in found
    assert [e.get("password", False) for e in result["elements"] if e["role"] == "edit"] == [False, True]
    assert "typed text" not in json.dumps(result) and "hidden word" not in json.dumps(result)
    assert not result["truncated"]
    read = " ".join(line["text"] for line in text["lines"])
    assert "Save file" in read and "typed text" in read and "hidden word" not in read
