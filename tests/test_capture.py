"""Milestone 2.3: application-level screen capture (docs/phase-2-desktop-design.md)."""

from __future__ import annotations

import base64
import io
import json
import os
import re
from dataclasses import replace
from pathlib import Path

import anyio
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from PIL import Image

from contextbridge.computer import capture, consent, remote_desktop
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    needs_explicit_authorization,
    required_scopes,
)
from contextbridge.computer.capture import (
    FILL,
    CaptureError,
    Captures,
    Chooser,
    Rect,
    Screen,
    Window,
    compose,
    subtract,
    visible_chosen,
)
from contextbridge.computer.consent_windows import BANNER_TITLE
from contextbridge.computer.dispatch import Engine, available_tools, chooser
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_DESKTOP_APP_CAPTURE,
    SCOPE_DESKTOP_CONSENT_REQUEST,
    SCOPE_DESKTOP_OBSERVE,
)
from contextbridge.computer.server import (
    AuthorizationError,
    as_scopes,
    capture_result,
    create_computer_server,
    tool_scopes,
)
from contextbridge.oauth.provider import _page

REAL_WRITABLE_LOCATION = capture.writable_location
EXCEL = r"C:\Program Files\Office\EXCEL.EXE"


@pytest.fixture(autouse=True)
def installed_where_the_agent_cannot_write(monkeypatch):
    # These configs name programs that may not exist here, and CI runners are often administrators, who can
    # write to Program Files. Tests of the writability check itself put the real check back.
    monkeypatch.setattr(capture, "writable_location", lambda path: None)
NOTEPAD = r"C:\Windows\System32\notepad.exe"
SCREEN = Rect(0, 0, 200, 100)


def win(handle, rect, exe=EXCEL, title="Book1", frame=None, **kw):
    outer = Rect(*rect)
    return Window(handle, outer, Rect(*frame) if frame else outer, exe, title, **kw)


CHOOSER = Chooser(applications=frozenset({EXCEL.lower()}))


def area_of(rects):
    return sum(r.width * r.height for r in rects)


# ---------------------------------------------------------------------------------------------------- geometry

def test_subtract():
    r = Rect(0, 0, 10, 10)
    assert subtract(r, Rect(20, 20, 30, 30)) == [r]
    assert subtract(r, Rect(-5, -5, 15, 15)) == []
    parts = subtract(r, Rect(3, 3, 6, 6))
    assert len(parts) == 4 and area_of(parts) == 100 - 9
    assert all(p.intersect(Rect(3, 3, 6, 6)).empty for p in parts)
    assert area_of(subtract(r, Rect(5, -1, 11, 11))) == 50


def test_a_chosen_window_shows_its_frame_only():
    # The outer rectangle includes invisible resize borders, which show whatever is underneath.
    shown = visible_chosen([win(1, (10, 10, 110, 90), frame=(17, 10, 103, 83))], CHOOSER, SCREEN)
    assert shown == [Rect(17, 10, 103, 83)]


def test_other_windows_and_the_desktop_are_never_shown():
    windows = [win(1, (0, 0, 200, 100), exe=NOTEPAD)]
    assert visible_chosen(windows, CHOOSER, SCREEN) == []


def test_a_window_over_a_chosen_one_hides_that_part():
    # Acceptance criterion 17: a non-chosen window placed over a chosen one.
    windows = [win(2, (50, 20, 80, 60), exe=NOTEPAD), win(1, (0, 0, 200, 100))]
    shown = visible_chosen(windows, CHOOSER, SCREEN)
    assert area_of(shown) == 200 * 100 - 30 * 40
    assert all(r.intersect(Rect(50, 20, 80, 60)).empty for r in shown)


def test_a_chosen_window_over_another_window_is_shown():
    windows = [win(1, (50, 20, 80, 60)), win(2, (0, 0, 200, 100), exe=NOTEPAD)]
    assert visible_chosen(windows, CHOOSER, SCREEN) == [Rect(50, 20, 80, 60)]


def test_a_window_of_unknown_program_hides():
    windows = [win(2, (0, 0, 100, 100), exe=None), win(1, (0, 0, 200, 100))]
    assert visible_chosen(windows, CHOOSER, SCREEN) == [Rect(100, 0, 200, 100)]


def test_sensitive_windows_hide_even_when_chosen():
    titled = Chooser(applications=frozenset({EXCEL.lower()}), sensitive_titles=("online banking",))
    windows = [win(1, (0, 0, 100, 100), title="Online Banking - Excel"), win(2, (0, 0, 200, 100))]
    assert visible_chosen(windows, titled, SCREEN) == [Rect(100, 0, 200, 100)]
    prompt = win(3, (20, 20, 40, 40), exe=r"C:\Windows\System32\CredentialUIBroker.exe")
    assert area_of(visible_chosen([prompt, win(1, (0, 0, 200, 100))], CHOOSER, SCREEN)) == 200 * 100 - 400


def test_builtin_sensitive_list_covers_contextbridge_pages():
    pages = ["ContextBridge authorization - Google Chrome", "Endpoints · ContextBridge and 3 more pages - Work - Microsoft\u200b Edge",
             "mcp.contextbridge.app/consent?request=abc - Google Chrome", "contextbridge.example.com/devices — Mozilla Firefox",
             BANNER_TITLE, remote_desktop.BANNER_TITLE, remote_desktop.CONTROL_BANNER_TITLE]
    viewer = (Path(capture.__file__).parent / "static" / "viewer.html").read_text(encoding="utf-8")
    pages.append(re.search("<title>(.*)</title>", viewer)[1])
    pages.append(re.search("<title>(.*?)</title>", _page("x").body.decode())[1])
    pages += [found for module in (consent, remote_desktop)
              for found in re.findall('"(ContextBridge: [^"]+)"', Path(module.__file__).read_text(encoding="utf-8"))]
    assert len(pages) >= 12
    for title in pages:
        page = win(1, (0, 0, 200, 100), title=title)
        assert CHOOSER.sensitive(page) and not CHOOSER.chosen(page), title
    for title in ("ContextBridge auth - Google Chrome", "ContextBridge-Computer-Engine: README - Google Chrome", "Claude"):
        assert not CHOOSER.sensitive(win(1, (0, 0, 200, 100), title=title)), title
    assert CHOOSER.sensitive(win(2, (0, 0, 1, 1), exe=r"C:\Windows\System32\consent.exe"))
    assert CHOOSER.sensitive(win(3, (0, 0, 1, 1), exe=r"C:\Windows\System32\LogonUI.EXE"))


def test_cloaked_and_minimized_windows_are_not_drawn():
    windows = [win(2, (0, 0, 200, 100), exe=NOTEPAD, cloaked=True), win(3, (0, 0, 200, 100), exe=NOTEPAD, minimized=True),
               win(1, (0, 0, 200, 100))]
    assert visible_chosen(windows, CHOOSER, SCREEN) == [SCREEN]


def test_paths_compare_case_insensitively_on_windows_only():
    assert CHOOSER.chosen(win(1, (0, 0, 1, 1), exe=EXCEL.upper()))
    posix = Chooser(applications=frozenset({"/usr/bin/gimp"}), case_insensitive=False)
    assert posix.chosen(win(1, (0, 0, 1, 1), exe="/usr/bin/gimp"))
    assert not posix.chosen(win(1, (0, 0, 1, 1), exe="/usr/bin/GIMP"))


def test_shown_area_is_clipped_to_the_capture_area():
    shown = visible_chosen([win(1, (-50, -50, 300, 300))], CHOOSER, SCREEN)
    assert shown == [SCREEN]


# ------------------------------------------------------------------------------------------------ composition

def bgra(width, height, color=(10, 200, 30)):
    r, g, b = color
    return bytes([b, g, r, 255]) * (width * height)


def test_compose_fills_everything_not_shown():
    # Acceptance criterion 17, checked by pixel.
    image = compose(bgra(200, 100), SCREEN, [Rect(10, 10, 20, 20)])
    assert image.getpixel((15, 15)) == (10, 200, 30)
    assert image.getpixel((5, 5)) == FILL and image.getpixel((150, 50)) == FILL
    assert image.getpixel((20, 20)) == FILL  # right/bottom edges are exclusive


def test_compose_with_an_offset_area():
    area = Rect(-100, 50, 100, 150)  # a monitor left of and below the primary
    image = compose(bgra(200, 100), area, [Rect(-90, 60, -80, 70)])
    assert image.getpixel((15, 15)) == (10, 200, 30)
    assert image.getpixel((25, 25)) == FILL


def test_all_black_detection():
    black = compose(bytes(200 * 100 * 4), SCREEN, [Rect(0, 0, 50, 50)])
    assert capture.all_black(black, [Rect(0, 0, 50, 50)], SCREEN)
    colored = compose(bgra(200, 100), SCREEN, [Rect(0, 0, 50, 50)])
    assert not capture.all_black(colored, [Rect(0, 0, 50, 50)], SCREEN)


def test_encode_downscales_to_the_pixel_limit():
    image = Image.new("RGB", (400, 200), (1, 2, 3))
    data, mime, scale = capture.encode(image, max_pixels=20_000)
    out = Image.open(io.BytesIO(data))
    assert mime == "image/png" and out.size[0] * out.size[1] <= 20_000
    assert scale == pytest.approx(out.size[0] / 400)


def test_encode_falls_back_to_jpeg_then_gives_up():
    noisy = Image.frombytes("RGB", (300, 300), os.urandom(300 * 300 * 3))
    data, mime, _ = capture.encode(noisy, max_pixels=10**6, max_bytes=120_000)
    assert len(data) <= 120_000
    assert mime in ("image/jpeg", "image/png")
    with pytest.raises(CaptureError, match="does not fit"):
        capture.encode(noisy, max_pixels=10**6, max_bytes=10)


# -------------------------------------------------------------------------------------------------- capture ids

def test_capture_ids_expire_and_are_bounded():
    now = [0.0]
    store = Captures(ttl=30, limit=2, clock=lambda: now[0])
    a = store.add(SCREEN, 1.0, None, None)
    b = store.add(SCREEN, 1.0, None, None)
    assert a.capture_id != b.capture_id and a.capture_id.startswith("cap_")
    assert store.get(a.capture_id) is a
    c = store.add(SCREEN, 1.0, None, None)
    assert store.get(a.capture_id) is None and store.get(c.capture_id) is c
    now[0] = 31
    assert store.get(b.capture_id) is None
    assert store.get("cap_unknown") is None


# ------------------------------------------------------------------------------------------------- the capture

def screen(windows, *, usable=True, pixels=None, later=None, monitors=None):
    sequence = [windows] + (later or [])
    calls = {"windows": 0}

    def list_windows():
        index = min(calls["windows"], len(sequence) - 1)
        calls["windows"] += 1
        return sequence[index]

    return Screen(
        monitors=lambda: monitors or [SCREEN],
        windows=list_windows,
        pixels=lambda area: pixels(area) if pixels else bgra(area.width, area.height),
        session=lambda: {"usable": usable, **({} if usable else {"reason": "the session is locked"})},
    )


@pytest.fixture
def started(monkeypatch):
    fields = []
    monkeypatch.setattr(capture, "mark_started", lambda **kw: fields.append(kw))
    return fields


def test_capture_shows_only_chosen_windows(started):
    windows = [win(2, (100, 0, 200, 100), exe=NOTEPAD, title="secret notes"), win(1, (0, 0, 150, 100))]
    result = capture.capture(screen(windows), CHOOSER, max_pixels=10**6, captures=Captures())
    image = Image.open(io.BytesIO(base64.b64decode(result["image"]["data"]))).convert("RGB")
    assert image.size == (200, 100)
    assert image.getpixel((50, 50)) == (10, 200, 30)
    assert image.getpixel((120, 50)) == FILL  # Notepad on top of Excel
    assert result["windows"] == [{"id": "1", "application": EXCEL}]
    assert result["origin"] == {"x": 0, "y": 0} and result["scale"] == 1.0
    assert result["level"] == "application" and result["capture_id"].startswith("cap_")
    # The audit gets the target and the programs shown, never the image or another program's title.
    assert started == [{"level": "application", "capture_id": result["capture_id"], "target": "monitor 0",
                        "applications": [EXCEL], "sensitive_hidden": 0}]
    assert "secret notes" not in json.dumps(result)


def test_capture_refuses_when_locked_or_nothing_chosen(started):
    with pytest.raises(CaptureError, match="capture_unavailable: the session is locked"):
        capture.capture(screen([win(1, (0, 0, 200, 100))], usable=False), CHOOSER, max_pixels=10**6)
    with pytest.raises(CaptureError, match="desktop.applications is empty"):
        capture.capture(screen([]), Chooser(applications=frozenset()), max_pixels=10**6)
    with pytest.raises(CaptureError, match="no chosen application is visible"):
        capture.capture(screen([win(1, (0, 0, 200, 100), exe=NOTEPAD)]), CHOOSER, max_pixels=10**6)
    with pytest.raises(CaptureError, match="came back black"):
        capture.capture(screen([win(1, (0, 0, 200, 100))], pixels=lambda a: bytes(a.width * a.height * 4)),
                        CHOOSER, max_pixels=10**6)
    assert started == []


def test_capture_retries_while_windows_move_then_gives_up(started):
    moving = [[win(1, (0, 0, 100 + i, 100))] for i in range(10)]
    with pytest.raises(CaptureError, match="kept moving"):
        capture.capture(screen(moving[0], later=moving[1:]), CHOOSER, max_pixels=10**6)
    # Settles on the second try.
    settled = screen(moving[0], later=[moving[1], moving[1], moving[1]])
    assert capture.capture(settled, CHOOSER, max_pixels=10**6, captures=Captures())["windows"]


def test_a_window_that_appears_during_capture_forces_a_retry(started):
    chosen = win(1, (0, 0, 200, 100))
    popup = win(9, (10, 10, 50, 50), exe=NOTEPAD)
    # The pop-up appears between the first window list and the pixels; it is still there afterwards.
    result = capture.capture(screen([chosen], later=[[popup, chosen], [popup, chosen], [popup, chosen]]), CHOOSER,
                             max_pixels=10**6, captures=Captures())
    image = Image.open(io.BytesIO(base64.b64decode(result["image"]["data"]))).convert("RGB")
    assert image.getpixel((20, 20)) == FILL


def test_capture_of_one_window(started):
    windows = [win(1, (20, 10, 120, 90), frame=(25, 10, 115, 85)), win(2, (0, 0, 200, 100), exe=NOTEPAD)]
    result = capture.capture(screen(windows), CHOOSER, max_pixels=10**6, window="1", captures=Captures())
    assert (result["width"], result["height"]) == (90, 75)
    assert result["origin"] == {"x": 25, "y": 10}
    assert started[0]["target"] == "window 1" and started[0]["window_title"] == "Book1"


def test_capture_of_a_window_refuses_others(started):
    windows = [win(1, (0, 0, 50, 50)), win(2, (50, 0, 100, 50), exe=NOTEPAD),
               win(3, (0, 50, 50, 100), title="Online Banking"), win(4, (60, 60, 70, 70), minimized=True)]
    titled = Chooser(applications=frozenset({EXCEL.lower()}), sensitive_titles=("online banking",))
    with pytest.raises(CaptureError, match="does not belong to a chosen application"):
        capture.capture(screen(windows), titled, max_pixels=10**6, window="2")
    with pytest.raises(CaptureError, match="sensitive window"):
        capture.capture(screen(windows), titled, max_pixels=10**6, window="3")
    with pytest.raises(CaptureError, match="not open, or is minimized"):
        capture.capture(screen(windows), titled, max_pixels=10**6, window="4")
    with pytest.raises(CaptureError, match="not open"):
        capture.capture(screen(windows), titled, max_pixels=10**6, window="0x99")
    with pytest.raises(ValueError, match="not a window id"):
        capture.capture(screen(windows), titled, max_pixels=10**6, window="Excel")
    with pytest.raises(ValueError, match="not both"):
        capture.capture(screen(windows), titled, max_pixels=10**6, window="1", monitor=0)
    with pytest.raises(ValueError, match="monitor 3 does not exist"):
        capture.capture(screen(windows), titled, max_pixels=10**6, monitor=3)
    assert started == []


def test_capture_of_a_second_monitor(started):
    monitors = [SCREEN, Rect(200, 0, 400, 100)]
    windows = [win(1, (150, 0, 300, 100))]
    result = capture.capture(screen(windows, monitors=monitors), CHOOSER, max_pixels=10**6, monitor=1,
                             captures=Captures())
    assert result["origin"] == {"x": 200, "y": 0} and (result["width"], result["height"]) == (200, 100)


def test_capture_screen_is_windows_only(monkeypatch):
    monkeypatch.setattr(capture, "capture_supported", lambda: False)
    with pytest.raises(CaptureError, match="Windows only"):
        capture.capture_screen(CHOOSER, max_pixels=10**6)


# ------------------------------------------------------------------------------------------------------ policy

def desktop_policy(windows=True, **desktop):
    return load_policy({"filesystem": {"roots": ["/"]}, "desktop": desktop}, windows=windows)


def test_capture_is_off_by_default():
    policy = desktop_policy()
    assert policy.desktop.capture == "off" and policy.desktop.applications == ()
    assert "capture_screen" not in available_tools(policy)


def test_capture_policy_loads_and_normalizes():
    policy = desktop_policy(capture="Application", applications=[{"path": EXCEL}, {"path": EXCEL.lower()}],
                            sensitive_windows=[{"process": "KeePassXC.exe"}, {"title_contains": "Online Banking"}],
                            max_capture_pixels=1_000_000)
    assert policy.desktop.capture == "application"
    assert policy.desktop.applications == (EXCEL.lower(),)
    assert policy.desktop.sensitive_processes == ("keepassxc",)
    assert policy.desktop.sensitive_titles == ("online banking",)
    assert policy.desktop.max_capture_pixels == 1_000_000
    built = chooser(policy)
    assert "keepassxc" in built.sensitive_processes and "consent" in built.sensitive_processes
    assert set(capture.BUILTIN_SENSITIVE_TITLES) < set(built.sensitive_titles) and "online banking" in built.sensitive_titles


@pytest.mark.parametrize("program", [
    r"C:\Windows\explorer.exe", r"C:\Windows\System32\cmd.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    r"C:\Program Files\PowerShell\7\pwsh.exe", r"C:\Windows\System32\conhost.exe", r"C:\Windows\regedit.exe",
    r"C:\Windows\System32\Taskmgr.exe", r"C:\Windows\System32\rundll32.exe", r"C:\Windows\System32\mmc.exe",
])
def test_programs_that_give_the_whole_desktop_are_refused(program):
    with pytest.raises(PolicyError, match="can't be chosen"):
        desktop_policy(capture="application", applications=[{"path": program}])


def test_linux_shells_and_terminals_are_refused():
    for program in ("/usr/bin/bash", "/usr/bin/gnome-terminal", "/usr/bin/gnome-shell", "/usr/bin/kitty"):
        with pytest.raises(PolicyError, match="can't be chosen"):
            desktop_policy(windows=False, capture="application", applications=[{"path": program}])


@pytest.mark.parametrize(("desktop", "message"), [
    ({"capture": "desktop"}, "milestone 2.6"),
    ({"capture": "on"}, "must be off or application"),
    ({"act": "application"}, "milestone 2.4"),
    ({"approval": "per_session"}, "milestone 2.5"),
    ({"stop_hotkey": "ctrl+alt+s"}, "milestone 2.4"),
    ({"max_text_chars": 100}, "milestone 2.3b"),
    ({"capture_everything": True}, "unknown setting"),
    ({"observe": "yes"}, "true or false"),
    ({"applications": "excel"}, "must be a list"),
    ({"applications": ["excel.exe"]}, "{path:"),
    ({"applications": [{"path": "excel.exe"}]}, "not a full path"),
    ({"applications": [{"path": EXCEL, "args": "-x"}]}, "{path:"),
    ({"sensitive_windows": [{"process": ""}]}, "empty"),
    ({"sensitive_windows": [{"process": "a", "title_contains": "b"}]}, "each entry"),
    ({"sensitive_windows": [{"class": "Chrome"}]}, "each entry"),
    ({"max_capture_pixels": 100}, "max_capture_pixels"),
    ({"max_capture_pixels": True}, "max_capture_pixels"),
])
def test_bad_desktop_settings_fail_to_load(desktop, message):
    with pytest.raises(PolicyError, match=message):
        desktop_policy(**desktop)


def test_act_off_is_accepted():
    assert desktop_policy(act="off").desktop.capture == "off"


def test_a_program_the_agent_can_replace_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "writable_location", REAL_WRITABLE_LOCATION)
    program = tmp_path / "app"
    program.write_bytes(b"")
    native = os.name == "nt"
    with pytest.raises(PolicyError, match="can write to"):
        load_policy({"filesystem": {"roots": [str(tmp_path)]},
                     "desktop": {"capture": "application", "applications": [{"path": str(program)}]}},
                    windows=native)


def test_links_are_resolved_before_checking(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("symlinks need a privilege on Windows")
    real = tmp_path / "real-app"
    real.write_bytes(b"")
    link = tmp_path / "app"
    link.symlink_to(real)
    seen = []
    monkeypatch.setattr(capture, "writable_location", lambda path: seen.append(path))
    policy = load_policy({"filesystem": {"roots": [str(tmp_path)]},
                          "desktop": {"capture": "application", "applications": [{"path": str(link)}]}},
                         windows=False)
    assert policy.desktop.applications == (os.path.realpath(real),)
    assert seen == [os.path.realpath(real)]
    bash = tmp_path / "innocent"
    bash.symlink_to("/bin/bash")
    with pytest.raises(PolicyError, match="can't be chosen"):
        load_policy({"filesystem": {"roots": [str(tmp_path)]},
                     "desktop": {"capture": "application", "applications": [{"path": str(bash)}]}},
                    windows=False)


def test_writable_location(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "writable_location", REAL_WRITABLE_LOCATION)
    program = tmp_path / "sub" / "app"
    program.parent.mkdir()
    program.write_bytes(b"")
    assert capture.writable_location(str(program)) is not None
    if os.name != "nt" and os.geteuid() != 0:
        assert capture.writable_location("/usr/bin/env") is None


# -------------------------------------------------------------------------------------------- tools and scopes

def test_capture_needs_its_own_scope():
    assert SCOPE_DESKTOP_APP_CAPTURE in ALL_SCOPES and SCOPE_DESKTOP_APP_CAPTURE not in LEGACY_SCOPES
    assert required_scopes("capture_screen") == (SCOPE_DESKTOP_APP_CAPTURE,)
    assert needs_explicit_authorization("capture_screen")
    # Acceptance criterion 2: a grant holding desktop:observe cannot capture.
    with pytest.raises(HostScopeDenied, match="desktop:app_capture"):
        host_authorize("capture_screen", {}, ceiling=ALL_SCOPES, authorized=[SCOPE_DESKTOP_OBSERVE])
    with pytest.raises(HostScopeDenied):
        host_authorize("capture_screen", {}, ceiling=LEGACY_SCOPES, authorized=[SCOPE_DESKTOP_APP_CAPTURE])
    with pytest.raises(HostScopeDenied):
        host_authorize("capture_screen", {}, ceiling=ALL_SCOPES, authorized=None)
    assert host_authorize("capture_screen", {}, ceiling=ALL_SCOPES, authorized=[SCOPE_DESKTOP_APP_CAPTURE]) == {}


def test_capture_tool_needs_the_host_policy_and_windows(monkeypatch):
    on = desktop_policy(capture="application", applications=[{"path": EXCEL}])
    monkeypatch.setattr(capture, "capture_supported", lambda: True)
    assert "capture_screen" in available_tools(on)
    assert "capture_screen" not in available_tools(replace(on, windows=False))
    assert "capture_screen" not in available_tools(desktop_policy())
    monkeypatch.setattr(capture, "capture_supported", lambda: False)
    assert "capture_screen" not in available_tools(on)


def test_engine_refuses_capture_when_off(tmp_path):
    engine = Engine(desktop_policy(), transfer_dir=tmp_path / "state")
    with pytest.raises(PolicyViolation):
        engine.execute("capture_screen", {})


def test_capture_handler_checks_the_policy_itself(tmp_path, monkeypatch):
    # Defence in depth: even if the tool list were wrong, the handler refuses when capture is off.
    monkeypatch.setattr(capture, "capture_screen", lambda *a, **k: pytest.fail("captured"))
    engine = Engine(desktop_policy(), transfer_dir=tmp_path / "state")
    engine.tools = engine.tools | {"capture_screen"}
    with pytest.raises(PolicyViolation, match="disabled"):
        engine.execute("capture_screen", {})


def test_capture_result_content():
    result = capture_result({"capture_id": "cap_x", "image": {"mime_type": "image/png", "data": "aGk="},
                             "width": 1, "height": 1})
    image, text = result.content
    assert image.type == "image" and image.data == "aGk=" and image.mimeType == "image/png"
    assert json.loads(text.text) == {"capture_id": "cap_x", "width": 1, "height": 1}
    assert result.structured_content is None  # a client could show the model this and drop the image
    with pytest.raises(ToolError):
        capture_result({"image": {"mime_type": "text/html", "data": "x"}})


def _allow(*scopes):
    def authorize(tool, scope=None):
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in scopes for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return "test-client"

    return authorize


def test_gateway_returns_the_image_and_audits_no_pixels(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "capture_supported", lambda: True)
    pixels = base64.b64encode(b"\x89PNG-not-really").decode()
    calls = []

    def fake_capture(chooser_, *, max_pixels, monitor=None, window=None):
        calls.append((chooser_, max_pixels, monitor, window))
        return {"capture_id": "cap_1", "level": "application", "image": {"mime_type": "image/png", "data": pixels},
                "width": 10, "height": 10, "origin": {"x": 0, "y": 0}, "scale": 1.0, "windows": []}

    monkeypatch.setattr(capture, "capture_screen", fake_capture)
    policy = desktop_policy(capture="application", applications=[{"path": EXCEL}], max_capture_pixels=50_000)
    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)

    class AllowUI:  # the person at the computer clicks Allow (tests/test_desktop_consent.py has the rest)
        def session(self):
            return {"usable": True, "interactive": True, "state": "active", "session_id": 1, "user": "ann"}

        def hotkey_available(self):
            return True

        def ask(self, prompt, timeout, cancelled):
            return "allow"

        def show_banner(self, text, on_stop):
            return type("Banner", (), {"close": lambda self: None})()

    monkeypatch.setattr("contextbridge.computer.consent_windows.WindowsConsentUI", AllowUI)

    async def call(client):
        names = {t.name for t in await client.list_tools()}
        with pytest.raises(ToolError, match="consent_required"):
            await client.call_tool("capture_screen", {"monitor": 1})
        await client.call_tool("request_desktop_access", {"reason": "Test"})
        result = await client.call_tool("capture_screen", {"monitor": 1})
        return names, result

    def run(server, fn):
        async def inner():
            async with Client(server) as client:
                return await fn(client)

        return anyio.run(inner)

    granted = create_computer_server(policy, audit=audit, authorize=_allow(SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST))
    names, result = run(granted, call)
    assert "capture_screen" in names
    assert result.content[0].type == "image" and result.content[0].data == pixels
    assert json.loads(result.content[1].text)["capture_id"] == "cap_1"
    assert calls[0][1:] == (50_000, 1, None)
    assert EXCEL.lower() in calls[0][0].applications
    assert pixels not in Path(audit_path).read_text(encoding="utf-8")

    observe_only = create_computer_server(policy, audit=audit, authorize=_allow(*LEGACY_SCOPES))

    async def listed(client):
        return {t.name for t in await client.list_tools()}

    assert "capture_screen" not in run(observe_only, listed)

    async def forced(client):
        with pytest.raises(ToolError):
            await client.call_tool("capture_screen", {})

    run(observe_only, forced)
    assert len(calls) == 1


# ---------------------------------------------------------------------------- what Windows can't or doesn't tell

class Titles:
    """GetWindowTextLengthW and GetWindowTextW, and the error number they leave."""

    def __init__(self, length, text="", error=0):
        self.length, self.text, self.error, self.number = length, text, error, 1234  # left over from an earlier call

    def GetWindowTextLengthW(self, hwnd):  # noqa: N802
        self.number = self.error or self.number
        return self.length

    def GetWindowTextW(self, hwnd, buffer, size):  # noqa: N802
        buffer.value = self.text[:size - 1]
        return len(buffer.value)


@pytest.mark.parametrize("windows, expected", [
    (Titles(0), ("", True)),  # has none
    (Titles(0, error=5), ("", False)),  # could not be read
    (Titles(7, ""), ("", False)),  # there is one, and it did not come
    (Titles(5, "Notes"), ("Notes", True)),
    (Titles(1500, "x" * 1490 + "KeePass XC"), ("x" * 1490 + "KeePass XC", True)),  # to its end
])
def test_no_title_and_an_unreadable_one_are_told_apart(windows, expected):
    assert capture._title(1, windows, lambda n: setattr(windows, "number", n), lambda: windows.number) == expected


def test_a_window_whose_title_could_not_be_read_is_hidden():
    chooser = Chooser(frozenset({EXCEL.lower()}))
    plain = win(1, (0, 0, 10, 10), EXCEL)
    assert chooser.chosen(plain) and not chooser.sensitive(plain)
    unsure = replace(plain, unsure=True)
    assert chooser.sensitive(unsure) and not chooser.chosen(unsure)


def test_nothing_is_captured_from_a_window_list_that_was_cut_off():
    many = [win(n, (0, 0, 10, 10), EXCEL) for n in range(1, capture.MAX_WINDOWS + 1)]
    with pytest.raises(CaptureError, match="too many windows"):
        capture.capture(screen(many), CHOOSER, max_pixels=10**6)


# ---------------------------------------------------------------------------------------------- real Windows

@pytest.mark.skipif(os.name != "nt", reason="Windows GDI capture")
def test_real_windows_screen_primitives():
    # Reads 16x16 pixels and the window list without showing them anywhere; never locks or sends input.
    from contextbridge.computer.desktop import per_monitor_dpi

    with per_monitor_dpi() as physical:
        if not physical:
            pytest.skip("per-monitor DPI awareness not available")
        real = capture._windows_screen()
        session = real.session()
        if not session.get("usable"):
            pytest.skip(f"no usable desktop: {session.get('reason')}")
        monitors = real.monitors()
        assert monitors and all(not m.empty for m in monitors)
        windows = real.windows()
        assert all(isinstance(w.handle, int) for w in windows)
        assert all(w.kind for w in windows) and not any(w.kind == "Shell_TrayWnd" and w.executable is None for w in windows)
        assert not [w for w in windows if w.unsure]  # windows without a title are not taken for unreadable ones
        corner = Rect(monitors[0].left, monitors[0].top, monitors[0].left + 16, monitors[0].top + 16)
        assert len(real.pixels(corner)) == 16 * 16 * 4


def test_desktop_session_reports_whether_capture_is_enabled(tmp_path, monkeypatch):
    from contextbridge.computer import desktop

    monkeypatch.setattr(desktop, "get_desktop_session",
                        lambda **_: {"platform": "windows", "backends": {"capture": {"available": True, "enabled": False}}})
    monkeypatch.setattr(capture, "capture_supported", lambda: True)
    on = Engine(desktop_policy(observe=True, capture="application", applications=[{"path": EXCEL}]),
                transfer_dir=tmp_path / "a")
    assert on.execute("get_desktop_session", {})["backends"]["capture"] == {
        "available": True, "enabled": True, "level": "application"}
    off = Engine(desktop_policy(observe=True), transfer_dir=tmp_path / "b")
    assert off.execute("get_desktop_session", {})["backends"]["capture"]["enabled"] is False


def test_doctor_reports_the_capture_policy(tmp_path, monkeypatch):
    import yaml

    from contextbridge import doctor as D
    from contextbridge.computer.desktop import describe_windows_session

    (tmp_path / "ws").mkdir()
    config = tmp_path / "agent.yaml"
    config.write_text(yaml.safe_dump({
        "name": "box", "gateway": {"url": "wss://agents.example.test"}, "identity": "state/identity.json",
        "audit_log": "audit.jsonl",
        "filesystem": {"roots": [str(tmp_path / "ws")]}, "desktop": {"observe": True, "capture": "application"},
    }), encoding="utf-8")
    session = describe_windows_session(
        session_id=1, console_session_id=1, window_station="WinSta0", interactive=True, connect_state="active",
        protocol="console", locked=False, input_desktop="Default", monitors=[], dpi_aware=True, build=22631,
        ui_automation=False)
    doctor = D.DesktopDoctor(str(config), startups=[], describe=lambda: session)
    doctor.examine()
    capture_finding = [f for f in doctor.findings if f.check == "policy" and "desktop.capture" in f.summary]
    assert capture_finding[0].status == D.WARN and "desktop.applications" in capture_finding[0].fix
