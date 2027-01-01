"""An AI's live view of the whole screen over WebRTC (docs/webrtc-desktop-design.md, milestone W1)."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import random
import time
from dataclasses import replace

import pytest

from contextbridge.computer import capture, live, live_worker
from contextbridge.computer.authz import HostScopeDenied, host_authorize, required_scopes
from contextbridge.computer.capture import (
    FILL,
    START_SECONDS,
    Chooser,
    Rect,
    Screen,
    WholeScreen,
    Window,
    from_settled,
    visible_whole,
)
from contextbridge.computer.consent import ConsentRequired, Prompt, bar_status
from contextbridge.computer.dispatch import Engine, available_tools
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES
from test_desktop_consent import FakeUI
from test_remote import DEVICE, connected_agent, events, gateway, mcp, wait_for

LIVE_SCOPES = ("desktop:app_capture", "desktop:capture", "desktop:live")
AREA = Rect(0, 0, 100, 100)
CHOOSER = Chooser(frozenset(), frozenset({"keepassxc"}), ("online banking",))


@pytest.fixture(autouse=True)
def like_windows(monkeypatch):
    monkeypatch.setattr(capture, "capture_supported", lambda: True)
    monkeypatch.setattr(live, "capture_supported", lambda: True)


def win(handle, rect, exe=r"C:\apps\notepad.exe", title="", **kw):
    r = Rect(*rect)
    return Window(handle, r, r, exe, title, **kw)


def policy(tmp_path, **settings):
    return load_policy({"filesystem": {"roots": [str(tmp_path)]}, "desktop": {"live": {"enabled": True, **settings}}},
                       windows=True)


# -------------------------------------------------------------------------------------------------- hidden windows

def covered(rects):
    return {(x, y) for r in rects for x in range(r.left, r.right, 10) for y in range(r.top, r.bottom, 10)}


def test_everything_shows_except_sensitive_windows():
    secret = win(1, (20, 20, 60, 60), r"C:\apps\KeePassXC.exe")
    shown = covered(visible_whole([win(2, (0, 0, 30, 30)), secret, win(3, (0, 0, 100, 100))], CHOOSER, AREA))
    assert (20, 20) in shown and (30, 30) not in shown  # a window over the sensitive one shows normally
    assert shown == covered([AREA]) - (covered([secret.outer]) - {(20, 20)})
    for hidden in (win(1, (20, 20, 60, 60), title="My Online Banking"), win(1, (20, 20, 60, 60), exe=None)):
        assert (30, 30) not in covered(visible_whole([hidden], CHOOSER, AREA))


class Fake:
    """A white 1000 by 1000 screen whose window list a test changes."""

    AREA = Rect(0, 0, 1000, 1000)

    def __init__(self, *windows):
        self.now, self.usable, self.windows, self.next = 10.0, True, list(windows), None
        self.whole = WholeScreen(Screen(lambda: [self.AREA], self.listed, self.pixels, lambda: {"usable": self.usable}),
                                 CHOOSER, self.AREA, lambda: self.now)

    def listed(self):
        return list(self.windows)

    def pixels(self, area):
        if self.next is not None:  # what changes while the pixels are being copied
            self.windows, self.next = self.next, None
        return b"\xff" * (area.width * area.height * 4)

    def shows(self, *points, after=0.2):
        self.now += after
        picture = self.whole.picture()
        return [picture.getpixel(point) != FILL for point in points]


def bank(*rect):
    return win(1, rect, title="Online Banking")


def test_a_window_in_motion_does_not_stop_the_picture():
    screen = Fake(win(2, (0, 0, 300, 300)), bank(600, 600, 800, 800))
    for step in range(1, 20):
        screen.next = [win(2, (step * 10, 0, 300 + step * 10, 300)), bank(600, 600, 800, 800)]
        assert screen.shows((50, 50), (950, 50), (700, 700)) == [True, True, False]


def test_a_moving_sensitive_window_is_hidden_all_along_its_way():
    screen = Fake(bank(0, 0, 200, 200))
    assert screen.shows((100, 100), (500, 100)) == [False, True]
    screen.next = [bank(600, 0, 800, 200)]
    # Where it was, where it is, and everywhere between, since Windows may have drawn it anywhere there.
    assert screen.shows((100, 100), (400, 100), (700, 100), (850, 100), (700, 900)) == [False] * 4 + [True]
    assert screen.shows((100, 100), (700, 100), after=2) == [True, False]


def test_a_sensitive_window_that_closes_or_changes_its_title_stays_hidden_for_a_moment():
    for then in ([], [win(1, (0, 0, 200, 200), title="News")]):
        screen = Fake(bank(0, 0, 200, 200))
        screen.shows(after=2)
        screen.windows = then
        assert screen.shows((100, 100)) == [False] and screen.shows((100, 100), after=2) == [True]


def test_a_covered_sensitive_window_is_hidden_in_full_while_anything_changes():
    cover, secret = win(2, (0, 0, 300, 300)), bank(0, 0, 200, 200)
    screen = Fake(cover, secret)
    screen.shows()
    assert screen.shows((100, 100), after=2) == [True]  # settled: the window over it shows
    screen.next = [cover, secret, win(3, (900, 900, 950, 950))]
    assert screen.shows((100, 100)) == [False]
    screen = Fake(secret, cover)  # and when the cover has only just arrived, Windows may not have drawn it yet
    screen.shows(after=2)
    screen.windows = [cover, secret]
    assert screen.shows((100, 100)) == [False] and screen.shows((100, 100), after=2) == [True]


def test_the_first_picture_hides_no_more_than_it_must():
    screen = Fake(win(2, (0, 0, 1000, 1000)), bank(0, 0, 1000, 1000))  # a maximized window over a maximized private one
    picture = from_settled(screen.whole)
    given = []
    for _ in range(5):
        given.append(picture())
        screen.now += 0.2
    assert given[:3] == [None] * 3 and given[-1].getpixel((500, 500)) != FILL
    screen.windows.insert(0, win(3, (900, 900, 950, 950)))  # later on, hiding more while something changes is right
    assert picture().getpixel((500, 500)) == FILL


def test_a_screen_that_never_rests_is_shown_anyway_with_everything_hidden():
    screen = Fake(win(2, (0, 0, 1000, 1000)), bank(0, 0, 400, 400))
    picture, began = from_settled(screen.whole), screen.now
    for step in range(100):
        screen.windows[0] = win(2, (step, 0, 1000, 1000))
        image = picture()
        if image is not None:
            break
        screen.now += 0.2
    assert START_SECONDS < screen.now - began < START_SECONDS + 0.5
    assert image.getpixel((200, 200)) == FILL and image.getpixel((800, 800)) != FILL


EXPLORER = r"C:\Windows\explorer.exe"


def shell(handle, rect, kind):
    return win(handle, rect, EXPLORER, kind=kind, tool=True)


@pytest.mark.parametrize("private, hides", [
    (bank(0, 0, 200, 200), True),
    (win(1, (-32000, -32000, -31840, -31972), title="Online Banking", minimized=True), True),
    (win(1, (0, 0, 200, 200), title="Online Banking", cloaked=True), True),  # on another virtual desktop
    (win(1, (0, 0, 200, 200), r"C:\apps\KeePassXC.exe", minimized=True), True),
    (win(1, (0, 0, 200, 200), title="Online Banking", tool=True), False),  # no button there, like the access banner
    (win(1, (0, 0, 200, 200), title="News"), False),
    (win(1, (0, 0, 200, 200), None), False),  # always some: a program running as administrator
])
def test_the_taskbar_and_previews_are_hidden_while_they_would_name_a_private_window(private, hides):
    screen = Fake(shell(10, (300, 800, 500, 950), "XamlExplorerHostIslandWindow_WASDK"), shell(11, (0, 950, 1000, 1000), "Shell_TrayWnd"),
                  private, win(12, (600, 0, 800, 200), EXPLORER, kind="CabinetWClass"), shell(13, (0, 0, 1000, 1000), "Progman"))
    screen.shows()
    assert screen.shows((500, 980), (400, 900), (700, 100), (900, 500), after=2) == [not hides, not hides, True, True]


CHROME, EDGE = r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Edge\msedge.exe"


@pytest.mark.parametrize("executable,title", [
    (CHROME, "Google Password Manager - Google Chrome"), (CHROME, "Google Password Manager"),
    (CHROME, "Password Manager - Google Chrome - Work"), (CHROME, "chrome://password-manager/passwords - Google Chrome"),
    (CHROME, "passwords.google.com/?pli=1 - Google Chrome"), (CHROME, "Vaults | Bitwarden Web vault - Google Chrome"),
    (EDGE, "Microsoft Password Manager - Personal - Microsoft\u200b Edge"), (EDGE, "Passwords - Microsoft Edge"),
    (EDGE, "Passwords and 3 more pages - Profile 1 - Microsoft\u200b Edge"),
    (EDGE, "Settings and 3 more pages - Personal - Microsoft\u200b Edge"), (EDGE, "Settings - Microsoft Edge"),
    (EDGE, "edge://settings/autofill/passwords - Personal - Microsoft\u200b Edge"),
    (r"C:\Firefox\firefox.exe", "Passwords \u2014 Mozilla Firefox"),
    (r"C:\Apps\1Password.exe", "All items"), (r"C:\Apps\KeePass.exe", "Database.kdbx"), (r"C:\Apps\Bitwarden.exe", ""),
])
def test_password_managers_are_hidden_without_any_setting(executable, title):
    manager, bar = win(1, (0, 0, 40, 40), executable, title=title), shell(11, (0, 95, 100, 100), "Shell_TrayWnd")
    assert Chooser(frozenset()).hidden([manager, bar]) == {1, 11}  # the taskbar too: its previews would show it
    assert not Chooser(frozenset({executable.lower()})).chosen(manager)  # nor as a chosen program


@pytest.mark.parametrize("title", [
    "ChatGPT - Google Password Manager not blacked out - Google Chrome", "Google Password Manager test - ChatGPT - Google Chrome",
    "Password manager - Wikipedia - Google Chrome", "The best password managers of 2027 - Google Chrome",
    "Passwords and how to keep them - Google Chrome", "Reset passwords - Google Chrome", "passwordstore/pass: README - Google Chrome",
    "New Tab - Google Chrome", "", "Settings - Google Chrome", "Settings - Autofill and passwords - Google Chrome",
])
def test_reading_about_passwords_stays_visible(title):
    windows = [win(1, (0, 0, 40, 40), CHROME, title=title), shell(11, (0, 95, 100, 100), "Shell_TrayWnd")]
    assert Chooser(frozenset()).hidden(windows) == frozenset()


def test_edge_is_hidden_only_while_its_settings_are_open():
    for title in ("New tab and 3 more pages - Personal - Microsoft\u200b Edge", "Account settings - Personal - Microsoft\u200b Edge",
                  "Settings in Edge, explained - Microsoft Edge"):
        assert Chooser(frozenset()).hidden([win(1, (0, 0, 40, 40), EDGE, title=title)]) == frozenset()


def test_the_prompt_promises_only_what_is_hidden():
    for control in (False, True):
        said = Prompt(client_name="x", applications=(), minutes=15, reason="", level="desktop", control=control).text
        assert "common password managers" in said and "A password shown anywhere else is not" in said and "pause" in said


def test_windows_own_lock_screen_does_not_hide_the_taskbar():
    lock = win(1, (0, 0, 1000, 1000), r"C:\Windows\SystemApps\LockApp.exe", cloaked=True)
    chooser = Chooser(frozenset(), capture.BUILTIN_SENSITIVE_PROCESSES | {"keepassxc"}, ("online banking",))
    assert chooser.hidden([lock, shell(11, (0, 950, 1000, 1000), "Shell_TrayWnd")]) == {1}


def test_the_taskbar_stays_hidden_for_a_moment_after_the_private_window_closes():
    bar = shell(11, (0, 950, 1000, 1000), "Shell_TrayWnd")
    screen = Fake(bar, bank(0, 0, 200, 200))
    screen.shows()
    screen.windows = [bar]
    assert screen.shows((500, 980)) == [False] and screen.shows((500, 980), after=2) == [True]


def test_no_picture_while_locked_or_when_the_window_list_is_cut_off():
    screen = Fake(win(1, (0, 0, 40, 40)))
    screen.usable = False
    assert screen.whole.picture() is None
    screen.usable = True
    screen.windows = [win(n, (0, 0, 10, 10)) for n in range(capture.MAX_WINDOWS)]
    assert screen.whole.picture() is None

    def incomplete():
        raise capture.IncompleteList

    screen.whole.screen = replace(screen.whole.screen, windows=incomplete)
    assert screen.whole.picture() is None


# ------------------------------------------------------------------------------------------------ policy and scopes

def test_it_is_off_unless_the_device_turns_it_on(tmp_path):
    off = load_policy({"filesystem": {"roots": [str(tmp_path)]}}, windows=True)
    assert "live_view" not in available_tools(off)
    tools = available_tools(policy(tmp_path))
    assert {"live_view", "request_desktop_access", "end_desktop_access"} <= tools and "capture_screen" not in tools


def test_it_needs_the_optional_packages(tmp_path, monkeypatch):
    monkeypatch.setattr(live, "live_installed", lambda: False)
    assert "live_view" not in available_tools(policy(tmp_path))


@pytest.mark.parametrize("settings", [
    {"enabled": "yes"}, {"max_fps": 0}, {"max_fps": 16}, {"max_bitrate_mbit": 21}, {"other": 1},
    {"stun_servers": ["turn:x"]}, {"stun_servers": "stun:x"}, {"stun_servers": ["stun:a b"]},
])
def test_bad_settings_are_refused(tmp_path, settings):
    with pytest.raises(PolicyError, match="desktop.live"):
        policy(tmp_path, **settings)


def test_no_existing_grant_can_watch():
    assert set(required_scopes("live_view")) == set(LIVE_SCOPES) and not set(LIVE_SCOPES) & set(LEGACY_SCOPES)
    asking = required_scopes("request_desktop_access", {"level": " Desktop "})
    assert set(asking) == {"desktop:consent_request", *LIVE_SCOPES}
    assert "desktop:live" not in required_scopes("request_desktop_access", {})
    assert required_scopes("request_desktop_access", {"level": "everything"}) == ()
    for missing in LIVE_SCOPES:
        with pytest.raises(HostScopeDenied, match=missing):
            host_authorize("live_view", {}, ceiling=set(ALL_SCOPES) - {missing}, authorized=ALL_SCOPES)


@pytest.mark.parametrize("lost", LIVE_SCOPES)
def test_taking_a_permission_away_ends_a_running_view(tmp_path, lost):
    from contextbridge.oauth.store import OAuthStore

    store = OAuthStore(tmp_path / "oauth.json")
    store.save_client({"client_id": "c", "client_name": "A", "redirect_uris": []})
    store.save_code("code", {"client_id": "c", "expires_at": time.time() + 60})
    scopes = ["desktop:consent_request", *LIVE_SCOPES]
    grant, _, _ = store.create_grant(client_id="c", scopes=scopes, devices=["d"], resource=None, code="code",
                                     access_seconds=60, refresh_seconds=60)
    told = []
    store.add_revoke_listener(told.extend)
    store.set_device_scopes(grant, {"d": [s for s in scopes if s != lost]}, changes=["x"])
    assert told == [("c", grant, 0)]


# ------------------------------------------------------------------------------------------------- the person's say

class FakeWorker:
    def __init__(self, role):
        self.stopped, self.figures = 0, {}

    @property
    def running(self):
        return not self.stopped

    def ask(self, message, timeout):
        self.message = message
        return {"answer": "sdp"}

    def stop(self):
        self.stopped += 1


@pytest.fixture
def engine(tmp_path):
    ui = FakeUI()
    made = Engine(policy(tmp_path), transfer_dir=tmp_path / "state", consent_ui=ui)
    workers = []
    made.live._start = lambda role: workers.append(FakeWorker(role)) or workers[-1]
    made.ui, made.workers = ui, workers
    yield made
    made.shutdown()


def test_watching_needs_permission_for_the_whole_screen(engine):
    with pytest.raises(ConsentRequired):
        engine.execute("live_view", {"offer": "x"})
    with pytest.raises(PolicyViolation, match="level: desktop"):
        engine.execute("request_desktop_access", {"reason": "x"})  # no chosen applications on this device
    assert engine.workers == [] and engine.ui.prompts == []
    granted = engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    assert granted["level"] == "desktop" and granted["applications"] == []
    assert "EVERYTHING on your screen, live" in engine.ui.prompts[0].text and "is watching this screen" in engine.ui.text()
    assert engine.execute("live_view", {"offer": "x"})["answer"] == "sdp"
    assert set(capture.BUILTIN_SENSITIVE_TITLES) <= set(engine.workers[0].message["sensitive_titles"])


def test_the_bar_says_who_is_watching_and_how_it_goes(engine):
    engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    status = engine.ui.status()
    assert status.headline == "An AI calling itself \u201clocal\u201d is watching this screen" and "see your screen" in engine.ui.title
    assert dict(status.figures) == {"Connection": "Not looking", "Latency": "\u2013", "Bitrate": "\u2013", "FPS": "\u2013",
                                    "Time left": "15 min"}
    engine.execute("live_view", {"offer": "x"})
    worker = engine.workers[0]
    worker.figures = {"Connection": "Direct", "Latency": "21 ms", "Bitrate": "0.4 Mbit/s", "FPS": "5"}
    after = engine.ui.status()
    assert dict(after.figures) == {**worker.figures, "Time left": "15 min"}
    assert [label for label, _ in after.figures] == [label for label, _ in status.figures]  # the bar can't add any later
    worker.stop()  # nobody has looked for a minute
    assert dict(engine.ui.status().figures)["Connection"] == "Not looking"


def test_the_minutes_left_are_not_rounded_up_for_a_hair():
    from contextbridge.computer.consent import minutes_left

    assert [minutes_left(s) for s in (900.0000000001, 900, 899, 841, 840, 61, 60, 1, 0, -5)] == [
        15, 15, 15, 15, 14, 2, 1, 1, 1, 1]


def test_the_person_can_pause_and_go_on(engine, tmp_path):
    granted = engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    engine.execute("live_view", {"offer": "x"})
    first = engine.workers[0]
    engine.ui.pause(True)
    assert first.stopped == 1  # nothing is captured, rather than captured and held back
    assert engine.ui.status().headline.startswith("Paused") and engine.ui.status().paused
    assert engine.execute("live_view", {"offer": "x"}) == {"paused": True} and len(engine.workers) == 1
    again = engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    assert again["access_id"] == granted["access_id"] and again["paused"] and len(engine.ui.prompts) == 1
    engine.ui.pause(False)
    assert engine.execute("live_view", {"offer": "x"})["answer"] == "sdp" and not engine.ui.status().paused
    assert engine.workers[1].stopped == 0
    engine.ui.stop("stop_button")
    engine.ui.pause(False)  # too late: it has ended
    with pytest.raises(ConsentRequired):
        engine.execute("live_view", {"offer": "x"})


def test_a_pause_while_connecting_leaves_nothing_running(engine):
    engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})

    class PausedMeanwhile(FakeWorker):
        def ask(self, message, timeout):
            engine.ui.pause(True)
            return {"answer": "sdp"}

    engine.live._start = lambda role: engine.workers.append(PausedMeanwhile(role)) or engine.workers[-1]
    assert engine.execute("live_view", {"offer": "x"}) == {"paused": True} and engine.workers[-1].stopped


def test_going_on_needs_the_audit_log(engine):
    engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    session = engine.access._session

    def broken(*_args, **_fields):
        raise OSError("disk full")

    session.record = broken
    engine.ui.pause(True)
    engine.ui.pause(False)
    assert session.paused


def test_a_long_name_does_not_stretch_the_bar():
    assert "\u201c" + "x" * 31 + "\u2026\u201d" in bar_status("x" * 80, 60, ()).headline


def test_a_window_left_out_of_captures_hides_nothing():
    bar = win(1, (0, 0, 1000, 50), title="ContextBridge: an AI can see your screen", tool=True, uncaptured=True)
    chooser = Chooser(frozenset(), sensitive_titles=(*capture.BUILTIN_SENSITIVE_TITLES, "online banking"))
    under = win(2, (0, 0, 200, 200), title="Online Banking")
    shown = covered(visible_whole([bar, under], chooser, Fake.AREA))
    assert (500, 10) in shown and (100, 10) not in shown  # but what lies under it is still looked at
    assert (500, 10) not in covered(visible_whole([replace(bar, uncaptured=False)], chooser, Fake.AREA))


def test_permission_for_chosen_applications_is_not_enough(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "writable_location", lambda path: None)
    both = load_policy({"filesystem": {"roots": [str(tmp_path)]}, "desktop": {
        "capture": "application", "applications": [{"path": r"C:\apps\excel.exe"}], "live": {"enabled": True}}}, windows=True)
    engine = Engine(both, transfer_dir=tmp_path / "state", consent_ui=FakeUI())
    engine.execute("request_desktop_access", {"reason": "x"})
    with pytest.raises(ConsentRequired, match="only the chosen applications"):
        engine.execute("live_view", {"offer": "x"})
    with pytest.raises(PolicyViolation, match="end_desktop_access"):
        engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    engine.shutdown()


def test_whatever_ends_the_permission_stops_the_picture(engine):
    for end in (lambda: engine.ui.stop("banner_closed"), lambda: engine.execute("end_desktop_access", {}),
                engine.on_gateway_disconnected):
        engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
        engine.execute("live_view", {"offer": "x"})
        end()
        assert engine.workers[-1].stopped
        with pytest.raises(ConsentRequired):
            engine.execute("live_view", {"offer": "x"})


def test_stop_while_connecting_leaves_nothing_running(engine):
    engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})

    class Stopped(FakeWorker):
        def ask(self, message, timeout):
            engine.ui.stop("stop_button")
            return {"answer": "sdp"}

    engine.live._start = lambda role: engine.workers.append(Stopped(role)) or engine.workers[-1]
    with pytest.raises(ConsentRequired):
        engine.execute("live_view", {"offer": "x"})
    assert engine.workers[-1].stopped


# --------------------------------------------------------------------------------------------------- the connection

HOST = "a=candidate:1 1 udp 2130706431 192.168.1.5 50000 typ host"


def test_the_public_address_is_added_with_the_same_port():
    sdp = "\r\n".join(["v=0", HOST, "a=candidate:2 1 udp 2130706431 10.0.0.2 50000 typ host",
                       "a=candidate:3 1 udp 2130706431 fd00::1 50001 typ host", "a=end-of-candidates"])
    added = [line for line in live_worker.with_public_address(sdp, "8.8.4.4").split("\r\n") if "8.8.4.4" in line]
    assert len(added) == 1 and " 8.8.4.4 50000 typ srflx " in added[0]
    for address in (None, "", "junk", "127.0.0.1", "192.168.1.9", "100.64.0.1", "2606:4700::1"):
        assert live_worker.with_public_address(sdp, address) == sdp


def test_no_outside_server_is_used_unless_the_owner_names_one():
    pytest.importorskip("aiortc")

    async def servers(stun):
        pc = live_worker._connection(stun)
        found = pc._RTCPeerConnection__configuration.iceServers
        await pc.close()
        return found

    assert asyncio.run(servers([])) == []
    assert asyncio.run(servers(["stun:stun.example.com"]))[0].urls == ["stun:stun.example.com"]


def test_sizes_are_even_and_within_the_limit():
    assert live_worker.fitted(1921, 1081, 10_000_000) == (1920, 1080)
    width, height = live_worker.fitted(3840, 2160, 1_000_000)
    assert width * height <= 1_000_000 and not width % 2 and not height % 2


def colour(result):
    from PIL import Image

    image = Image.open(io.BytesIO(base64.b64decode(result.content[0].data)))
    assert image.size == (640, 360)
    red, green, blue = image.getpixel((320, 180))
    return max((red, "red"), (green, "green"), (blue, "blue"))[1]


@pytest.fixture
def remote(monkeypatch):
    """The person at the remote computer, whose screen is a picture that changes colour every 1.5 seconds."""
    pytest.importorskip("aiortc")
    ui = FakeUI()
    monkeypatch.setattr("contextbridge.computer.consent_windows.WindowsConsentUI", lambda: ui)
    monkeypatch.setattr(live.LiveSender, "source", "pattern:1.5")
    load = load_policy
    monkeypatch.setattr("contextbridge.remote.agent.load_policy", lambda cfg, **kw: load(cfg, **{**kw, "windows": True}))
    return ui


def test_through_a_gateway_and_an_agent(tmp_path, workspace, remote):
    async def run():
        async with (gateway(tmp_path) as gw,
                    connected_agent(tmp_path, workspace, gw, scopes=ALL_SCOPES, host_scopes=ALL_SCOPES,
                                    desktop={"live": {"enabled": True, "max_fps": 10}}) as env, mcp(gw) as client):
            async def look(**args):
                return await client.call_tool("live_view", {"device": DEVICE, **args})

            with pytest.raises(Exception, match="consent_required"):
                await look()
            await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "Check", "level": "desktop"})
            first = await look()
            details = json.loads(first.content[1].text)
            assert details["changed"] and details["age_ms"] < 1000 and details["scale"] == 1 and "image" not in details

            seen, frame = [colour(first)], details["frame"]
            for _ in range(2):  # each wait ends at the next change, over the same connection
                result = await look(after_frame=frame, wait_seconds=10)
                details = json.loads(result.content[1].text)
                assert details["changed"] and details["frame"] != frame
                frame = details["frame"]
                seen.append(colour(result))
            assert len(set(seen)) == 3
            opened = [e for e in events(env.config.audit_path) if e["event"] == "started" and e.get("tool") == "live_view"]
            assert len(opened) == 1 and opened[0]["level"] == "desktop"

            # Pause, on the computer: an answer without a picture, until the person goes on.
            await asyncio.to_thread(remote.pause, True)
            await asyncio.sleep(live_worker.FRESH_SECONDS + 0.5)
            for _ in range(2):
                paused = await look(after_frame=frame, wait_seconds=0)
                assert len(paused.content) == 1 and json.loads(paused.content[0].text)["paused"] is True
                assert not env.agent.engine.live._worker.running  # so nothing of the pause exists to turn up later
            await asyncio.to_thread(remote.pause, False)
            frame = json.loads((await look()).content[1].text)["frame"]
            assert env.agent.engine.live._worker.running
            assert [e["event"] for e in events(env.config.audit_path) if e["event"].startswith("desktop_access_")] == [
                "desktop_access_decided", "desktop_access_paused", "desktop_access_resumed"]

            # Stop, on the computer: within about a second nothing more is given out.
            await asyncio.to_thread(remote.stop, "stop_button")
            await asyncio.sleep(live_worker.FRESH_SECONDS + 0.5)
            began = time.monotonic()
            with pytest.raises(Exception, match="consent_required"):
                await look(after_frame=frame, wait_seconds=0)
            assert time.monotonic() - began < 10
            assert not env.agent.engine.live._worker.running

        log = gw.audit_path.read_text() + env.config.audit_path.read_text()
        assert "candidate" not in log and '"image"' not in log and base64.b64encode(b"\xff\xd8\xff").decode() not in log

    asyncio.run(run())


def test_a_client_without_the_scope_does_not_see_the_tool(tmp_path, workspace, remote):
    async def run():
        async with (gateway(tmp_path) as gw,
                    connected_agent(tmp_path, workspace, gw, desktop={"live": {"enabled": True}}, host_scopes=ALL_SCOPES),
                    mcp(gw, scopes=[s for s in ALL_SCOPES if s != "desktop:live"]) as client):
            assert "live_view" not in {t.name for t in await client.list_tools()}
            for tool, args in (("live_view", {}), ("request_desktop_access", {"reason": "x", "level": "desktop"})):
                with pytest.raises(Exception, match="not authorized"):
                    await client.call_tool(tool, {"device": DEVICE, **args})
            assert remote.prompts == []

    asyncio.run(run())


def test_only_new_pictures_are_given_out():
    pytest.importorskip("aiortc")
    receiver, sender = live.Worker("receive"), live.Worker("send")
    try:
        offer = receiver.ask({"op": "offer"}, 30)["offer"]
        answer = sender.ask({"offer": offer, "monitor": 0, "fps": 15, "kbit": 2000, "max_pixels": 1_000_000,
                             "source": "pattern"}, 30)
        assert receiver.ask({"op": "answer", "sdp": answer["answer"]}, 30)["connected"]
        first = receiver.ask({"op": "view", "grace": 10}, 20)
        assert first["changed"]
        same = receiver.ask({"op": "view", "after": first["frame"], "wait": 1}, 20)
        assert same["frame"] == first["frame"] and not same["changed"] and "image" in same  # nothing moved
        deadline = time.monotonic() + 15
        while sender.figures.get("Latency", "\u2013") == "\u2013" and time.monotonic() < deadline:
            time.sleep(0.1)
        figures = sender.figures
        assert figures["Connection"] == "Direct" and 5 <= int(figures["FPS"]) <= 20, figures
        assert figures["Latency"].endswith(" ms") and figures["Bitrate"].endswith(" Mbit/s"), figures
        sender.stop()
        time.sleep(live_worker.FRESH_SECONDS + 0.5)  # and what was already on its way
        assert "image" not in receiver.ask({"op": "view"}, 20)
    finally:
        sender.stop()
        receiver.stop()


def test_a_broken_worker_is_an_error_not_a_hang():
    pytest.importorskip("aiortc")
    worker = live.Worker("send")
    with pytest.raises(live.LiveViewError, match="live_unavailable"):
        worker.ask({"offer": "not an offer", "monitor": 0, "fps": 5, "kbit": 1000, "max_pixels": 1_000_000,
                    "source": "pattern"}, 30)
    assert not worker.running


def test_the_device_answers_a_request_for_a_keyframe(monkeypatch):
    """After a lost packet the gateway asks for one; aiortc leaves it to us when frames are encoded already."""
    pytest.importorskip("aiortc")
    from aiortc import RTCSessionDescription

    from contextbridge.computer.stream_worker import Encoder

    keys = []
    encode = Encoder.encode
    monkeypatch.setattr(Encoder, "encode", lambda self, frame, *, key, kbit: (keys.append(key),
                                                                             encode(self, frame, key=key, kbit=kbit))[1])

    async def run():
        pc, answered, closed = live_worker._connection([]), asyncio.Queue(), asyncio.Event()
        tracks = []
        pc.on("track", tracks.append)
        pc.addTransceiver("video", direction="recvonly").setCodecPreferences(live_worker._h264())
        await pc.setLocalDescription(await pc.createOffer())
        sending = asyncio.create_task(live_worker.send(
            {"offer": pc.localDescription.sdp, "monitor": 0, "fps": 15, "kbit": 1000, "max_pixels": 1_000_000,
             "source": "pattern"}, answered.put_nowait, closed))
        await pc.setRemoteDescription(RTCSessionDescription((await answered.get())["answer"], "answer"))
        await asyncio.wait_for(tracks[0].recv(), 20)
        assert keys.count(True) == 1
        [receiver] = pc.getReceivers()
        [ssrc] = {s.source for s in receiver.getSynchronizationSources()}
        await receiver._send_rtcp_pli(ssrc)
        await wait_for(lambda: keys.count(True) == 2)
        closed.set()
        await sending
        await pc.close()

    asyncio.run(run())


# ---- a large picture is not sent in one burst ----

RTP, RTCP = bytes([0x80, 96]), bytes([0x80, 200])  # how each kind of packet begins
PACKET = 1200


class Line:
    """Stands in for aiortc's transport, on a clock that only sleeping moves on: the tests depend on no real time."""

    def __init__(self, monkeypatch) -> None:
        self.now, self.left = 1000.0, []
        monkeypatch.setattr(live_worker.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(live_worker.asyncio, "sleep", self.sleep)

    async def sleep(self, seconds: float) -> None:
        self.now += seconds

    async def _send_rtp(self, data: bytes) -> None:
        self.left.append((self.now, data))

    def most(self, seconds: float) -> int:
        """The most bytes that left within any ``seconds``."""
        return max(sum(len(d) for t, d in self.left if start <= t <= start + seconds) for start, _ in self.left)


@pytest.mark.parametrize("kbit, rate", [(4000, 25_000), (20_000, 60_000)])
def test_a_large_picture_is_spread_out(monkeypatch, kbit, rate):
    """Some 400 packets at once overflowed the gateway's receive buffer (213 KB asked for, about 180 packets), and the
    picture stood still for up to 1.8 s."""
    pytest.importorskip("aiortc")
    line = Line(monkeypatch)
    live_worker.pace(line, kbit)
    picture = [RTP + number.to_bytes(2, "big") + bytes(PACKET - 4) for number in range(420)]

    async def send():
        for packet in picture:
            await line._send_rtp(packet)

    asyncio.run(send())
    assert [d for _, d in line.left] == picture  # every one, in order
    in_10_ms = rate * 1000 / 8 * 0.01
    assert line.most(0.01) <= live_worker.PACE_BURST + in_10_ms + PACKET
    assert line.most(0.01) < 180 * PACKET
    size = 420 * PACKET
    assert line.now - 1000 == pytest.approx((size - live_worker.PACE_BURST) / (rate * 125), rel=0.01)


def test_ordinary_pictures_and_reports_do_not_wait(monkeypatch):
    pytest.importorskip("aiortc")
    line = Line(monkeypatch)
    live_worker.pace(line, 4000)

    async def send():
        for _ in range(50):  # five pictures a second of 48 KB each, for 10 seconds
            before = line.now
            for _ in range(40):
                await line._send_rtp(RTP + bytes(PACKET - 2))
            assert line.now == before
            line.now += 0.2
        for _ in range(200):  # a large one, then a report about the connection
            await line._send_rtp(RTP + bytes(PACKET - 2))
        before = line.now
        await line._send_rtp(RTCP + bytes(60))
        assert line.now == before

    asyncio.run(send())


def test_time_without_pictures_does_not_allow_a_larger_burst():
    pace = live_worker.Pace(8000, burst=10_000)  # a million bytes a second
    assert pace.delay(10_000, 50.0) == pytest.approx(0)
    assert pace.delay(1000, 50.0) == pytest.approx(0.001)
    assert pace.delay(1000, 50.0) == pytest.approx(0.002)
    assert pace.delay(10_000, 9000.0) == pytest.approx(0)
    assert pace.delay(1000, 9000.0) == pytest.approx(0.001)


def test_the_device_sends_its_pictures_spread_out(monkeypatch):
    """The whole way through aiortc: what leaves for the gateway has gone through the pace."""
    pytest.importorskip("aiortc")
    from aiortc import RTCSessionDescription

    sizes, delay = [], live_worker.Pace.delay
    monkeypatch.setattr(live_worker.Pace, "delay", lambda self, size, now: (sizes.append(size), delay(self, size, now))[1])

    async def run():
        pc, answered, closed, tracks = live_worker._connection([]), asyncio.Queue(), asyncio.Event(), []
        pc.on("track", tracks.append)
        pc.addTransceiver("video", direction="recvonly").setCodecPreferences(live_worker._h264())
        await pc.setLocalDescription(await pc.createOffer())
        sending = asyncio.create_task(live_worker.send(
            {"offer": pc.localDescription.sdp, "monitor": 0, "fps": 15, "kbit": 1000, "max_pixels": 1_000_000,
             "source": "pattern"}, answered.put_nowait, closed))
        await pc.setRemoteDescription(RTCSessionDescription((await answered.get())["answer"], "answer"))
        await asyncio.wait_for(tracks[0].recv(), 20)
        assert sizes  # the first picture was not sent before the pace was in place
        closed.set()
        await sending
        await pc.close()

    asyncio.run(run())


def picture_of(packets: int) -> list:
    from aiortc.rtp import RtpPacket

    made = []
    for number in range(packets):
        packet = RtpPacket(payload_type=96, sequence_number=(65_000 + number) % 65_536, timestamp=1234)
        packet.marker, packet._data = int(number == packets - 1), number.to_bytes(2, "big")
        made.append(packet)
    return made


@pytest.mark.parametrize("packets", [100, 512, 870, 2000])
def test_the_gateway_puts_a_large_picture_together(packets):
    """aiortc's own limit is 512 packets: it threw every larger picture away, and asked for another as large."""
    pytest.importorskip("aiortc")

    async def run():
        said, commands, closed = asyncio.Queue(), asyncio.Queue(), asyncio.Event()
        made, connection = [], live_worker._connection
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(live_worker, "_connection", lambda stun: made.append(connection(stun)) or made[-1])
            receiving = asyncio.create_task(live_worker.receive(commands, said.put_nowait, closed))
            commands.put_nowait({"op": "offer"})
            assert "offer" in await asyncio.wait_for(said.get(), 20)
            [receiver] = made[0].getReceivers()
            buffer, whole, asked = receiver._RTCRtpReceiver__jitter_buffer, [], False
            for packet in picture_of(packets):
                again, frames = buffer.add(packet)
                whole += frames
                asked = asked or again
            commands.put_nowait(None)
            await receiving
        assert not asked
        assert [f.data for f in whole] == [b"".join(n.to_bytes(2, "big") for n in range(packets))]

    asyncio.run(run())


def fresh_receiver():
    from types import SimpleNamespace

    from aiortc.jitterbuffer import JitterBuffer

    receiver = SimpleNamespace(_RTCRtpReceiver__jitter_buffer=JitterBuffer(512, is_video=True))
    live_worker.make_room(receiver)
    return receiver._RTCRtpReceiver__jitter_buffer


def video_packet(at: int, timestamp: int, last: bool):
    from aiortc.rtp import RtpPacket

    packet = RtpPacket(payload_type=96, sequence_number=at % 65_536, timestamp=timestamp)
    packet.marker, packet._data = int(last), at.to_bytes(4, "big")
    return packet


def same_as_aiortc(arriving) -> int:
    """Give (sent again, packet) pairs to our buffer and to aiortc's, and compare every answer."""
    from aiortc.jitterbuffer import JitterBuffer

    ours, theirs, given = fresh_receiver(), JitterBuffer(live_worker.PICTURE_PACKETS, is_video=True), 0
    for again, packet in arriving:
        (ask, frames), (their_ask, their_frames) = ours.add(packet, again), theirs.add(packet, again)
        assert (ask, [(f.timestamp, f.data) for f in frames]) == (their_ask, [(f.timestamp, f.data) for f in their_frames])
        given += len(frames)
    return given


@pytest.mark.parametrize("seed", range(24))
def test_it_gives_the_same_pictures_as_aiortc(seed):
    """Whatever is lost, late, sent again or never arrives, and when the sender starts again elsewhere."""
    pytest.importorskip("aiortc")
    rnd, arriving, at = random.Random(seed), [], 65_000
    for picture in range(40):
        if rnd.random() < 0.1:
            at = rnd.randrange(65_536)
        size = rnd.choice((1, 1, 3, 40, 200, 600) if seed % 4 == 0 else (1, 1, 3, 40))
        for number in range(size):
            packet = video_packet(at, picture * 18_000, number == size - 1)
            if rnd.random() < 0.02:  # lost: sent again a little later, or never
                if rnd.random() < 0.7:
                    arriving.append((len(arriving) + rnd.randrange(400), True, packet))
            else:
                arriving.append((len(arriving) + rnd.choice((0, 0, 0, 3)), False, packet))
            at += 1
    assert same_as_aiortc([a[1:] for a in sorted(arriving, key=lambda a: a[0])]) > 10


@pytest.mark.parametrize("jump", [-100, -5000, live_worker.PICTURE_PACKETS, 20_000])
def test_a_picture_of_one_packet_after_a_jump_is_not_held_back(jump):
    """aiortc looks for pictures before it stores the packet that jumped: found in the independent review."""
    pytest.importorskip("aiortc")
    first = [(False, video_packet(30_000 + n, 1, n == 2)) for n in range(3)]
    assert same_as_aiortc([*first, (False, video_packet(30_003 + jump, 2, True))]) == 2


def test_an_aiortc_that_keeps_its_packets_elsewhere_is_refused():
    pytest.importorskip("aiortc")
    from types import SimpleNamespace

    with pytest.raises(RuntimeError, match="aiortc 1.18"):
        live_worker.make_room(SimpleNamespace(_RTCRtpReceiver__packet_buffer=object()))


def test_a_picture_of_over_512_packets_arrives_through_aiortc_itself():
    """From a connection of aiortc's own to ours, so this also fails if aiortc stops using the buffer we give it."""
    pytest.importorskip("aiortc")
    import os
    from fractions import Fraction

    import av
    from aiortc import MediaStreamTrack, RTCPeerConnection, RTCSessionDescription
    from PIL import Image

    encoder = av.CodecContext.create("libx264", "w")
    encoder.width, encoder.height, encoder.pix_fmt = 1280, 720, "yuv420p"
    encoder.framerate, encoder.time_base = Fraction(5), Fraction(1, 5)
    encoder.options = {"preset": "ultrafast", "tune": "zerolatency", "qp": "18"}
    noise = av.VideoFrame.from_image(Image.frombytes("RGB", (1280, 720), os.urandom(1280 * 720 * 3)))
    [picture] = [bytes(p) for p in encoder.encode(noise.reformat(format="yuv420p"))]
    assert 600 * 1200 < len(picture) < 3000 * 1200

    class Again(MediaStreamTrack):
        kind, sent = "video", 0

        async def recv(self):
            if self.sent:
                await asyncio.sleep(0.8)
            self.sent += 1
            packet = av.Packet(picture)
            packet.pts, packet.time_base = self.sent * 72_000, Fraction(1, 90_000)
            return packet

    async def run():
        said, commands = asyncio.Queue(), asyncio.Queue()
        receiving = asyncio.create_task(live_worker.receive(commands, said.put_nowait, asyncio.Event()))
        pc = RTCPeerConnection()
        try:
            commands.put_nowait({"op": "offer"})
            offer = (await asyncio.wait_for(said.get(), 20))["offer"]
            await pc.setRemoteDescription(RTCSessionDescription(offer, "offer"))
            sender = pc.addTrack(Again())
            for transceiver in pc.getTransceivers():
                transceiver.setCodecPreferences(live_worker._h264())
            await pc.setLocalDescription(await pc.createAnswer())
            live_worker.pace(sender.transport, 20_000)
            commands.put_nowait({"op": "answer", "sdp": pc.localDescription.sdp})
            assert (await asyncio.wait_for(said.get(), 30))["connected"]
            commands.put_nowait({"op": "view", "grace": 20})
            seen = await asyncio.wait_for(said.get(), 40)
            assert (seen.get("width"), seen.get("height")) == (1280, 720), seen
        finally:
            commands.put_nowait(None)
            await asyncio.wait_for(receiving, 20)
            await pc.close()

    asyncio.run(run())


def test_a_large_picture_is_not_gone_through_for_every_packet(monkeypatch):
    """That took longer than the packets took to arrive, so more of them were lost."""
    pytest.importorskip("aiortc")
    from aiortc.jitterbuffer import JitterBuffer

    times, whole = [], JitterBuffer._remove_frames
    monkeypatch.setattr(JitterBuffer, "_remove_frames", lambda self, keep: (times.append(1), whole(self, keep))[1])
    ours = fresh_receiver()
    released = [f for p in picture_of(870) for f in ours.add(p)[1]]
    assert len(released) == 1
    assert len(times) <= 2
