"""An AI's mouse and keyboard in a live view (docs/webrtc-desktop-design.md, milestone W2)."""

from __future__ import annotations

import asyncio
import base64
import io
import json
import logging
import queue
import threading
import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_desktop_consent import FakeUI
from test_live_view import LIVE_SCOPES, Fake, like_windows, policy, remote, win  # noqa: F401
from test_remote import DEVICE, connected_agent, events, gateway, mcp

from contextbridge.computer import live, live_input, live_worker
from contextbridge.computer.authz import HostScopeDenied, host_authorize, required_scopes
from contextbridge.computer.capture import Chooser
from contextbridge.computer.consent import ConsentRequired
from contextbridge.computer.dispatch import Engine, available_tools
from contextbridge.computer.live_input import LiveInput, describe, key_codes, plan
from contextbridge.computer.policy import PolicyError, PolicyViolation
from contextbridge.computer.remote_input import KEYS
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES

SCREEN = (0, 0, 1000, 500)
CLICK = {"action": "click", "x": 0.5, "y": 0.5}
CONTROL_SCOPES = {*LIVE_SCOPES, "desktop:app_act", "desktop:act", "computer:execute"}


class FakeBackend:
    def __init__(self):
        self.played, self.person, self.front, self.admin, self.closed, self.on_play = [], False, 1, False, 0, None
        self.stuck, self.focus, self.holder, self.menu = False, 0, 0, 0

    def play(self, found):
        self.played += found
        if self.on_play and found:
            self.on_play()

    def someone_else(self, within=0.25):
        return self.person

    def window_at(self, x, y):
        return 2 if x > 900 else 1

    def window_in_front(self):
        return self.front

    def windows_with_focus(self):
        return [self.focus]

    def windows_holding_mouse(self):
        return [self.holder]

    def window_with_menu(self):
        return self.menu

    def elevated(self, window):
        return self.admin

    def let_go(self):
        return not self.stuck

    def close(self):
        self.closed += 1

    @property
    def held(self):
        """Keys and buttons still down after everything played."""
        down = set()
        for event in self.played:
            if event[0] in ("key", "button"):
                (down.add if event[-1] else down.discard)(event[:-1])
        return down


class Desk:
    def __init__(self):
        self.backend, self.log, self.who, self.gone = FakeBackend(), [], None, False
        self.input = LiveInput(
            SCREEN, Chooser(frozenset(), frozenset({"keepassxc"}), ("contextbridge",)), lambda: self.backend,
            lambda: [win(1, (0, 0, 900, 500)), win(2, (900, 0, 1000, 500), r"C:\apps\KeePassXC.exe")],
            allowed=self.allowed, occupied=lambda: self.who, record=self.record, pause=lambda s: None)

    def allowed(self):
        if self.gone:
            raise ConsentRequired("consent_required: the desktop access ended")

    def record(self, event, **fields):
        self.log.append((event, fields))

    def run(self, **action):
        return self.act(action)

    def act(self, action, **how):
        """Decided on a picture with the window in front that is there now."""
        return self.input.run(action, **{"front": self.backend.front, **how})


@pytest.fixture
def desk():
    return Desk()


# ------------------------------------------------------------------------------------------------------- what is played

def test_a_click_a_drag_and_a_key_combination(desk):
    assert desk.run(**CLICK, button="right", keys="ctrl") == {"outcome": "completed"}
    ctrl = KEYS["ControlLeft"]
    assert desk.backend.played == [("move", 500, 250), ("key", *ctrl, True), ("move", 500, 250), ("button", "right", True),
                                   ("button", "right", False), ("key", *ctrl, False)]
    desk.backend.played.clear()
    desk.run(action="drag", x=0.1, y=0.1, to_x=0.8, to_y=0.9)
    played = desk.backend.played
    assert played[0] == ("move", 100, 50) and played[-2:] == [("move", 800, 450), ("button", "left", False)]
    assert len([e for e in played if e[0] == "move"]) > 5
    desk.backend.played.clear()
    desk.run(action="press", keys="Ctrl+Shift+Esc")
    assert [e[-1] for e in desk.backend.played] == [True] * 3 + [False] * 3 and not desk.backend.held
    desk.backend.played.clear()
    desk.run(action="click", x=0, y=0, double=True)
    assert desk.backend.played.count(("button", "left", True)) == 2
    desk.backend.played.clear()
    desk.run(action="scroll", x=0.5, y=0.5, scroll_y=3)
    assert desk.backend.played[-1] == ("wheel", "y", -360)  # down


def test_text_arrives_whole_in_any_script(desk):
    text = "Grüße, 世界! 🙂 " * 20
    assert desk.run(action="type", text=text)["outcome"] == "completed"
    assert "".join(e[1] for e in desk.backend.played if e[0] == "text") == text


@pytest.mark.parametrize("action", [
    {}, {"action": "run"}, {"action": "click", "x": 0.5}, {"action": "click", "x": 1.5, "y": 0}, {**CLICK, "button": "x"},
    {**CLICK, "keys": "a"}, {**CLICK, "x": True}, {**CLICK, "x": float("nan")}, {"action": "type"}, {"action": "type", "text": ""},
    {"action": "type", "text": "x" * 2001}, {"action": "press"}, {"action": "press", "keys": "a+b"},
    {"action": "press", "keys": "ctrl+hyper"}, {"action": "press", "keys": "a+ctrl"}, {"action": "scroll", "x": 0, "y": 0},
    {"action": "scroll", "x": 0, "y": 0, "scroll_y": 21}, {"action": "drag", "x": 0, "y": 0},
])
def test_malformed_actions_are_refused_and_play_nothing(desk, action):
    assert desk.act(action)["outcome"] == "refused" and desk.backend.played == []


def test_key_names():
    assert key_codes("win+r") == ["MetaLeft", "KeyR"] and key_codes("F5") == ["F5"] and key_codes("alt") == ["AltLeft"]


# ----------------------------------------------------------------------------------------------------- what is refused

@pytest.mark.parametrize("change, why", [
    (lambda d: setattr(d.backend, "person", True), "person at the computer"),
    (lambda d: setattr(d, "who", "owner"), "remote desktop"),
    (lambda d: setattr(d, "who", "a permission prompt is open"), "permission prompt"),
    (lambda d: setattr(d, "gone", True), "consent_required"),
    (lambda d: setattr(d.backend, "admin", True), "administrator"),
    (lambda d: d.input.stop(), "consent_required"),
])
def test_nothing_moves_when_it_must_not(desk, change, why):
    change(desk)
    for action in (CLICK, {"action": "type", "text": "x"}):
        result = desk.act(action)
        assert result["outcome"] == "refused" and why in result["reason"]
    assert desk.backend.played == []


def test_a_hidden_window_gets_no_click_and_no_keys(desk):
    for action in ({"action": "click", "x": 0.95, "y": 0.5}, {"action": "drag", "x": 0.1, "y": 0.1, "to_x": 0.95, "to_y": 0.5},
                   {"action": "scroll", "x": 0.95, "y": 0.5, "scroll_y": 1}):
        assert "hidden from you" in desk.act(action)["reason"]
    for front in (2, 77):  # the password manager, and a window that isn't in the list
        desk.backend.front = front
        assert "hidden from you" in desk.run(action="press", keys="enter")["reason"]
    assert desk.backend.played == []


def test_the_taskbar_gets_no_click_while_it_would_name_a_private_window(desk):
    bar = win(1, (0, 0, 900, 500), r"C:\Windows\explorer.exe", kind="Shell_TrayWnd", tool=True)
    secret = win(2, (900, 0, 1000, 500), r"C:\apps\KeePassXC.exe", minimized=True)
    desk.input._windows = lambda: [bar, secret]
    assert "hidden from you" in desk.act(CLICK)["reason"] and desk.backend.played == []
    desk.input._windows = lambda: [bar]
    assert desk.act(CLICK)["outcome"] != "refused"


def test_clicks_pass_through_the_bar_the_ai_does_not_see(desk):
    told, acted = [], []
    bar = SimpleNamespace(let_through=lambda: told.append(len(desk.backend.played)), solid=lambda: told.append("solid"))
    desk.input._bar, desk.input._acted = lambda: bar, lambda: acted.append(1)
    assert desk.act(CLICK)["outcome"] == "completed" and told[0] == 0 and "solid" not in told and acted == [1]
    told.clear()
    desk.run(action="press", keys="enter")
    assert told == [] and acted == [1, 1]  # keys go to the window in front, wherever the bar is
    desk.backend.person = True  # who may be reaching for Stop
    desk.act(CLICK)
    assert told[-1] == "solid" and acted == [1, 1]


def test_an_action_that_cannot_be_recorded_does_not_run(desk):
    def full(event, **fields):
        raise OSError("disk full")

    desk.input._record = full
    assert desk.act(CLICK)["outcome"] == "refused" and desk.backend.played == []


# --------------------------------------------------------------------------------------------------- part of the way

@pytest.mark.parametrize("interrupt", [
    lambda d: setattr(d.backend, "person", True), lambda d: setattr(d, "gone", True), lambda d: d.input.stop(),
    lambda d: setattr(d, "who", "owner"),
])
def test_an_interrupted_drag_lets_go(desk, interrupt):
    def when_pressed():
        if ("button", "left") in desk.backend.held:
            interrupt(desk)

    desk.backend.on_play = when_pressed
    result = desk.run(action="drag", x=0.1, y=0.1, to_x=0.5, to_y=0.5)
    assert result["outcome"] == "indeterminate" and not desk.backend.held and desk.backend.closed == 1


def test_typing_stops_when_another_window_comes_to_the_front(desk):
    desk.backend.on_play = lambda: setattr(desk.backend, "front", 2)
    result = desk.run(action="type", text="x" * 100)
    assert result["outcome"] == "indeterminate" and result["characters_sent"] == live_input.TYPED_AT_ONCE
    assert "came to the front" in result["reason"]


ACTIONS = {
    "click": {"action": "click", "x": 0.5, "y": 0.5, "keys": "ctrl"}, "scroll": {"action": "scroll", "x": 0.5, "y": 0.5, "scroll_y": 1},
    "drag": {"action": "drag", "x": 0.1, "y": 0.1, "to_x": 0.5, "to_y": 0.5}, "type": {"action": "type", "text": "x" * 30},
    "press": {"action": "press", "keys": "ctrl+v"},
}
PASSWORDS = r"C:\apps\KeePassXC.exe"


def replaced(desk):
    desk.backend.front = 2
    desk.backend.window_at = lambda x, y: 2


def replaced_by_a_harmless_one(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500)), win(3, (0, 0, 900, 500))]
    desk.backend.front = 3
    desk.backend.window_at = lambda x, y: 3


def turns_sensitive(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500), PASSWORDS)]


def gets_a_sensitive_title(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500), title="Sign in to ContextBridge")]


def cannot_be_identified(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500), None)]


def is_gone(desk):
    desk.input._windows = lambda: []


def list_fails(desk):
    desk.input._windows = lambda: 1 / 0


def lookup_fails(desk):
    desk.backend.window_at = desk.backend.window_in_front = lambda *at: 1 / 0


def rights_unknown(desk):
    desk.backend.elevated = lambda window: 1 / 0


def gains_rights(desk):
    desk.backend.admin = True


CHANGES = (replaced, replaced_by_a_harmless_one, turns_sensitive, gets_a_sensitive_title, cannot_be_identified, is_gone,
           list_fails, lookup_fails, rights_unknown, gains_rights)


@pytest.mark.parametrize("change", CHANGES)
@pytest.mark.parametrize("name", ACTIONS)
def test_nothing_more_is_sent_once_the_window_has_changed(desk, name, change):
    at = []

    def once():
        if not at:
            at.append(len(desk.backend.played))
            change(desk)

    desk.backend.on_play = once
    result = desk.run(**ACTIONS[name])
    assert result["outcome"] == "indeterminate" and result["reason"] and not desk.backend.held
    after = desk.backend.played[at[0]:]
    assert all(e[0] in ("button", "key") and e[-1] is False for e in after), after  # only letting go
    assert "KeePass" not in result["reason"] and "Sign in" not in result["reason"]


@pytest.mark.parametrize("change", CHANGES[2:])
@pytest.mark.parametrize("name", ACTIONS)
def test_nothing_at_all_is_sent_when_it_is_so_from_the_start(desk, name, change):
    change(desk)
    assert desk.run(**ACTIONS[name])["outcome"] == "refused" and desk.backend.played == []


@pytest.mark.parametrize("name", ACTIONS)
@pytest.mark.parametrize("executable, title", [
    (r"C:\apps\chrome.exe", "Google Password Manager - Google Chrome"),
    (r"C:\apps\firefox.exe", "Passwords \u2014 Mozilla Firefox"),
    (r"C:\apps\msedge.exe", "Settings and 3 more pages - Personal - Microsoft\u200b Edge"),
    (r"C:\apps\Bitwarden.exe", "All items"),
])
def test_nothing_more_is_sent_once_a_password_page_is_open_there(desk, name, executable, title):
    before = win(1, (0, 0, 1000, 500), executable if "Bitwarden" not in executable else r"C:\apps\notepad.exe", title="New tab")
    windows = [before]
    desk.input._windows = lambda: list(windows)
    desk.backend.on_play = lambda: windows.__setitem__(0, win(1, (0, 0, 1000, 500), executable, title=title))
    assert desk.act(ACTIONS[name])["outcome"] == "indeterminate" and desk.backend.played and not desk.backend.held
    after_it_opened = [e for e in desk.backend.played[1:] if e[0] in ("button", "wheel", "text", "key") and e[-1] is not False]
    assert not after_it_opened
    desk.backend.played.clear()
    assert desk.act(ACTIONS[name])["outcome"] == "refused" and desk.backend.played == []


@pytest.mark.parametrize("name", ["click", "drag", "scroll"])
def test_the_taskbar_gets_nothing_more_once_it_would_name_a_private_window(desk, name):
    bar = win(1, (0, 0, 1000, 500), r"C:\Windows\explorer.exe", kind="Shell_TrayWnd", tool=True)
    windows = [bar]
    desk.input._windows = lambda: list(windows)
    desk.backend.on_play = lambda: windows.append(win(3, (0, 0, 9, 9), r"C:\apps\KeePassXC.exe", minimized=True))
    result = desk.act(ACTIONS[name])
    assert result["outcome"] == "indeterminate" and not desk.backend.held
    assert not [e for e in desk.backend.played if e[0] in ("button", "wheel") and e[-1] is not False]


def test_a_title_that_cannot_be_read_hides_the_taskbar_too():
    bar = win(1, (0, 0, 1000, 50), r"C:\Windows\explorer.exe", kind="Shell_TrayWnd", tool=True)
    assert Chooser(frozenset()).hidden([bar, win(2, (0, 50, 9, 99), unsure=True)]) == {1, 2}


@pytest.mark.parametrize("name", ["click", "drag", "scroll"])
def test_the_bar_lets_every_step_through_before_it_is_looked_under(desk, name):
    order = []
    desk.input._bar = lambda: SimpleNamespace(let_through=lambda: order.append("bar"), solid=lambda: None)
    look = desk.backend.window_at
    desk.backend.window_at = lambda x, y: order.append("look") or look(x, y)
    desk.backend.on_play = lambda: order.append("sent")
    assert desk.act(ACTIONS[name])["outcome"] == "completed"
    steps = "-".join(order).split("sent")
    assert order[0] == "bar" and all("bar" in step for step in steps[:-1])
    assert all(step.index("bar") < step.index("look") for step in steps[:-1] if "look" in step)


def test_what_follows_enter_or_tab_waits_for_the_next_check(desk):
    """Enter may open a prompt: nothing already on its way may reach it."""
    for key in "\n\t":
        desk.backend.played.clear()
        desk.backend.front = 1
        desk.backend.on_play = lambda: setattr(desk.backend, "front", 2) if desk.backend.played[-1][1][-1] in "\n\t" else None
        result = desk.run(action="type", text=f"ab{key}cd")
        assert [e[1] for e in desk.backend.played] == [f"ab{key}"]
        assert result["outcome"] == "indeterminate" and result["characters_sent"] == 3
    desk.backend.front, desk.backend.on_play = 1, None
    desk.backend.played.clear()
    text = "\n\n\tdef f():\n" + "x" * 25 + "\n"
    assert desk.run(action="type", text=text)["outcome"] == "completed"
    assert "".join(e[1] for e in desk.backend.played) == text
    assert "line breaks" in desk.run(action="type", text="\n" * 101)["reason"]


@pytest.mark.parametrize("name", ACTIONS)
def test_a_window_looked_up_before_each_step_is_one_in_the_picture(desk, name):
    shown = win(1, (0, 0, 1000, 500))
    for other in (replace(shown, uncaptured=True), replace(shown, cloaked=True), replace(shown, minimized=True),
                  win(1, (2000, 0, 2500, 500))):  # left out of captures, on another desktop or on another monitor
        desk.input._windows = lambda: [other]  # noqa: B023
        assert "isn't in your picture" in desk.act(ACTIONS[name])["reason"] and desk.backend.played == []
        now = [shown]
        desk.input._windows = lambda: list(now)  # noqa: B023
        desk.backend.on_play = lambda: now.__setitem__(0, other)  # noqa: B023
        assert desk.act(ACTIONS[name])["outcome"] == "indeterminate" and not desk.backend.held
        desk.backend.on_play = None
        desk.backend.played.clear()


@pytest.mark.parametrize("name, who", [("type", "focus"), ("press", "focus"), ("click", "holder"), ("drag", "holder"),
                                       ("scroll", "holder")])
@pytest.mark.parametrize("other", [2, 77])  # the password manager, and a window that isn't in the list
def test_the_window_windows_really_gives_the_input_to_counts_too(desk, name, who, other):
    setattr(desk.backend, who, other)
    assert "another window takes" in desk.act(ACTIONS[name])["reason"] and desk.backend.played == []
    setattr(desk.backend, who, 0)
    desk.backend.on_play = lambda: setattr(desk.backend, who, other)
    assert desk.act(ACTIONS[name])["outcome"] == "indeterminate" and not desk.backend.held


def test_a_drag_stops_when_the_window_it_began_in_turns_private_wherever_the_pointer_is(desk):
    began, under = win(1, (0, 0, 300, 500)), win(3, (300, 0, 1000, 500))
    windows = [began, under]
    desk.input._windows = lambda: list(windows)
    desk.backend.window_at = lambda x, y: 1 if x < 300 else 3

    def turns():
        if desk.backend.played[-1][0] == "move" and desk.backend.played[-1][1] >= 300:
            windows[0] = replace(began, title="Passwords \u2014 Mozilla Firefox")

    desk.backend.on_play = turns
    result = desk.act(ACTIONS["drag"])
    moved = [e for e in desk.backend.played if e[0] == "move" and e[1] >= 300]
    assert result["outcome"] == "indeterminate" and len(moved) == 1 and not desk.backend.held


@pytest.mark.parametrize("keys", ["ctrl+alt+shift+s", "shift+alt+ctrl+p", "altgr+shift+s", "win+ctrl+alt+shift+p"])
def test_stop_and_pause_are_for_the_person_only(desk, keys):
    assert "person at the computer" in desk.run(action="press", keys=keys)["reason"] and desk.backend.played == []


def test_a_wrong_key_name_is_not_repeated(desk):
    assert "hunter2" not in str(desk.run(action="press", keys="hunter2")) + str(desk.log)


def test_every_step_that_sends_is_looked_at_first(desk):
    for name, action in ACTIONS.items():
        order = []
        for look in ("window_at", "window_in_front"):
            def looked(*at, was=getattr(FakeBackend, look)):
                order.append("look")  # noqa: B023
                return was(desk.backend, *at)
            setattr(desk.backend, look, looked)
        desk.backend.on_play = lambda: order.append("sent")  # noqa: B023
        assert desk.act(action)["outcome"] == "completed"
        released = len([e for e in desk.backend.played if e[0] == "key" and e[-1] is False])  # always let go
        desk.backend.played.clear()
        unseen = sum(a == b == "sent" for a, b in zip(order, order[1:]))
        assert unseen <= released + (name == "click"), name  # and a click's own release


def test_an_action_ends_with_the_view_it_came_through(tmp_path, monkeypatch):
    backend, log = FakeBackend(), []
    worker = SimpleNamespace(running=True)
    sender = live.LiveSender(SimpleNamespace(), Chooser(frozenset()))
    monkeypatch.setattr(live.LiveSender, "backend", staticmethod(lambda: backend))
    monkeypatch.setattr(live.LiveSender, "windows", staticmethod(lambda: [win(1, (0, 0, 1000, 500))]))
    monkeypatch.setattr(live.LiveSender, "usable", staticmethod(lambda: True))
    access = SimpleNamespace(still_live=lambda session: None, prompt_open=False)
    session = SimpleNamespace(banner=None, actions=0)
    place = {"origin": {"x": 0, "y": 0}, "screen_width": 1000, "screen_height": 500}
    first, second = (sender._input(access, session, place, worker) for _ in range(2))
    first._pause = lambda s: None
    assert first._lock is second._lock  # one lets go of everything before the next begins
    backend.on_play = lambda: setattr(worker, "running", False)  # the worker crashed, or the connection was lost
    for name, action in ACTIONS.items():
        worker.running = True
        backend.played.clear()
        result = first.run(action, 1)
        assert result["outcome"] == "indeterminate" and "live view ended" in result["reason"] and not backend.held, name
        worker.running, lease = True, live.Lease()
        backend.played.clear()
        backend.on_play = lease.cancel  # the gateway gave up
        assert "nobody waits" in first.run(action, 1, lambda: lease.valid)["reason"] and backend.played, name  # noqa: B023
        assert not backend.held
        backend.on_play = lambda: setattr(worker, "running", False)
        assert not log


KEYS_TOO = ["type", "press", "scroll", "click"]  # the last with ctrl


def test_keys_go_only_to_the_window_that_was_in_front_in_the_picture(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500)), win(3, (0, 0, 900, 500))]
    for name in KEYS_TOO:
        assert desk.act(ACTIONS[name])["outcome"] == "completed"
        desk.backend.played.clear()
        for other in (3, 0, None, "1", True, 1.0):  # another window, and what a picture without a note would give
            assert "than in that picture" in desk.act(ACTIONS[name], front=other)["reason"] and desk.backend.played == []
    assert desk.act(CLICK, front=None)["outcome"] == "completed"  # its place was compared


def test_only_the_same_window_or_the_owner_of_a_menu_takes_the_input(desk):
    windows = [win(1, (0, 0, 900, 500)), win(3, (0, 0, 900, 500)), win(4, (0, 0, 900, 500), r"C:\\apps\\chat.exe")]
    desk.input._windows = lambda: windows
    for name, who in (("type", "focus"), ("press", "focus"), ("click", "holder"), ("scroll", "holder"), ("drag", "holder")):
        for other in (3, 4):  # of the same program, perhaps covered, or of another
            setattr(desk.backend, who, other)
            assert "another window takes" in desk.act(ACTIONS[name])["reason"] and desk.backend.played == []
        setattr(desk.backend, who, 0)
    desk.backend.holder = 3
    assert "another window takes" in desk.act(CLICK)["reason"]
    desk.backend.menu = 3  # its menu is open, and window 1 is that menu
    assert desk.act(CLICK)["outcome"] == "completed"
    desk.backend.holder = desk.backend.menu = 4
    assert "another window takes" in desk.act(CLICK)["reason"]


def test_during_a_drag_only_the_window_it_began_in_may_hold_the_mouse(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 300, 500)), win(3, (300, 0, 1000, 500))]
    desk.backend.window_at = lambda x, y: 1 if x < 300 else 3

    def hold(by):
        def later():
            pressed = ("button", "left", True) in desk.backend.played
            desk.backend.holder = by if pressed and desk.backend.held else 0
        desk.backend.played.clear()
        desk.backend.holder, desk.backend.on_play = 0, later
        return desk.act(ACTIONS["drag"])

    assert hold(1)["outcome"] == "completed"
    for menu in (0, 3):
        desk.backend.menu = menu
        refused = hold(3)  # also while the pointer is over that one
        moved = [e for e in desk.backend.played if e[0] == "move" and e[1] >= 300]
        assert refused["outcome"] == "indeterminate" and "another window takes" in refused["reason"] and not moved


def test_a_mere_move_is_checked_too(desk):
    assert "hidden from you" in desk.run(action="move", x=0.95, y=0.5)["reason"] and desk.backend.played == []


@pytest.mark.parametrize("step", range(14))
def test_a_drag_is_stopped_at_whichever_step_the_window_changes(desk, step):
    played = []

    def count():
        played.append(1)
        if len(played) == step + 1:
            turns_sensitive(desk)

    desk.backend.on_play = count
    result = desk.run(**ACTIONS["drag"])
    assert result["outcome"] == "indeterminate" and not desk.backend.held  # also when only the drop was left to do
    moves = [e for e in desk.backend.played if e[0] == "move"]
    assert len(moves) <= step + 1


def test_a_drag_may_not_cross_a_hidden_window_and_is_refused_before_it_starts(desk):
    desk.backend.window_at = lambda x, y: 2 if 200 < x < 400 else 1
    assert desk.run(**ACTIONS["drag"])["outcome"] == "refused" and desk.backend.played == []


def test_a_dragged_window_may_come_along(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 300, 100)), win(3, (0, 0, 900, 500))]
    held = lambda: ("button", "left") in desk.backend.held  # noqa: E731
    desk.backend.window_at = lambda x, y: 1 if held() or x < 150 else 3
    assert desk.run(**ACTIONS["drag"]) == {"outcome": "completed"}


def test_modifiers_and_the_wheel_need_an_allowed_window_in_front_too(desk):
    desk.backend.front = 2  # the password manager in front, and the pointer over another window
    for name in ("click", "scroll"):
        result = desk.run(**ACTIONS[name])
        assert result["outcome"] == "refused" and "in front is hidden" in result["reason"]
    assert desk.backend.played == []
    assert desk.run(**CLICK) == {"outcome": "completed"}  # a plain click goes only where the pointer is


@pytest.mark.parametrize("front", [3, 77, 0])  # another harmless window, an unknown one, none
@pytest.mark.parametrize("name, keys", [("scroll", None), ("click", "ctrl"), ("click", "ctrl+shift"), ("drag", "shift"),
                                        ("scroll", "ctrl")])
def test_the_window_in_front_may_not_change_although_the_one_under_the_pointer_stays(desk, name, keys, front):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500)), win(3, (0, 0, 900, 500))]
    at = []

    def once():
        if not at:
            at.append(len(desk.backend.played))
            desk.backend.front = front

    desk.backend.on_play = once
    result = desk.run(**{**ACTIONS[name], **({"keys": keys} if keys else {})})
    assert result == {"outcome": "indeterminate", "reason": "another window came to the front"}
    assert not desk.backend.held and all(e[-1] is False for e in desk.backend.played[at[0]:])


@pytest.mark.parametrize("name", ["scroll", "click", "drag"])
def test_the_window_under_the_pointer_may_not_change_although_the_one_in_front_stays(desk, name):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500)), win(3, (0, 0, 900, 500))]
    desk.backend.on_play = lambda: setattr(desk.backend, "window_at", lambda x, y: 3)
    result = desk.run(**ACTIONS[name])
    assert result == {"outcome": "indeterminate", "reason": "another window is there now"} and not desk.backend.held


def test_a_modified_click_may_bring_its_own_window_to_the_front(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500)), win(3, (0, 0, 900, 500))]
    desk.backend.front = 3  # and the click goes to window 1, behind it
    desk.backend.on_play = lambda: setattr(desk.backend, "front", 1) if ("button", "left") in desk.backend.held else None
    assert desk.run(action="click", x=0.5, y=0.5, keys="ctrl", double=True) == {"outcome": "completed"}
    assert desk.backend.played.count(("button", "left", True)) == 2


def test_what_typing_left_down_is_said(desk):
    desk.backend.stuck = True
    result = desk.run(**ACTIONS["type"])
    assert result["outcome"] == "indeterminate" and "still be held down" in result["reason"]
    desk.backend.let_go = lambda: 1 / 0
    assert "still be held down" in desk.run(**ACTIONS["type"])["reason"]


def test_a_window_list_that_was_cut_off_is_not_trusted(desk):
    desk.input._windows = lambda: [win(1, (0, 0, 900, 500))] * live_input.MAX_WINDOWS
    for action in ACTIONS.values():
        assert "couldn't tell" in desk.act(action)["reason"]
    assert desk.backend.played == []


def test_keys_that_change_the_window_in_front_still_work(desk):
    desk.backend.on_play = lambda: setattr(desk.backend, "front", 2) if len(desk.backend.held) == 2 else None
    assert desk.run(action="press", keys="alt+tab") == {"outcome": "completed"} and not desk.backend.held


@pytest.mark.parametrize("name", ["click", "drag", "press"])
def test_a_failed_release_is_tried_again_one_by_one_and_said(desk, name):
    tries, play = [], desk.backend.play

    def stuck(found):
        if any(e[-1] is False for e in found):
            tries.append(list(found))
            raise OSError("no")
        play(found)

    desk.backend.play = stuck
    result = desk.run(**ACTIONS[name])
    assert result["outcome"] == "indeterminate" and "still be held down" in result["reason"]
    assert desk.log[-1][0] == "live_input_ended" and "still be held down" in desk.log[-1][1]["reason"]
    assert len(tries) >= 2 and desk.backend.closed == 1


def test_one_stuck_key_does_not_keep_the_others_down(desk):
    play, ctrl = desk.backend.play, ("key", *KEYS["ControlLeft"], False)

    def picky(found):
        if ctrl in found:
            raise OSError("no")
        play(found)

    desk.backend.play = picky
    desk.backend.on_play = lambda: turns_sensitive(desk) if ("button", "left") in desk.backend.held else None
    result = desk.run(**ACTIONS["click"])
    assert "still be held down" in result["reason"]
    assert ("button", "left") not in desk.backend.held and desk.backend.held == {ctrl[:-1]}


def test_input_that_failed_on_its_way_is_not_called_refused(desk):
    def half(found):
        desk.backend.played += found[:1]
        if found and found[-1][-1] is True:
            raise OSError("Windows did not take 1 of 2 input events")

    desk.backend.play = half
    assert desk.run(**ACTIONS["press"])["outcome"] == "indeterminate" and not desk.backend.held


def test_stop_reaches_an_action_that_is_running(desk):
    desk.input._pause = lambda s: time.sleep(0.02)
    done = []
    thread = threading.Thread(target=lambda: done.append(desk.run(action="type", text="x" * 2000)))
    thread.start()
    time.sleep(0.1)
    began = time.monotonic()
    desk.input.stop()
    thread.join(5)
    assert time.monotonic() - began < 0.25 and done[0]["outcome"] == "indeterminate"


# ------------------------------------------------------------------------------------------------------------ the log

def test_the_log_says_what_happened_but_not_what_was_typed(desk):
    desk.run(action="type", text="hunter2")
    desk.run(action="press", keys="h")
    desk.run(action="press", keys="shift+2")
    desk.run(action="press", keys="ctrl+s")
    assert [e for e, _ in desk.log] == ["live_input_started", "live_input_ended"] * 4
    said = json.dumps(desk.log)
    assert "hunter2" not in said and '"KeyH"' not in said and "Digit2" not in said
    assert desk.log[0][1]["characters"] == 7 and "notepad.exe" in desk.log[0][1]["program"]
    assert desk.log[6][1]["keys"] == "ControlLeft+KeyS" and desk.log[2][1]["keys"] == "one character"
    assert describe({"action": "press", "keys": "enter"})["keys"] == "Enter"


# ------------------------------------------------------------------------------------------------- policy and scopes

def test_control_is_off_unless_the_device_turns_it_on(tmp_path):
    assert "live_act" not in available_tools(policy(tmp_path))
    assert "live_act" in available_tools(policy(tmp_path, control=True))
    with pytest.raises(PolicyError, match="can't see"):
        policy(tmp_path, enabled=False, control=True)


def test_control_needs_every_scope():
    assert set(required_scopes("live_act")) == CONTROL_SCOPES
    assert not {"desktop:act", "desktop:app_act"} & set(LEGACY_SCOPES)
    asking = {"level": "desktop", "mode": " Control "}
    assert set(required_scopes("request_desktop_access", asking)) == {"desktop:consent_request", *CONTROL_SCOPES}
    assert "desktop:act" not in required_scopes("request_desktop_access", {"level": "desktop"})
    assert required_scopes("request_desktop_access", {"mode": "everything"}) == ()
    for missing in ("desktop:act", "desktop:app_act", "computer:execute"):
        for tool, args in (("live_act", {}), ("request_desktop_access", asking)):
            with pytest.raises(HostScopeDenied, match=missing):
                host_authorize(tool, args, ceiling=set(ALL_SCOPES) - {missing}, authorized=ALL_SCOPES)


@pytest.mark.parametrize("lost, ends", [("desktop:act", True), ("desktop:app_act", True), ("computer:execute", True),
                                        ("computer:read", False)])
def test_taking_a_permission_away_ends_control(tmp_path, lost, ends):
    from contextbridge.oauth.store import OAuthStore

    store = OAuthStore(tmp_path / "oauth.json")
    store.save_client({"client_id": "c", "client_name": "A", "redirect_uris": []})
    store.save_code("code", {"client_id": "c", "expires_at": time.time() + 60})
    scopes = ["computer:read", "desktop:consent_request", *CONTROL_SCOPES]
    grant, _, _ = store.create_grant(client_id="c", scopes=scopes, devices=["d"], resource=None, code="code",
                                     access_seconds=60, refresh_seconds=60)
    told = []
    store.add_revoke_listener(told.extend)
    store.set_device_scopes(grant, {"d": [s for s in scopes if s != lost]}, changes=["x"])
    assert bool(told) is ends


def test_the_person_is_told_that_it_is_about_control(tmp_path):
    ui = FakeUI()
    engine = Engine(policy(tmp_path, control=True), transfer_dir=tmp_path / "state", consent_ui=ui)
    with pytest.raises(PolicyViolation, match="level: desktop"):
        engine.access.levels["application"] = True
        engine.execute("request_desktop_access", {"reason": "x", "mode": "control"})
    granted = engine.execute("request_desktop_access", {"reason": "x", "mode": "control", "level": "desktop"})
    prompt = ui.prompts[0]
    assert granted["mode"] == "control" and prompt.allow_label == "Allow control" and "control" in prompt.title
    assert "USE YOUR MOUSE AND KEYBOARD" in prompt.text and "is controlling this computer" in ui.text()
    with pytest.raises(PolicyViolation, match="mode: control"):  # neither widens nor narrows without a new prompt
        engine.execute("request_desktop_access", {"reason": "x", "level": "desktop"})
    with pytest.raises(PolicyViolation, match="own connection"):  # not as an ordinary call to the device
        engine.execute("live_act", {})
    engine.shutdown()
    view_only = Engine(policy(tmp_path), transfer_dir=tmp_path / "state2", consent_ui=FakeUI())
    with pytest.raises(PolicyViolation, match="live.control"):
        view_only.execute("request_desktop_access", {"reason": "x", "mode": "control", "level": "desktop"})
    view_only.shutdown()


# ------------------------------------------------------------------------------------------- the whole way, over WebRTC

@pytest.fixture
def desktop(remote, monkeypatch):  # noqa: F811
    """The remote computer's mouse, keyboard and windows; its screen stays the same."""
    remote.backend = FakeBackend()
    monkeypatch.setattr(live.LiveSender, "source", "pattern")
    monkeypatch.setattr(live.LiveSender, "backend", staticmethod(lambda: remote.backend))
    monkeypatch.setattr(live.LiveSender, "windows", staticmethod(lambda: [win(1, (0, 0, 640, 360))]))
    monkeypatch.setattr(live.LiveSender, "usable", staticmethod(lambda: True))
    return remote


def test_through_a_gateway_and_an_agent(tmp_path, workspace, desktop):
    async def run():
        async with (gateway(tmp_path) as gw,
                    connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES,
                                    desktop={"live": {"enabled": True, "control": True, "max_fps": 10}}) as env,
                    mcp(gw) as client):
            async def call(tool, **args):
                return json.loads((await client.call_tool(tool, {"device": DEVICE, **args})).content[-1].text)

            async def refused(match, **args):
                with pytest.raises(Exception, match=match):
                    await call("live_act", **args)

            click = {"action": "click", "x": 320, "y": 180}
            await refused("live_view first", frame=1, **click)
            await call("request_desktop_access", reason="Look", level="desktop")
            seen = await call("live_view")
            assert seen["mode"] == "view"
            await refused("consent_required: .*viewing only", frame=seen["frame"], **click)
            await call("end_desktop_access", reason="task_complete")
            await refused("live_view first", frame=seen["frame"], **click)
            with pytest.raises(Exception, match="consent_required"):
                await call("live_view")

            await call("request_desktop_access", reason="Fix it", level="desktop", mode="control")
            seen = await call("live_view")
            assert seen["mode"] == "control"
            after = await call("live_act", frame=seen["frame"], **click)
            assert after["frame"] and desktop.backend.played[0] == ("move", 320, 180)
            assert ("button", "left", True) in desktop.backend.played and not desktop.backend.held
            await call("live_act", frame=after["frame"], action="type", type_text="hunter2")
            assert desktop.backend.played[-1] == ("text", "hunter2")

            desktop.backend.front = 5  # not the one that the picture says was in front
            await refused("in front", frame=after["frame"], action="type", type_text="x")
            desktop.backend.front = 1

            await refused("given recently", frame=999, **click)
            await refused("outside the picture", frame=after["frame"], action="click", x=640, y=0)
            await refused("unknown key", frame=after["frame"], action="press", keys="hyper")
            desktop.backend.person = True
            await refused("refused: the person at the computer", frame=after["frame"], **click)
            desktop.backend.person = False
            env.agent.engine.live.owner_in_control = lambda: True
            await refused("remote desktop", frame=after["frame"], **click)
            env.agent.engine.live.owner_in_control = lambda: False

            count = len(desktop.backend.played)
            await asyncio.to_thread(desktop.stop, "stop_button")
            began = time.monotonic()
            await refused("live_unavailable|refused|indeterminate|consent", frame=after["frame"], **click)
            assert len(desktop.backend.played) == count and time.monotonic() - began < 8

        device = events(env.config.audit_path)
        assert [e["action"] for e in device if e["event"] == "live_input_started"] == ["click", "type"]
        ended = [e for e in device if e["event"] == "desktop_access_ended"]
        assert [(e["reason"], e.get("why")) for e in ended] == [("client", "task_complete"), ("stop_button", None)]
        assert any(e.get("why") == "task_complete" for e in events(gw.audit_path))
        assert "hunter2" not in gw.audit_path.read_text() + env.config.audit_path.read_text()

    asyncio.run(run())


def test_an_action_decided_on_an_old_picture_is_refused(tmp_path, workspace, desktop, monkeypatch):
    monkeypatch.setattr(live.LiveSender, "source", "pattern:1.5")  # the whole screen changes colour

    async def run():
        async with (gateway(tmp_path) as gw,
                    connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES,
                                    desktop={"live": {"enabled": True, "control": True, "max_fps": 10}}), mcp(gw) as client):
            await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "x", "level": "desktop", "mode": "control"})
            seen = json.loads((await client.call_tool("live_view", {"device": DEVICE})).content[-1].text)
            await client.call_tool("live_view", {"device": DEVICE, "after_frame": seen["frame"], "wait_seconds": 5})
            with pytest.raises(Exception, match="changed there since"):
                await client.call_tool("live_act", {"device": DEVICE, "frame": seen["frame"], "action": "click", "x": 9, "y": 9})
            assert desktop.backend.played == []

    asyncio.run(run())


def test_plan_covers_every_action():
    for action in live_input.ACTIONS:
        points, steps = plan({"action": action, "x": 0.1, "y": 0.1, "to_x": 0.2, "to_y": 0.2, "scroll_y": 1,
                              "text": "x", **({"keys": "ctrl+a"} if action == "press" else {})})
        assert steps and bool(points) is (action not in ("type", "press"))


def test_an_ai_waits_while_the_owner_has_or_is_given_control():
    from types import SimpleNamespace

    from contextbridge.computer.remote_desktop import RemoteDesktop

    def in_control(session, playing=None):
        return RemoteDesktop.in_control.fget(SimpleNamespace(_input=playing, _session=session))

    assert not in_control(None) and in_control(None, playing=object())
    assert in_control(SimpleNamespace(control=True, reason="")) and not in_control(SimpleNamespace(control=False, reason=""))
    assert not in_control(SimpleNamespace(control=True, reason="disconnected"))


def test_a_change_of_colour_alone_counts_as_a_change():
    """Blue to red, almost equally bright: missed on Thanatos while only brightness was compared."""
    from types import SimpleNamespace

    from PIL import Image

    from contextbridge.computer.live_worker import Newest

    def frame(button, noise=0):
        picture = Image.new("RGB", (400, 400), (255 - noise,) * 3)
        picture.paste(tuple(c - noise if c > noise else c for c in button), (120, 172, 280, 228))
        return SimpleNamespace(width=400, height=400, reformat=lambda width, height, format: SimpleNamespace(
            to_image=lambda: picture.resize((width, height))))

    blue, red = (0x4A, 0xA3, 0xFF), (0xFF, 0x4A, 0x4A)
    newest = Newest()
    newest.take(frame(blue))
    newest.give(newest.now)
    newest.take(frame(blue, noise=10))  # the encoder's own noise is no change
    assert newest.change == 1 and newest.objection(1, CLICK) is None
    newest.take(frame(red))
    assert newest.change == 2 and "changed there" in newest.objection(1, CLICK)
    assert newest.objection(1, {**CLICK, "x": 0.05, "y": 0.05}) is None  # elsewhere nothing changed


def test_rejected_text_reaches_no_log(tmp_path, workspace, desktop):
    """The error about a wrong argument repeats it, and FastMCP logs that error too."""
    seen = []

    class Everything(logging.Handler):
        def emit(self, record):
            seen.append(logging.Formatter("%(message)s").format(record))

    logger, handler = logging.getLogger("fastmcp.server.server"), Everything()
    logger.addHandler(handler)

    async def run():
        async with (gateway(tmp_path) as gw,
                    connected_agent(tmp_path, workspace, gw, host_scopes=ALL_SCOPES,
                                    desktop={"live": {"enabled": True, "control": True}}) as env,
                    mcp(gw) as client):
            for tool, args in (("live_act", {"frame": 1, "action": "type", "type_text": ["hunter2"]}),
                               ("live_act", {"frame": "hunter2", "action": "hunter2"}),
                               ("live_act", {"frame": 1, "action": "type", "hunter2": "hunter2"}),
                               ("write_file", {"path": "x", "content": ["hunter2"]})):
                with pytest.raises(Exception, match="validation error"):
                    await client.call_tool(tool, {"device": DEVICE, **args})
            log = gw.audit_path.read_text()
            assert "hunter2" not in log + env.config.audit_path.read_text() and "type_text (string_type)" in log
            assert [e["event"] for e in events(gw.audit_path)].count("failed") == 4

    try:
        asyncio.run(run())
    finally:
        logger.removeHandler(handler)
    assert len(seen) == 4 and "hunter2" not in "".join(seen)


def test_the_device_hears_while_an_action_is_waited_for(monkeypatch):
    """The gateway's side says so every half second, and that it gave up; the device's side passes it on."""
    monkeypatch.setattr(live_worker, "ACT_SECONDS", 1.3)
    newest = live_worker.Newest()
    newest._given[4] = live_worker.Picture(None, None, 1, 77, 0)
    newest.now = live_worker.Picture(object(), None, 1, 77, time.monotonic() + 60)
    newest.objection = lambda number, action: None
    sent, said = [], []
    channel = SimpleNamespace(readyState="open", send=sent.append)
    command = {"id": 9, "frame": 4, "action": {"action": "press", "keys": "a"}}
    result = asyncio.run(live_worker._act(SimpleNamespace(connectionState="connected"), newest, channel, {}, command))
    assert result["result"]["outcome"] == "indeterminate"
    for raw in sent:
        live_worker._hand_over(raw, said.append)
    assert said == [{"input": 9, "action": command["action"], "front": 77}, {"beat": 9}, {"beat": 9}, {"cancel": 9}]


def test_word_about_one_action_does_not_keep_another_going(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(live.time, "monotonic", lambda: now[0])
    first, second = live.Lease(), live.Lease()
    now[0] += 2
    second.renew()
    now[0] += 1
    assert not first.valid and second.valid
    first.renew()  # too late
    assert not first.valid


def test_each_action_has_its_own_lease():
    """Through a worker's messages: what the gateway says about the second doesn't renew the first."""
    worker = live.Worker.__new__(live.Worker)
    worker._replies, worker._inputs, worker._leases, worker.figures = queue.Queue(), queue.Queue(8), {}, {}
    lines = [{"input": 1, "action": {}, "front": 1}, {"input": 2, "action": {}, "front": 1}, {"beat": 2}, {"cancel": 1},
             {"beat": 1}, {"beat": 99}]
    worker._tree = SimpleNamespace(proc=SimpleNamespace(stdout=io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in lines))))
    worker._read()
    assert not worker._leases[1].valid and worker._leases[2].valid


def test_a_picture_brings_the_window_that_was_in_front_with_it():
    """Through the encoder, the packets of the connection and the decoder, whatever it shows."""
    import av
    from aiortc.codecs.h264 import H264Decoder, H264Encoder, h264_depayload
    from aiortc.jitterbuffer import JitterFrame
    from PIL import Image

    from contextbridge.computer.stream_worker import Encoder

    encoder, decoder, newest = Encoder(320, 180, 5, 400), H264Decoder(), live_worker.Newest()
    for n, front in enumerate((1, 0, 2**40 + 3, 65536, 65536)):
        for _, data in encoder.encode(av.VideoFrame.from_image(Image.new("RGB", (320, 180), (90, 9, 9))), key=n == 3, kbit=400):
            packets = H264Encoder._packetize(H264Encoder._split_bitstream(live_worker.with_front(data, front)), max_payload_size=1100)
            frame, = decoder.decode(JitterFrame(data=b"".join(h264_depayload(p) for p in packets), timestamp=n * 3000))
            newest.take(frame)
            assert newest.now.front == front
            number = newest.give(newest.now)
            assert number == min(n + 1, 4) and newest.given(number).front == front and newest.change == 1  # though it looks the same
    assert live_worker.front_of(SimpleNamespace(side_data={})) == 0 and live_worker.with_front(b"no slice", 5) == b"no slice"


def test_a_picture_and_its_number_cannot_come_apart(monkeypatch):
    """Another picture arrives while one is being given out."""
    newest = live_worker.Newest()
    one, other = (live_worker.Picture(name, name, n, n, time.monotonic()) for n, name in ((1, "one"), (2, "other")))
    newest.now = one
    give = newest.give
    newest.give = lambda picture: setattr(newest, "now", other) or give(picture)
    monkeypatch.setattr(live_worker, "_jpeg", lambda frame: newest.now and str(frame).encode())
    connected = SimpleNamespace(connectionState="connected")
    for picture in (one, other):
        object.__setattr__(picture, "frame", type("F", (str,), {"width": 9, "height": 9})(picture.small))
    got = asyncio.run(live_worker._view(connected, newest, {}))
    assert base64.b64decode(got["image"]["data"]) == b"one" and newest.given(got["frame"]).front == 1
    after = asyncio.run(live_worker._view(connected, newest, {"after": got["frame"], "wait": 5}))
    assert after["changed"] and base64.b64decode(after["image"]["data"]) == b"other"  # at once


def test_a_cancelled_lease_stays_so_whatever_else_looks_at_it(monkeypatch):
    lease, looking, go_on = live.Lease(), threading.Event(), threading.Event()
    was = time.monotonic

    def slow():
        if threading.current_thread() is thread:
            looking.set()
            go_on.wait(5)
        return was()

    thread = threading.Thread(target=lambda: lease.valid)
    monkeypatch.setattr(live.time, "monotonic", slow)
    thread.start()
    looking.wait(5)
    cancelling = threading.Thread(target=lease.cancel)
    cancelling.start()
    go_on.set()
    thread.join()
    cancelling.join()
    lease.renew()
    assert not lease.valid


def test_an_action_whose_caller_is_gone_ends_its_view():
    stopped, asked = threading.Event(), threading.Event()
    worker = SimpleNamespace(running=True, ask=lambda *a: asked.set() or stopped.wait(5), stop=stopped.set)
    views = live.LiveViews(SimpleNamespace())
    views._connection = lambda device: None
    views._views["me", "pc"] = live._View(worker, 0, {"mode": "control"}, None, {"width": 9, "height": 9})

    async def run():
        calling = asyncio.create_task(views.act("pc", 1, {"action": "press", "keys": "a"}))
        await asyncio.to_thread(asked.wait, 5)
        calling.cancel()
        with pytest.raises(asyncio.CancelledError):
            await calling
        assert await asyncio.to_thread(stopped.wait, 5)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(live, "current_call", lambda: SimpleNamespace(transfer_owner="me"))
        patch.setattr(live, "mark_started", lambda **fields: None)
        asyncio.run(run())


@pytest.mark.parametrize("script, noted", [
    ([1, 1, 1], [1, 2, 3]),
    ([0, 2, 1], [0, 0, 3]),  # one kept back: what comes out next is not surely the newest
    ([0, "other", 1], [2, 3]),  # the encoder failed with the first kept back; another took over with the second
    ([0, 1, 1], [0, 0]),  # always one behind: never certain
])
def test_a_note_goes_only_with_the_picture_it_was_taken_with(monkeypatch, script, noted):
    from PIL import Image

    from contextbridge.computer import stream_worker

    class Slow:
        size, name = (64, 64), "first"

        def __init__(self, *args):
            pass

        def encode(self, frame, key, kbit):
            step = script.pop(0)
            if step == "other":
                self.name, step = "second", 1
            return [(False, b"\x00\x00\x01\x65picture")] * step

    monkeypatch.setattr(stream_worker, "Encoder", Slow)
    fronts, sent, ended = iter(range(1, 9)), [], threading.Event()

    def picture():
        if not script:
            raise EOFError
        image = Image.new("RGB", (64, 64))
        image.info["front"] = next(fronts)
        return image

    capturer = live_worker.Capturer(picture, 1000, 400, lambda data, stamp: sent.append(data), lambda why: ended.set())
    capturer.start()
    assert ended.wait(5)
    found = [int(data.split(live_worker._FRONT)[1].split(b"\x80")[0]) if live_worker._FRONT in data else 0 for data in sent]
    assert found == noted


def test_a_blanked_window_is_not_noted_as_seen():
    bar = win(2, (0, 0, 40, 40), r"C:\apps\KeePassXC.exe")
    screen = Fake(win(1, (0, 0, 40, 40)), bar)
    chooser = Chooser(frozenset(), frozenset({"keepassxc"}))
    whole = screen.whole
    whole.chooser = chooser
    assert whole.picture() is not None and not whole.shows(1)  # just opened: blanked in full, with what lies over it
    screen.shows(after=2)
    assert whole.shows(1) and not whole.shows(2) and not whole.shows(77)
