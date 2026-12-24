"""Milestone 2.2: get_desktop_session and lock_screen (docs/phase-2-desktop-design.md)."""

from __future__ import annotations

import os
import subprocess
from dataclasses import replace
from types import SimpleNamespace

import pytest

from contextbridge.computer import desktop
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    needs_explicit_authorization,
    required_scopes,
)
from contextbridge.computer.desktop import (
    DesktopUnavailable,
    describe_linux_session,
    describe_windows_session,
    get_desktop_session,
    lock_screen,
    parse_loginctl,
    windows_lock_state,
)
from contextbridge.computer.dispatch import Engine, available_tools
from contextbridge.computer.policy import PolicyViolation
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_DESKTOP_LOCK,
    SCOPE_DESKTOP_OBSERVE,
    SCOPE_READ,
)

WINDOWS_ONLY = pytest.mark.skipif(os.name != "nt", reason="Windows session APIs")


def _windows(**changes):
    values = dict(
        session_id=2, console_session_id=2, window_station="WinSta0", interactive=True, connect_state="active",
        protocol="console", locked=False, input_desktop="Default",
        monitors=[{"left": 0, "top": 0, "width": 1920, "height": 1080, "primary": True}],
        dpi_aware=False, build=22631, ui_automation=False, ocr=True,
    )
    values.update(changes)
    return describe_windows_session(**values)


# ------------------------------------------------------------------------------------------- authorization

def test_session_needs_desktop_observe_and_explicit_gateway_authorization():
    tool = "get_desktop_session"
    assert required_scopes(tool) == (SCOPE_DESKTOP_OBSERVE,)
    assert needs_explicit_authorization(tool)
    with pytest.raises(HostScopeDenied):
        host_authorize(tool, {}, ceiling=LEGACY_SCOPES, authorized=None)
    with pytest.raises(HostScopeDenied, match="desktop:observe"):
        host_authorize(tool, {}, ceiling=LEGACY_SCOPES, authorized=[SCOPE_READ])
    with pytest.raises(HostScopeDenied, match="desktop:observe"):
        host_authorize(tool, {}, ceiling=[SCOPE_READ], authorized=[SCOPE_DESKTOP_OBSERVE])
    assert host_authorize(tool, {}, ceiling=LEGACY_SCOPES, authorized=[SCOPE_DESKTOP_OBSERVE]) == {}
    # list_windows keeps its pre-phase-2 compatibility.
    assert not needs_explicit_authorization("list_windows")


def test_lock_needs_its_own_scope_which_no_existing_grant_has():
    assert SCOPE_DESKTOP_LOCK in ALL_SCOPES and SCOPE_DESKTOP_LOCK not in LEGACY_SCOPES
    assert required_scopes("lock_screen") == (SCOPE_DESKTOP_LOCK,)
    assert needs_explicit_authorization("lock_screen")
    # A grant that can observe the desktop cannot lock it.
    with pytest.raises(HostScopeDenied, match="desktop:lock"):
        host_authorize("lock_screen", {}, ceiling=ALL_SCOPES, authorized=[SCOPE_DESKTOP_OBSERVE])
    # Nor can a device whose own scope list (default: the legacy scopes) leaves it out.
    with pytest.raises(HostScopeDenied, match="desktop:lock"):
        host_authorize("lock_screen", {}, ceiling=LEGACY_SCOPES, authorized=[SCOPE_DESKTOP_LOCK])
    with pytest.raises(HostScopeDenied):
        host_authorize("lock_screen", {}, ceiling=ALL_SCOPES, authorized=None)
    assert host_authorize("lock_screen", {}, ceiling=ALL_SCOPES, authorized=[SCOPE_DESKTOP_LOCK]) == {}


def test_tools_need_the_host_policy(make_policy, monkeypatch):
    off = make_policy()
    assert not {"get_desktop_session", "lock_screen"} & available_tools(off)
    on = make_policy(desktop={"observe": True})
    monkeypatch.setattr(desktop, "lock_supported", lambda: True)
    assert {"get_desktop_session", "lock_screen"} <= available_tools(replace(on, windows=True))
    assert "lock_screen" not in available_tools(replace(on, windows=False))
    monkeypatch.setattr(desktop, "lock_supported", lambda: False)
    assert "lock_screen" not in available_tools(replace(on, windows=True))
    assert "get_desktop_session" in available_tools(replace(on, windows=False))


def test_engine_refuses_without_host_policy(make_policy, tmp_path):
    engine = Engine(make_policy(), transfer_dir=tmp_path / "state")
    for tool in ("get_desktop_session", "lock_screen"):
        with pytest.raises(PolicyViolation):
            engine.execute(tool, {})


def test_default_denied_without_touching_the_session(monkeypatch):
    def boom():
        raise AssertionError("touched the session")

    for name in ("_windows_session", "_linux_session", "_lock_workstation", "_windows_lock"):
        monkeypatch.setattr(desktop, name, boom)
    with pytest.raises(PermissionError, match="disabled"):
        get_desktop_session()
    with pytest.raises(PermissionError, match="disabled"):
        lock_screen()
    with pytest.raises(PermissionError, match="disabled"):
        lock_screen(authorized="yes")


def test_engine_rejects_arguments(make_policy, tmp_path, monkeypatch):
    monkeypatch.setattr(desktop, "_linux_session", lambda: {"platform": "linux"})
    monkeypatch.setattr(desktop, "_windows_session", lambda: {"platform": "windows"})
    engine = Engine(make_policy(desktop={"observe": True}), transfer_dir=tmp_path / "state")
    assert engine.execute("get_desktop_session", {})["platform"] in ("linux", "windows")
    with pytest.raises(Exception, match="Invalid arguments"):
        engine.execute("get_desktop_session", {"verbose": True})


# ------------------------------------------------------------------------------------------- Windows rules

def test_windows_usable_console_session():
    result = _windows()
    assert result["usable"] is True and "reason" not in result
    assert result["connection"] == "console" and result["remote"] is False
    assert result["secure_desktop"] is False
    assert result["backends"]["capture"] == {"available": True, "engine": "gdi", "enabled": False}
    assert result["backends"]["input"]["enabled"] is False
    assert result["backends"]["lock"] == {"available": True, "engine": "LockWorkStation", "enabled": True}
    assert result["backends"]["ocr"]["available"] is True
    assert result["backends"]["accessibility"] == {
        "available": False, "reason": f"comtypes is not installed; {desktop.INSTALL_READING}",
        "engine": "ui_automation", "enabled": False,
    }


def test_windows_session_zero_is_not_interactive():
    result = _windows(session_id=0, console_session_id=1, window_station="Service-0x0-3e7$", interactive=False,
                      protocol=None, input_desktop=None, monitors=[])
    assert result["usable"] is False
    assert "session 0" in result["reason"]
    assert result["secure_desktop"] is False
    assert result["backends"]["lock"]["available"] is False
    assert result["backends"]["capture"]["available"] is False


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"locked": True, "input_desktop": None}, "locked"),
        ({"input_desktop": None}, "secure desktop"),
        ({"input_desktop": "Winlogon"}, "'Winlogon' desktop"),
        ({"connect_state": "disconnected"}, "disconnected"),
        ({"interactive": False, "window_station": "Other"}, "window station"),
    ],
)
def test_windows_unusable_sessions_say_why(changes, reason):
    result = _windows(**changes)
    assert result["usable"] is False
    assert reason in result["reason"]
    assert result["backends"]["capture"]["available"] is False
    assert reason in result["backends"]["capture"]["reason"]


def test_windows_secure_desktop_flag():
    assert _windows(input_desktop=None)["secure_desktop"] is True
    assert _windows(input_desktop="Winlogon")["secure_desktop"] is True
    assert _windows(input_desktop="default")["secure_desktop"] is False


def test_windows_remote_desktop_and_console_fallback():
    rdp = _windows(session_id=3, protocol="rdp")
    assert rdp["connection"] == "rdp" and rdp["remote"] is True and rdp["usable"] is True
    unknown = _windows(session_id=3, console_session_id=1, protocol=None)
    assert unknown["connection"] is None and unknown["remote"] is None
    assert _windows(protocol=None)["connection"] == "console"


def test_windows_old_builds_have_no_ocr():
    assert _windows(build=9600)["backends"]["ocr"]["available"] is False
    assert "contextbridge[desktop]" in _windows(ocr=False)["backends"]["ocr"]["reason"]


def test_windows_lock_state():
    assert windows_lock_state(0, (10, 0)) is True
    assert windows_lock_state(1, (10, 0)) is False
    assert windows_lock_state(-1, (10, 0)) is None
    # Windows 7 reports the two values the other way round: not trusted.
    assert windows_lock_state(0, (6, 1)) is None
    assert windows_lock_state(1, (6, 1)) is None


def _info_ex(*dwords):
    return b"".join(int(v).to_bytes(4, "little", signed=True) for v in dwords) + bytes(212)


def test_session_flags_follow_the_aligned_layout():
    # Bytes read from Thanatos (Windows 10 19044), unlocked console session 1: Level, padding, SessionId,
    # SessionState (0 = active), SessionFlags (1 = unlocked). Reading offset 12 took the state for the flags
    # and reported every active session as locked.
    unlocked = _info_ex(1, 0, 1, 0, 1, 7274563)
    assert desktop.session_flags(unlocked, 1) == 1
    assert windows_lock_state(desktop.session_flags(unlocked, 1), (10, 0)) is False
    locked = _info_ex(1, 0, 1, 0, 0)
    assert windows_lock_state(desktop.session_flags(locked, 1), (10, 0)) is True
    # Another session's answer, another level, or a short buffer gives no answer rather than a guess.
    assert desktop.session_flags(unlocked, 2) is None
    assert desktop.session_flags(_info_ex(2, 0, 1, 0, 1), 1) is None
    assert desktop.session_flags(unlocked[:16], 1) is None
    assert desktop.session_flags(None, 1) is None


def test_windows_lock_calls_lock_workstation_once(monkeypatch):
    calls = []
    monkeypatch.setattr(desktop, "_windows_session", lambda: _windows())
    monkeypatch.setattr(desktop, "_lock_workstation", lambda: calls.append("lock"))
    assert desktop._windows_lock() == {"outcome": "completed", "locked": True, "already_locked": False}
    assert calls == ["lock"]


def test_windows_lock_already_locked_does_nothing(monkeypatch):
    monkeypatch.setattr(desktop, "_windows_session", lambda: _windows(locked=True, input_desktop=None))
    monkeypatch.setattr(desktop, "_lock_workstation", lambda: pytest.fail("locked twice"))
    assert desktop._windows_lock()["already_locked"] is True


def test_windows_lock_refuses_without_interactive_session(monkeypatch):
    monkeypatch.setattr(desktop, "_windows_session", lambda: _windows(session_id=0, interactive=False))
    monkeypatch.setattr(desktop, "_lock_workstation", lambda: pytest.fail("locked session 0"))
    with pytest.raises(DesktopUnavailable, match="session 0"):
        desktop._windows_lock()


def test_lock_screen_is_windows_only(monkeypatch):
    monkeypatch.setattr(desktop, "lock_supported", lambda: False)
    monkeypatch.setattr(desktop, "_windows_lock", lambda: pytest.fail("locked"))
    with pytest.raises(DesktopUnavailable, match="Windows only"):
        lock_screen(authorized=True)


@WINDOWS_ONLY
def test_real_windows_session_query():
    # Reads session state only; never locks (CI runners may or may not have an interactive session).
    result = get_desktop_session(authorized=True)
    assert result["platform"] == "windows"
    assert isinstance(result["session_id"], int)
    assert isinstance(result["interactive"], bool)
    assert result["locked"] in (True, False, None)
    assert set(result["backends"]) == {"capture", "input", "ocr", "accessibility", "lock"}
    assert result["usable"] is ("reason" not in result)
    assert len(result["monitors"]) <= desktop._MAX_MONITORS
    for monitor in result["monitors"]:
        assert monitor["width"] > 0 and monitor["height"] > 0


# --------------------------------------------------------------------------------------------- Linux rules

def test_linux_headless():
    result = describe_linux_session({}, {}, modules=set(), tools=set())
    assert result["graphical"] is False and result["usable"] is False
    assert "no graphical session" in result["reason"]
    assert result["backends"]["lock"]["available"] is False


def test_linux_x11_with_backends():
    env = {"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11", "XDG_CURRENT_DESKTOP": "XFCE", "XDG_SESSION_ID": "2"}
    login = {"Type": "x11", "Active": "yes", "Remote": "no", "LockedHint": "no"}
    result = describe_linux_session(env, login, modules={"Xlib", "gi"}, tools={"wmctrl", "tesseract"})
    assert result["usable"] is True and result["session_type"] == "x11" and result["desktop"] == "XFCE"
    assert result["remote"] is False and result["locked"] is False and result["active"] is True
    backends = result["backends"]
    assert backends["capture"] == {"available": True, "engine": "xlib", "enabled": False}
    assert backends["input"]["available"] is True
    assert backends["ocr"]["available"] is True and backends["accessibility"]["available"] is True
    assert backends["windows"]["available"] is True


def test_linux_x11_missing_modules():
    result = describe_linux_session({"DISPLAY": ":0"}, {}, modules=set(), tools=set())
    assert result["usable"] is True and result["session_type"] == "x11"
    assert result["backends"]["capture"]["reason"] == "python-xlib is not installed"
    assert result["backends"]["windows"]["reason"] == "wmctrl is not installed"


def test_linux_wayland_waits_for_engine_decision():
    env = {"WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland"}
    result = describe_linux_session(env, {}, modules={"Xlib", "gi"}, tools={"wmctrl"})
    assert result["session_type"] == "wayland" and result["usable"] is True
    assert result["backends"]["capture"]["available"] is False
    assert "open question 4" in result["backends"]["capture"]["reason"]
    assert result["backends"]["windows"]["available"] is False


def test_linux_locked_and_inactive():
    env = {"DISPLAY": ":0"}
    locked = describe_linux_session(env, {"LockedHint": "yes", "Active": "yes"}, modules={"Xlib"}, tools=set())
    assert locked["usable"] is False and locked["reason"] == "the session is locked"
    assert locked["backends"]["capture"]["reason"] == "the session is locked"
    inactive = describe_linux_session(env, {"Active": "no"}, modules={"Xlib"}, tools=set())
    assert inactive["usable"] is False and "not the active one" in inactive["reason"]


def test_parse_loginctl_keeps_known_properties_only():
    text = "Type=x11\nActive=yes\nName=alice\nLockedHint=no\nbroken line\nDesktop=" + "x" * 500 + "\n"
    values = parse_loginctl(text)
    assert values == {"Type": "x11", "Active": "yes", "LockedHint": "no", "Desktop": "x" * 64}


def test_linux_login_session_rejects_odd_ids_and_uses_fixed_path(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="Type=wayland\nLockedHint=yes\n")

    monkeypatch.setattr(desktop, "_loginctl", lambda: "/usr/bin/loginctl")
    monkeypatch.setattr(desktop.subprocess, "run", fake_run)
    for bad in (None, "", "--help", "1;rm", "a" * 40, "../2"):
        assert desktop._linux_login_session(bad) == {}
    assert calls == []
    assert desktop._linux_login_session("c2") == {"Type": "wayland", "LockedHint": "yes"}
    assert calls[0][:3] == ["/usr/bin/loginctl", "show-session", "c2"]
    assert all(arg.startswith("--property=") for arg in calls[0][3:])


def test_linux_login_session_tolerates_failure(monkeypatch):
    monkeypatch.setattr(desktop, "_loginctl", lambda: "/usr/bin/loginctl")

    def fail(*a, **k):
        raise subprocess.TimeoutExpired("loginctl", 5)

    monkeypatch.setattr(desktop.subprocess, "run", fail)
    assert desktop._linux_login_session("2") == {}
    monkeypatch.setattr(desktop.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stdout="Type=x11"))
    assert desktop._linux_login_session("2") == {}
    monkeypatch.setattr(desktop, "_loginctl", lambda: None)
    assert desktop._linux_login_session("2") == {}


def test_session_report_never_includes_window_titles_or_user_names(monkeypatch):
    env = {"DISPLAY": ":0", "USER": "alice", "XDG_SESSION_ID": "2"}
    result = describe_linux_session(env, {"Type": "x11"}, modules=set(), tools=set())
    assert "alice" not in repr(result)
