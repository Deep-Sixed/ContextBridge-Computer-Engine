"""Desktop capability is intentionally opt-in and read-only in Phase 2a."""
import os
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from contextbridge.computer.desktop import DesktopUnavailable, list_windows


def test_default_denied_without_touching_desktop():
    with patch("contextbridge.computer.desktop._linux_windows") as inspect:
        with pytest.raises(PermissionError, match="disabled"):
            list_windows()
        inspect.assert_not_called()


def test_authorized_linux_window_inventory():
    with patch("contextbridge.computer.desktop.os", SimpleNamespace(name="posix", environ=os.environ)):
        with patch("contextbridge.computer.desktop._linux_windows",
                   return_value=([{"id": "0x1", "title": "Editor"}], {"display": ":0", "source": "environment"})):
            assert list_windows(authorized=True) == {
                "windows": [{"id": "0x1", "title": "Editor"}],
                "count": 1,
            }


def test_headless_linux_refuses_capture(monkeypatch):
    desktop = _linux(monkeypatch)
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"):
        with pytest.raises(DesktopUnavailable, match="no graphical"):
            list_windows(authorized=True)


def test_linux_parser_caps_results(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":1")
    fake = SimpleNamespace(returncode=0, stdout="0x01  0 host Example Window\ninvalid line\n", stderr="")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"):
        with patch.object(desktop.subprocess, "run", return_value=fake) as run:
            windows, target = desktop._linux_windows()
            assert windows == [{"id": "0x01", "title": "Example Window"}]
            assert target == {"display": ":1", "source": "environment"}
            assert run.call_args.args[0] == ["wmctrl", "-l"]
            assert run.call_args.kwargs["env"]["DISPLAY"] == ":1"


# ---------------------------------------------------------------- list_windows finds the desktop, or says why it cannot
# Found on "Friday": the agent is a systemd user unit started at boot, 36 minutes before jarvis signed in over xrdp
# (X11, Cinnamon, :10). Its environment never had DISPLAY, so every call failed with "no graphical desktop session"
# until a restart happened to pick DISPLAY up. logind knows the session, so the agent now asks it.

FRIDAY = {  # loginctl output on Friday, 2026-12-20 (systemd 259)
    ("show-user", "1000", "--property=Sessions", "--value"): "c2 3\n",
    "c2": "Type=x11\nClass=user\nState=active\nActive=yes\nRemote=yes\nDisplay=:10\nService=xrdp-sesman\n",
    "3": "Type=unspecified\nClass=manager\nState=active\nActive=yes\nRemote=no\nDisplay=\nService=systemd-user\n",
}


def _loginctl(table):
    calls = []

    def run(args):
        calls.append(args)
        if args[0] == "show-user":
            return table.get(tuple(args))
        assert args[0] == "show-session" and all(a.startswith("--property=") for a in args[2:])
        return table.get(args[1])
    run.calls = calls
    return run


def _linux(monkeypatch, session=(None, set()), **environ):
    """desktop as on Linux with ``environ``; logind reports ``session`` (find_session_display's answer)."""
    from contextbridge.computer import desktop
    for name in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY"):
        monkeypatch.delenv(name, raising=False)
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(desktop.sys, "platform", "linux")
    # Swap only desktop's view of the OS (as the other tests do), so Windows runners take the Linux path too.
    monkeypatch.setattr(desktop, "os", SimpleNamespace(name="posix", environ=os.environ, path=os.path,
                                                       access=os.access, X_OK=os.X_OK, getuid=lambda: 1000))
    monkeypatch.setattr(desktop, "find_session_display", lambda *a, **k: session)
    return desktop


def _ok(stdout="0x02  0 host Terminal\n"):
    return SimpleNamespace(returncode=0, stdout=stdout, stderr="")


def _cannot_open():
    return SimpleNamespace(returncode=1, stdout="", stderr="Cannot open display.\n")


def test_find_session_display_picks_fridays_xrdp_session():
    from contextbridge.computer import desktop
    run = _loginctl(FRIDAY)
    found, kinds = desktop.find_session_display(run, uid=1000)
    assert found == {"display": ":10", "source": "session c2", "session": "c2", "service": "xrdp-sesman", "remote": True}
    assert kinds == {"x11"}
    assert [c[1] for c in run.calls[1:]] == ["c2", "3"]  # only this user's sessions, by id


def test_find_session_display_prefers_the_active_session_and_ignores_unsafe_values():
    from contextbridge.computer import desktop
    table = {
        ("show-user", "1000", "--property=Sessions", "--value"): "4 5 6 7 --all\n",
        "4": "Type=x11\nClass=user\nState=online\nActive=no\nDisplay=:1\n",
        "5": "Type=x11\nClass=user\nState=active\nActive=yes\nDisplay=:2\n",
        "6": "Type=x11\nClass=user\nState=active\nActive=yes\nDisplay=host:0\n",  # not a local display
        "7": "Type=x11\nClass=greeter\nState=active\nActive=yes\nDisplay=:0\n",
    }
    run = _loginctl(table)
    found, _ = desktop.find_session_display(run, uid=1000)
    assert found["display"] == ":2" and found["session"] == "5"
    assert all(c[1] != "--all" for c in run.calls[1:])  # a session id is never an option


def test_find_session_display_reports_wayland_and_nothing():
    from contextbridge.computer import desktop
    wayland = {("show-user", "1000", "--property=Sessions", "--value"): "2\n",
               "2": "Type=wayland\nClass=user\nState=active\nActive=yes\nDisplay=\n"}
    assert desktop.find_session_display(_loginctl(wayland), uid=1000) == (None, {"wayland"})
    assert desktop.find_session_display(_loginctl({}), uid=1000) == (None, set())


def test_find_session_display_uses_gdms_cookie_for_a_gdm_x11_session(monkeypatch):
    from contextbridge.computer import desktop
    table = {("show-user", "1000", "--property=Sessions", "--value"): "2\n",
             "2": "Type=x11\nClass=user\nState=active\nActive=yes\nDisplay=:0\nService=gdm-password\n"}
    monkeypatch.setattr(desktop.os.path, "isfile", lambda path: path == "/run/user/1000/gdm/Xauthority")
    found, _ = desktop.find_session_display(_loginctl(table), uid=1000)
    assert found["xauthority"] == "/run/user/1000/gdm/Xauthority"


def test_agent_started_before_sign_in_lists_the_session_windows(monkeypatch):
    """Friday's case: no DISPLAY in the agent's environment, an xrdp session on :10."""
    desktop = _linux(monkeypatch, session=({"display": ":10", "source": "session c2", "session": "c2"}, {"x11"}))
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=_ok()) as run:
        result = desktop.list_windows(authorized=True)
    assert result == {"windows": [{"id": "0x02", "title": "Terminal"}], "count": 1, "display_from": "session c2 (:10)"}
    env = run.call_args.kwargs["env"]
    assert env["DISPLAY"] == ":10" and "XAUTHORITY" not in env  # wmctrl then reads ~/.Xauthority
    assert os.environ.get("DISPLAY") is None  # the agent's own environment is not changed


def test_gdm_cookie_is_passed_only_when_the_agent_has_none(monkeypatch):
    found = {"display": ":0", "source": "session 2", "session": "2", "xauthority": "/run/user/1000/gdm/Xauthority"}
    desktop = _linux(monkeypatch, session=(found, {"x11"}))
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=_ok()) as run:
        desktop.list_windows(authorized=True)
        assert run.call_args.kwargs["env"]["XAUTHORITY"] == "/run/user/1000/gdm/Xauthority"
        monkeypatch.setenv("XAUTHORITY", "/home/u/.Xauthority")
        desktop.list_windows(authorized=True)
        assert run.call_args.kwargs["env"]["XAUTHORITY"] == "/home/u/.Xauthority"


def test_own_display_is_used_first_without_asking_logind(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    monkeypatch.setattr(desktop, "find_session_display", lambda *a, **k: pytest.fail("asked logind"))
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=_ok()):
        assert desktop.list_windows(authorized=True) == {"windows": [{"id": "0x02", "title": "Terminal"}], "count": 1}


def test_stale_own_display_falls_back_to_the_session(monkeypatch):
    desktop = _linux(monkeypatch, session=({"display": ":10", "source": "session c2", "session": "c2"}, {"x11"}),
                     DISPLAY=":0")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", side_effect=[_cannot_open(), _ok()]) as run:
        result = desktop.list_windows(authorized=True)
    assert [c.kwargs["env"]["DISPLAY"] for c in run.call_args_list] == [":0", ":10"]
    assert result["display_from"] == "session c2 (:10)"


def test_stale_own_display_with_no_other_session_reports_the_wmctrl_error(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=_cannot_open()) as run:
        with pytest.raises(DesktopUnavailable, match=r"exited with 1 on DISPLAY=:0 \(environment\): Cannot open display"):
            desktop.list_windows(authorized=True)
    assert run.call_count == 1


def test_nobody_signed_in_says_so(monkeypatch):
    desktop = _linux(monkeypatch)
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run") as run:
        with pytest.raises(DesktopUnavailable) as raised:
            desktop.list_windows(authorized=True)
    run.assert_not_called()
    assert "DISPLAY is unset" in str(raised.value) and "logind lists no X11 desktop session" in str(raised.value)


def test_wayland_session_without_an_x_display_is_reported_as_such(monkeypatch):
    for desktop in (_linux(monkeypatch, WAYLAND_DISPLAY="wayland-0"), _linux(monkeypatch, session=(None, {"wayland"}))):
        with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
                patch.object(desktop.subprocess, "run") as run:
            with pytest.raises(DesktopUnavailable, match="Wayland with no X display"):
                desktop.list_windows(authorized=True)
            run.assert_not_called()


def test_missing_wmctrl_says_how_to_get_it(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    with patch.object(desktop.shutil, "which", return_value=None):
        with pytest.raises(DesktopUnavailable, match="wmctrl is not installed .*install the wmctrl package"):
            desktop.list_windows(authorized=True)


def test_wmctrl_failure_carries_its_exit_code_and_first_stderr_line(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    failed = SimpleNamespace(returncode=2, stdout="", stderr="\nCannot get client list properties.\nmore noise\n")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=failed) as run:
        with pytest.raises(DesktopUnavailable) as raised:
            desktop.list_windows(authorized=True)
    text = str(raised.value)
    assert "exited with 2 on DISPLAY=:0 (environment): Cannot get client list properties." in text
    assert "more noise" not in text
    assert run.call_args.kwargs["check"] is False and run.call_args.kwargs["stdin"] is desktop.subprocess.DEVNULL


def test_wmctrl_timeout_and_spawn_failure_are_distinguished(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"):
        with patch.object(desktop.subprocess, "run", side_effect=desktop.subprocess.TimeoutExpired(["wmctrl"], 3)):
            with pytest.raises(DesktopUnavailable, match="did not answer within 3s on DISPLAY=:0"):
                desktop.list_windows(authorized=True)
        with patch.object(desktop.subprocess, "run", side_effect=PermissionError(13, "Permission denied")):
            with pytest.raises(DesktopUnavailable, match="wmctrl could not run: Permission denied"):
                desktop.list_windows(authorized=True)


def test_xwayland_listing_says_native_wayland_windows_are_missing(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0", WAYLAND_DISPLAY="wayland-0")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=_ok()):
        result = desktop.list_windows(authorized=True)
    assert result["count"] == 1 and "X11 (Xwayland) windows only" in result["note"]


def test_unsupported_posix_platform_is_named_instead_of_a_misleading_display_error(monkeypatch):
    from contextbridge.computer import desktop
    monkeypatch.setattr(desktop, "os", SimpleNamespace(name="posix", environ={}))
    monkeypatch.setattr(desktop.sys, "platform", "darwin")
    with pytest.raises(DesktopUnavailable, match="not supported on macOS"):
        desktop.list_windows(authorized=True)


def test_desktop_session_describes_the_session_an_agent_started_at_boot_will_use(monkeypatch):
    desktop = _linux(monkeypatch, session=({"display": ":10", "source": "session c2", "session": "c2"}, {"x11"}))
    monkeypatch.setattr(desktop, "_linux_login_session", lambda sid: {"c2": {"Type": "x11", "Active": "yes", "Remote": "yes",
                                                                            "LockedHint": "no"}}.get(sid, {}))
    monkeypatch.setattr(desktop.shutil, "which", lambda name: "/usr/bin/wmctrl" if name == "wmctrl" else None)
    session = desktop.get_desktop_session(authorized=True)
    assert session["graphical"] is True and session["session_type"] == "x11" and session["session_id"] == "c2"
    assert session["remote"] is True and session["display_from"] == "session c2 (:10)"
    assert session["backends"]["windows"]["available"] is True


def _session_with_display(monkeypatch, table, **environ):
    """get_desktop_session for an agent whose environment has a DISPLAY, with logind answering from ``table``."""
    from contextbridge.computer import desktop
    find = desktop.find_session_display
    monkeypatch.delenv("XDG_SESSION_ID", raising=False)
    monkeypatch.delenv("XDG_SESSION_TYPE", raising=False)
    _linux(monkeypatch, **environ)
    monkeypatch.setattr(desktop, "find_session_display", find)
    monkeypatch.setattr(desktop, "_run_loginctl", _loginctl(table))
    monkeypatch.setattr(desktop, "_linux_login_session",
                        lambda sid: desktop.parse_loginctl(table.get(sid, "")) if sid else {})
    return desktop.get_desktop_session(authorized=True)


@pytest.mark.parametrize("environ", [{}, {"XDG_SESSION_ID": "gone"}])
def test_desktop_session_finds_the_login_session_of_an_inherited_display(monkeypatch, environ):
    # Found on "Friday" on 2026-12-24: restarted after sign-in, the agent's systemd unit had DISPLAY=:10.0 but no
    # XDG_SESSION_ID, so session_id, remote, active and locked were all null and usable was true regardless.
    session = _session_with_display(monkeypatch, FRIDAY, DISPLAY=":10.0", **environ)
    assert (session["session_id"], session["remote"], session["active"], session["locked"]) == ("c2", True, True, None)
    assert session["session_type"] == "x11" and "display_from" not in session

    locked = {**FRIDAY, "c2": FRIDAY["c2"] + "LockedHint=yes\n"}
    session = _session_with_display(monkeypatch, locked, DISPLAY=":10.0", **environ)
    assert session["locked"] is True and session["usable"] is False and session["reason"] == "the session is locked"


def test_desktop_session_never_borrows_another_displays_session(monkeypatch):
    table = {("show-user", "1000", "--property=Sessions", "--value"): "c1 c2\n",
             "c1": "Type=x11\nClass=user\nState=active\nActive=yes\nRemote=no\nDisplay=:1\nLockedHint=yes\n",
             "c2": "Type=x11\nClass=user\nState=online\nActive=no\nRemote=yes\nDisplay=:10\nLockedHint=no\n"}
    session = _session_with_display(monkeypatch, table, DISPLAY=":10")
    assert session["session_id"] == "c2" and session["active"] is False and session["locked"] is False
    for other in (":7", "host:10"):  # no session has it; a forwarded display is not a local session
        session = _session_with_display(monkeypatch, table, DISPLAY=other)
        assert session["session_id"] is None and session["locked"] is None


def test_startx_session_recorded_as_tty_is_described_as_x11():
    from contextbridge.computer.desktop import describe_linux_session

    startx = describe_linux_session({"DISPLAY": ":0"}, {"Type": "tty", "Active": "yes"}, modules=set(), tools={"wmctrl"})
    assert startx["session_type"] == "x11" and startx["graphical"] is True
    assert startx["backends"]["windows"]["available"] is True
    console = describe_linux_session({}, {"Type": "tty"}, modules=set(), tools=set())
    assert console["session_type"] == "tty" and console["graphical"] is False
