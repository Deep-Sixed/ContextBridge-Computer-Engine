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
        with patch("contextbridge.computer.desktop._linux_windows", return_value=[{"id": "0x1", "title": "Editor"}]):
            assert list_windows(authorized=True) == {
                "windows": [{"id": "0x1", "title": "Editor"}],
                "count": 1,
            }


def test_headless_linux_refuses_capture(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    with patch("contextbridge.computer.desktop.os", SimpleNamespace(name="posix", environ=os.environ)):
        with pytest.raises(DesktopUnavailable, match="no graphical"):
            list_windows(authorized=True)


def test_linux_parser_caps_results(monkeypatch):
    from contextbridge.computer import desktop
    monkeypatch.setenv("DISPLAY", ":1")
    fake = SimpleNamespace(returncode=0, stdout="0x01  0 host Example Window\ninvalid line\n", stderr="")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"):
        with patch.object(desktop.subprocess, "run", return_value=fake) as run:
            assert desktop._linux_windows() == [{"id": "0x01", "title": "Example Window"}]
            assert run.call_args.args[0] == ["wmctrl", "-l"]


# ---------------------------------------------------------------- why list_windows fails, in words the caller can act on
# Found on "Friday" (Ubuntu, GNOME on Wayland): the agent runs as a systemd user unit started at boot, so its
# environment has no DISPLAY, and the gateway caller saw only a bare "tool error".

def _linux(monkeypatch, **environ):
    from contextbridge.computer import desktop
    for name in ("DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)
    for name, value in environ.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(desktop.sys, "platform", "linux")
    # Swap only desktop's view of the OS (as the other tests do), so Windows runners take the Linux path too.
    monkeypatch.setattr(desktop, "os", SimpleNamespace(name="posix", environ=os.environ))
    return desktop


def test_headless_agent_message_names_the_missing_variables_and_the_boot_unit_cause(monkeypatch):
    desktop = _linux(monkeypatch)
    with pytest.raises(DesktopUnavailable) as raised:
        desktop.list_windows(authorized=True)
    text = str(raised.value)
    assert "DISPLAY and WAYLAND_DISPLAY are unset" in text and "systemd" in text


def test_wayland_without_xwayland_is_reported_as_such_not_as_a_wmctrl_failure(monkeypatch):
    desktop = _linux(monkeypatch, WAYLAND_DISPLAY="wayland-0")
    with patch.object(desktop.subprocess, "run") as run:
        with pytest.raises(DesktopUnavailable, match="Wayland session without an X display"):
            desktop.list_windows(authorized=True)
        run.assert_not_called()


def test_missing_wmctrl_says_how_to_get_it(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    with patch.object(desktop.shutil, "which", return_value=None):
        with pytest.raises(DesktopUnavailable, match="wmctrl is not installed .*install the wmctrl package"):
            desktop.list_windows(authorized=True)


def test_wmctrl_failure_carries_its_exit_code_and_first_stderr_line(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    failed = SimpleNamespace(returncode=1, stdout="", stderr="\nCannot open display.\nmore noise\n")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=failed) as run:
        with pytest.raises(DesktopUnavailable) as raised:
            desktop.list_windows(authorized=True)
    text = str(raised.value)
    assert "exited with 1 on DISPLAY=:0: Cannot open display." in text
    assert "more noise" not in text and "graphical session" in text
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
    ok = SimpleNamespace(returncode=0, stdout="0x02  0 host Terminal\n", stderr="")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=ok):
        result = desktop.list_windows(authorized=True)
    assert result["count"] == 1 and "X11 (Xwayland) windows only" in result["note"]


def test_x11_listing_has_no_note(monkeypatch):
    desktop = _linux(monkeypatch, DISPLAY=":0")
    ok = SimpleNamespace(returncode=0, stdout="0x02  0 host Terminal\n", stderr="")
    with patch.object(desktop.shutil, "which", return_value="/usr/bin/wmctrl"), \
            patch.object(desktop.subprocess, "run", return_value=ok):
        assert desktop.list_windows(authorized=True) == {"windows": [{"id": "0x02", "title": "Terminal"}], "count": 1}


def test_unsupported_posix_platform_is_named_instead_of_a_misleading_display_error(monkeypatch):
    from contextbridge.computer import desktop
    monkeypatch.setattr(desktop, "os", SimpleNamespace(name="posix", environ={}))
    monkeypatch.setattr(desktop.sys, "platform", "darwin")
    with pytest.raises(DesktopUnavailable, match="Windows and Linux .* not darwin"):
        desktop.list_windows(authorized=True)
