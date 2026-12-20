"""Opt-in desktop discovery, separate from filesystem and process permissions.

No capture, input injection or focus change occurs here. The only operation that changes anything is
lock_screen, which can only take access away. The caller must explicitly grant desktop observation before
calling this module.
"""
from __future__ import annotations

import contextlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from typing import Any

from .audit import mark_started


class DesktopUnavailable(RuntimeError):
    """No supported interactive desktop is available."""


WMCTRL_TIMEOUT_SECONDS = 3
_MAX_DETAIL = 200
OUTSIDE_SESSION_HINT = (
    "an agent started at boot (a systemd unit, a lingering user manager) or over SSH does not inherit the "
    "desktop's DISPLAY; start it from the signed-in user's graphical session"
)
WAYLAND_ONLY_NOTE = "Wayland session: wmctrl lists X11 (Xwayland) windows only, so native Wayland windows are missing"


def _first_line(text: str | None) -> str:
    line = next((part.strip() for part in (text or "").splitlines() if part.strip()), "")
    return line[:_MAX_DETAIL]


def linux_windows_problem(environ: Any, wmctrl: str | None) -> str | None:
    """Why list_windows cannot work in this environment before wmctrl is even run, or None.

    wmctrl talks to an X server, so it needs DISPLAY; WAYLAND_DISPLAY alone is not enough."""
    display, wayland = environ.get("DISPLAY"), environ.get("WAYLAND_DISPLAY")
    if not display and not wayland:
        return f"no graphical desktop session: DISPLAY and WAYLAND_DISPLAY are unset in the agent's environment ({OUTSIDE_SESSION_HINT})"
    if not display:
        return ("Wayland session without an X display: DISPLAY is unset, and list_windows uses wmctrl, which lists "
                "X11 windows only")
    if not wmctrl:
        return "wmctrl is not installed (install the wmctrl package)"
    return None


def _linux_windows() -> list[dict[str, str]]:
    problem = linux_windows_problem(os.environ, shutil.which("wmctrl"))
    if problem:
        raise DesktopUnavailable(problem)
    display = os.environ.get("DISPLAY", "")[:32]
    try:
        result = subprocess.run(
            ["wmctrl", "-l"], capture_output=True, text=True, timeout=WMCTRL_TIMEOUT_SECONDS,
            check=False, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise DesktopUnavailable(
            f"window inventory unavailable: wmctrl -l did not answer within {WMCTRL_TIMEOUT_SECONDS}s on DISPLAY={display}"
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
        raise DesktopUnavailable(f"window inventory unavailable: wmctrl could not run: {detail[:_MAX_DETAIL]}") from exc
    if result.returncode != 0:
        detail = _first_line(result.stderr) or "no error output"
        raise DesktopUnavailable(
            f"window inventory unavailable: wmctrl -l exited with {result.returncode} on DISPLAY={display}: {detail}"
            + (f" ({OUTSIDE_SESSION_HINT})" if "open display" in detail.lower() else "")
        )
    windows = []
    for line in result.stdout.splitlines()[:200]:
        columns = line.split(None, 3)
        if len(columns) == 4 and columns[0].startswith("0x"):
            windows.append({"id": columns[0], "title": columns[3][:256]})
    return windows


def _windows_windows() -> list[dict[str, str]]:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    session = wintypes.DWORD()
    if kernel32.ProcessIdToSessionId(kernel32.GetCurrentProcessId(), ctypes.byref(session)) and session.value == 0:
        # Session 0 has a window station but no user desktop: EnumWindows would "succeed" with nothing useful.
        raise DesktopUnavailable("the agent runs in session 0 (a service or boot task), which has no desktop; "
                                 "start it at sign-in in the user's session")
    if not user32.GetProcessWindowStation():
        raise DesktopUnavailable(f"interactive window station unavailable (error {ctypes.GetLastError()})")
    windows: list[dict[str, str]] = []
    CALLBACK = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    @CALLBACK
    def callback(hwnd: int, _param: int) -> bool:
        if len(windows) >= 200:
            return False
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buffer = ctypes.create_unicode_buffer(min(length + 1, 257))
        user32.GetWindowTextW(hwnd, buffer, len(buffer))
        if buffer.value:
            windows.append({"id": str(hwnd), "title": buffer.value[:256]})
        return True

    user32.EnumWindows(callback, 0)
    return windows


def list_windows(*, authorized: bool = False) -> dict:
    """Return bounded window metadata only after explicit host authorization.

    Every failure is a DesktopUnavailable whose message says what is missing, so the caller can act on it."""
    if authorized is not True:
        raise PermissionError("desktop discovery is disabled")
    if os.name == "nt":
        return _result(_windows_windows())
    if sys.platform == "darwin":  # POSIX, but no X server by default: the X11 path would blame a missing DISPLAY
        raise DesktopUnavailable("list_windows is not supported on macOS; it works on Windows and on X11 desktops")
    windows = _linux_windows()
    note = WAYLAND_ONLY_NOTE if os.environ.get("WAYLAND_DISPLAY") else None
    return _result(windows, note)


def _result(windows: list[dict[str, str]], note: str | None = None) -> dict:
    return {"windows": windows, "count": len(windows), **({"note": note} if note else {})}


# ------------------------------------------------------------------------------------------------------------------
# Milestone 2.2 (docs/phase-2-desktop-design.md): describe the desktop session, and lock the screen.
#
# Neither reads anything on the screen. get_desktop_session reports what kind of session the agent runs in and
# which phase 2 backends could work there; lock_screen can only take access away, and nothing unlocks.

WTS_CONNECT_STATES = (
    "active", "connected", "connect_query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init",
)
WTS_PROTOCOLS = {0: "console", 1: "ica", 2: "rdp"}
_WTS_CONNECT_STATE = 8
_WTS_CLIENT_PROTOCOL_TYPE = 16
_WTS_SESSION_INFO_EX = 25
_WTS_SESSIONSTATE_LOCK = 0
_WTS_SESSIONSTATE_UNLOCK = 1
_UOI_NAME = 2
_DESKTOP_READOBJECTS = 0x0001
_MONITORINFOF_PRIMARY = 1
_MAX_MONITORS = 16
_PER_MONITOR_AWARE_V2 = -4
# The input desktop of an unlocked, signed-in session. Anything else (Winlogon: the lock screen, sign-in or the
# Ctrl+Alt+Del screen; a UAC prompt; a screen saver) means capture and input would not work.
_DEFAULT_DESKTOP = "default"
LOGINCTL_CANDIDATES = ("/usr/bin/loginctl", "/bin/loginctl")
TESSERACT_CANDIDATES = ("/usr/bin/tesseract", "/usr/local/bin/tesseract")
_SESSION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")  # never an option
_LOGINCTL_PROPERTIES = ("Type", "Class", "State", "Active", "Remote", "LockedHint", "Desktop")


def _require(authorized: bool, what: str) -> None:
    if authorized is not True:
        raise PermissionError(f"{what} is disabled")


def _backend(available: bool, reason: str | None = None, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {"available": bool(available)}
    if not available and reason:
        entry["reason"] = reason
    entry.update(extra)
    return entry


# ---------------------------------------------------------------------------------------------------------- Windows

def _wts_query(wtsapi32: Any, session_id: int, info_class: int) -> bytes | None:
    """The raw bytes WTSQuerySessionInformationW returns for this session, or None."""
    import ctypes
    from ctypes import wintypes

    buffer = wintypes.LPWSTR()
    size = wintypes.DWORD()
    if not wtsapi32.WTSQuerySessionInformationW(None, session_id, info_class, ctypes.byref(buffer), ctypes.byref(size)):
        return None
    address = ctypes.cast(buffer, ctypes.c_void_p).value
    try:
        return ctypes.string_at(address, size.value) if address and size.value else None
    finally:
        if address:
            wtsapi32.WTSFreeMemory(ctypes.c_void_p(address))


def _object_name(user32: Any, handle: Any) -> str | None:
    import ctypes
    from ctypes import wintypes

    buffer = ctypes.create_unicode_buffer(256)
    needed = wintypes.DWORD()
    if not user32.GetUserObjectInformationW(handle, _UOI_NAME, buffer, ctypes.sizeof(buffer), ctypes.byref(needed)):
        return None
    return buffer.value[:64]


def session_flags(raw: bytes | None, session_id: int) -> int | None:
    """SessionFlags from a WTSSessionInfoEx answer, or None when it is not the expected session's.

    WTSINFOEXW is a DWORD Level followed by a union whose WTSINFOEX_LEVEL1_W holds LARGE_INTEGERs, so the union
    is 8-byte aligned: Level at 0, 4 bytes of padding, SessionId at 8, SessionState at 12, SessionFlags at 16.
    The session id is checked so a misread layout gives None, never a guess."""
    if not raw or len(raw) < 20 or int.from_bytes(raw[:4], "little") != 1:
        return None
    if int.from_bytes(raw[8:12], "little") != session_id:
        return None
    return int.from_bytes(raw[16:20], "little", signed=True)


def windows_lock_state(flags: int, version: tuple[int, int]) -> bool | None:
    """Whether a session is locked, from WTSINFOEX_LEVEL1's SessionFlags.

    Windows 7 and Server 2008 R2 report the two values the other way round, so the answer is only trusted from
    Windows 8 (6.2) on."""
    if version < (6, 2):
        return None
    if flags == _WTS_SESSIONSTATE_LOCK:
        return True
    if flags == _WTS_SESSIONSTATE_UNLOCK:
        return False
    return None


def _windows_monitors(user32: Any) -> list[dict[str, Any]]:
    import ctypes
    from ctypes import wintypes

    class MONITORINFOEXW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT), ("rcWork", wintypes.RECT),
                    ("dwFlags", wintypes.DWORD), ("szDevice", wintypes.WCHAR * 32)]

    try:
        shcore = ctypes.windll.shcore
    except OSError:
        shcore = None
    monitors: list[dict[str, Any]] = []
    PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HMONITOR, wintypes.HDC, ctypes.POINTER(wintypes.RECT), wintypes.LPARAM)

    @PROC
    def callback(hmonitor: Any, _hdc: Any, _rect: Any, _param: Any) -> bool:
        if len(monitors) >= _MAX_MONITORS:
            return False
        info = MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(MONITORINFOEXW)
        if not user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
            return True
        r = info.rcMonitor
        entry: dict[str, Any] = {
            "left": r.left, "top": r.top, "width": r.right - r.left, "height": r.bottom - r.top,
            "primary": bool(info.dwFlags & _MONITORINFOF_PRIMARY),
        }
        if shcore is not None:
            x, y = wintypes.UINT(), wintypes.UINT()
            if shcore.GetDpiForMonitor(hmonitor, 0, ctypes.byref(x), ctypes.byref(y)) == 0:
                entry["dpi"] = x.value
        monitors.append(entry)
        return True

    user32.EnumDisplayMonitors(None, None, callback, 0)
    return monitors


@contextlib.contextmanager
def per_monitor_dpi() -> Iterator[bool]:
    """Make this thread per-monitor DPI aware (V2) inside the block, so window rectangles, monitor bounds and
    captured pixels are all physical pixels; yields whether that worked. Restores the thread's awareness after.
    Thread-level, so the rest of the agent is unaffected."""
    import ctypes

    setter = getattr(ctypes.windll.user32, "SetThreadDpiAwarenessContext", None)
    if setter is None:  # before Windows 10 1703
        yield False
        return
    setter.restype = ctypes.c_void_p
    setter.argtypes = [ctypes.c_void_p]
    previous = setter(ctypes.c_void_p(_PER_MONITOR_AWARE_V2))
    try:
        yield bool(previous)
    finally:
        if previous:
            setter(ctypes.c_void_p(previous))


def _windows_session() -> dict[str, Any]:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    wtsapi32 = ctypes.windll.wtsapi32
    for fn in (user32.GetProcessWindowStation, user32.OpenInputDesktop):
        fn.restype = wintypes.HANDLE
    wtsapi32.WTSQuerySessionInformationW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_int, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD),
    ]
    wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    user32.GetUserObjectInformationW.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    user32.CloseDesktop.argtypes = [wintypes.HANDLE]

    session = wintypes.DWORD()
    if not kernel32.ProcessIdToSessionId(kernel32.GetCurrentProcessId(), ctypes.byref(session)):
        raise DesktopUnavailable("cannot tell which session this agent runs in")
    session_id = session.value
    console_id = kernel32.WTSGetActiveConsoleSessionId()

    station = user32.GetProcessWindowStation()
    station_name = _object_name(user32, station) if station else None
    interactive = session_id != 0 and (station_name or "").lower() == "winsta0"

    state = None
    raw = _wts_query(wtsapi32, session_id, _WTS_CONNECT_STATE)
    if raw and len(raw) >= 4:
        code = int.from_bytes(raw[:4], "little")
        state = WTS_CONNECT_STATES[code] if code < len(WTS_CONNECT_STATES) else None
    protocol = None
    raw = _wts_query(wtsapi32, session_id, _WTS_CLIENT_PROTOCOL_TYPE)
    if raw and len(raw) >= 2:
        protocol = WTS_PROTOCOLS.get(int.from_bytes(raw[:2], "little"))
    locked = None
    flags = session_flags(_wts_query(wtsapi32, session_id, _WTS_SESSION_INFO_EX), session_id)
    if flags is not None:
        version = sys.getwindowsversion()
        locked = windows_lock_state(flags, (version.major, version.minor))

    input_desktop = None
    if interactive:
        handle = user32.OpenInputDesktop(0, False, _DESKTOP_READOBJECTS)
        if handle:
            try:
                input_desktop = _object_name(user32, handle)
            finally:
                user32.CloseDesktop(handle)

    physical = False
    monitors: list[dict[str, Any]] = []
    if interactive:
        with per_monitor_dpi() as physical:
            monitors = _windows_monitors(user32)
    version = sys.getwindowsversion()
    return describe_windows_session(
        session_id=session_id, console_session_id=console_id, window_station=station_name, interactive=interactive,
        connect_state=state, protocol=protocol, locked=locked, input_desktop=input_desktop, monitors=monitors,
        dpi_aware=physical, build=version.build,
        ui_automation=importlib.util.find_spec("comtypes") is not None,
    )


def describe_windows_session(
    *, session_id: int, console_session_id: int, window_station: str | None, interactive: bool,
    connect_state: str | None, protocol: str | None, locked: bool | None, input_desktop: str | None,
    monitors: list[dict[str, Any]], dpi_aware: bool, build: int, ui_automation: bool,
) -> dict[str, Any]:
    """The get_desktop_session result for Windows, from what the session queries found (kept apart so the rules
    are testable on any platform)."""
    if protocol is None and session_id == console_session_id:
        protocol = "console"
    usable_reason = None
    if not interactive:
        usable_reason = ("the agent runs in session 0 (a service or boot task), which has no desktop; "
                         "start it at sign-in in the user's session") if session_id == 0 else \
                        "the agent's window station is not the interactive one"
    elif connect_state == "disconnected":
        usable_reason = "the session is disconnected (a closed remote desktop window, say), so nothing is drawn"
    elif locked:
        usable_reason = "the session is locked"
    elif input_desktop is None:
        usable_reason = "the secure desktop (sign-in, Ctrl+Alt+Del or a UAC prompt) is showing"
    elif input_desktop.lower() != _DEFAULT_DESKTOP:
        usable_reason = f"the '{input_desktop}' desktop is showing, not the user's"
    usable = usable_reason is None
    secure_desktop = interactive and (input_desktop is None or input_desktop.lower() != _DEFAULT_DESKTOP)
    return {
        "platform": "windows",
        "session_id": session_id,
        "interactive": interactive,
        "window_station": window_station,
        "connection": protocol,
        "remote": protocol == "rdp" if protocol else None,
        "state": connect_state,
        "locked": locked,
        "secure_desktop": secure_desktop,
        "input_desktop": input_desktop,
        "usable": usable,
        **({"reason": usable_reason} if usable_reason else {}),
        "monitors": monitors,
        "dpi_aware": dpi_aware,
        "backends": {
            "capture": _backend(usable, usable_reason, engine="gdi", enabled=False),
            "input": _backend(usable, usable_reason, engine="sendinput", enabled=False),
            "ocr": _backend(build >= 10240, "Windows.Media.Ocr needs Windows 10 or later", engine="windows.media.ocr",
                            enabled=False),
            "accessibility": _backend(ui_automation, "comtypes is not installed", engine="ui_automation", enabled=False),
            "lock": _backend(interactive, usable_reason if not interactive else None, engine="LockWorkStation",
                             enabled=True),
        },
    }


def _lock_workstation() -> None:
    import ctypes

    if not ctypes.windll.user32.LockWorkStation():
        raise DesktopUnavailable(f"Windows refused to lock the session (error {ctypes.GetLastError()})")


def _windows_lock() -> dict[str, Any]:
    current = _windows_session()
    if not current["interactive"]:
        raise DesktopUnavailable(current.get("reason") or "no interactive session to lock")
    if current["locked"] is True:
        return {"outcome": "completed", "locked": True, "already_locked": True}
    mark_started(session_id=current["session_id"])
    _lock_workstation()
    # LockWorkStation only asks Winlogon to lock; the lock screen appears a moment later.
    return {"outcome": "completed", "locked": True, "already_locked": False}


# ------------------------------------------------------------------------------------------------------------ Linux

def _loginctl() -> str | None:
    return next((p for p in LOGINCTL_CANDIDATES if os.path.isfile(p) and os.access(p, os.X_OK)), None)


def parse_loginctl(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines()[:50]:
        key, sep, value = line.partition("=")
        if sep and key in _LOGINCTL_PROPERTIES:
            values[key] = value.strip()[:64]
    return values


def _linux_login_session(session_id: str | None) -> dict[str, str]:
    path = _loginctl()
    if not path or not session_id or not _SESSION_ID.match(session_id):
        return {}
    argv = [path, "show-session", session_id, *(f"--property={p}" for p in _LOGINCTL_PROPERTIES)]
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=5, check=False,
                                encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return {}
    return parse_loginctl(result.stdout) if result.returncode == 0 else {}


def describe_linux_session(environ: dict[str, str], login: dict[str, str], *, modules: set[str],
                           tools: set[str]) -> dict[str, Any]:
    """The get_desktop_session result for Linux (kept apart from the probes so it is testable anywhere)."""
    session_type = (login.get("Type") or environ.get("XDG_SESSION_TYPE") or "").lower() or None
    if session_type in (None, "unspecified"):
        session_type = "wayland" if environ.get("WAYLAND_DISPLAY") else "x11" if environ.get("DISPLAY") else None
    graphical = session_type in ("x11", "wayland") and bool(environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY"))
    locked = {"yes": True, "no": False}.get(login.get("LockedHint", ""))
    active = {"yes": True, "no": False}.get(login.get("Active", ""))
    remote = {"yes": True, "no": False}.get(login.get("Remote", ""))
    reason = None
    if not graphical:
        reason = "no graphical session (DISPLAY and WAYLAND_DISPLAY are unset)"
    elif locked:
        reason = "the session is locked"
    elif active is False:
        reason = "the session is not the active one on its seat"
    usable = reason is None
    x11 = session_type == "x11" and bool(environ.get("DISPLAY"))
    wayland = session_type == "wayland"
    no_engine = "Wayland needs an engine decision (design open question 4)"
    return {
        "platform": "linux",
        "session_id": environ.get("XDG_SESSION_ID") or None,
        "session_type": session_type,
        "graphical": graphical,
        "desktop": (environ.get("XDG_CURRENT_DESKTOP") or login.get("Desktop") or "")[:64] or None,
        "display": bool(environ.get("DISPLAY")),
        "wayland_display": bool(environ.get("WAYLAND_DISPLAY")),
        "remote": remote,
        "active": active,
        "locked": locked,
        "usable": usable,
        **({"reason": reason} if reason else {}),
        "backends": {
            "capture": _backend(usable and x11 and "Xlib" in modules,
                                reason or (no_engine if wayland else "python-xlib is not installed"),
                                engine="xlib" if not wayland else None, enabled=False),
            "input": _backend(usable and x11 and "Xlib" in modules,
                              reason or (no_engine if wayland else "python-xlib (XTest) is not installed"),
                              engine="xtest" if not wayland else None, enabled=False),
            "ocr": _backend("tesseract" in tools, "tesseract is not installed", engine="tesseract", enabled=False),
            "accessibility": _backend(graphical and "gi" in modules,
                                      reason or "PyGObject (AT-SPI) is not installed", engine="at-spi", enabled=False),
            "windows": _backend(x11 and "wmctrl" in tools, "wmctrl is not installed" if x11 else
                                (reason or "wmctrl lists X11 windows only"), engine="wmctrl", enabled=True),
            "lock": _backend(False, "lock_screen is Windows-only in this release", engine="loginctl", enabled=False),
        },
    }


def _linux_session() -> dict[str, Any]:
    environ = dict(os.environ)
    modules = {name for name in ("Xlib", "gi") if importlib.util.find_spec(name) is not None}
    tools = set()
    if any(os.path.isfile(p) and os.access(p, os.X_OK) for p in TESSERACT_CANDIDATES):
        tools.add("tesseract")
    if shutil.which("wmctrl"):
        tools.add("wmctrl")
    return describe_linux_session(environ, _linux_login_session(environ.get("XDG_SESSION_ID")), modules=modules,
                                  tools=tools)


# ----------------------------------------------------------------------------------------------------------- public

def lock_supported() -> bool:
    """Whether lock_screen is offered here: Windows only for now (Linux follows with Friday's milestone)."""
    return os.name == "nt"


def get_desktop_session(*, authorized: bool = False) -> dict[str, Any]:
    """Describe the desktop session the agent runs in, and which phase 2 backends could work there.

    It reads session state only: no pixels, window contents or titles."""
    _require(authorized, "desktop observation")
    return _windows_session() if os.name == "nt" else _linux_session()


def lock_screen(*, authorized: bool = False) -> dict[str, Any]:
    """Lock the session the agent runs in. Nothing in ContextBridge unlocks it."""
    _require(authorized, "desktop observation")
    if not lock_supported():
        raise DesktopUnavailable("lock_screen is supported on Windows only")
    return _windows_lock()
