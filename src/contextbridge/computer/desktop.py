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
WAYLAND_ONLY_NOTE = "Wayland session: wmctrl lists X11 (Xwayland) windows only, so native Wayland windows are missing"
NO_SESSION = ("no graphical desktop session: DISPLAY is unset in the agent's environment and logind lists no X11 "
              "desktop session for this user; sign in to the desktop, locally or by remote desktop")
WAYLAND_ONLY = ("the desktop session is Wayland with no X display: list_windows uses wmctrl, which lists X11 windows "
                "only")
_X_DISPLAY = re.compile(r"^:[0-9]{1,4}(\.[0-9]{1,2})?$")
_MAX_SESSIONS = 16


def _first_line(text: str | None) -> str:
    line = next((part.strip() for part in (text or "").splitlines() if part.strip()), "")
    return line[:_MAX_DETAIL]


def _run_loginctl(args: list[str]) -> str | None:
    path = _loginctl()
    if not path:
        return None
    try:
        result = subprocess.run([path, *args], capture_output=True, text=True, timeout=5, check=False,
                                encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _x_server(display: str | None) -> str | None:
    """The X server a plain local DISPLAY names, without its screen (":10.0" and ":10" are the same server)."""
    return display.partition(".")[0] if display and _X_DISPLAY.match(display) else None


def choose_x11_session(sessions: list[tuple[str, dict[str, str]]],
                       display: str | None = None) -> tuple[str, dict[str, str]] | None:
    """The user's X11 desktop session to read windows from: a signed-in (not closing) user session with a plain
    local X display, the active one first. With ``display``, only a session on that X server."""
    usable = [(sid, props) for sid, props in sessions
              if props.get("Type") == "x11" and props.get("Class", "user") == "user"
              and props.get("State") in ("active", "online") and _X_DISPLAY.match(props.get("Display", ""))
              and (display is None or _x_server(props["Display"]) == _x_server(display))]
    usable.sort(key=lambda item: (item[1].get("Active") != "yes", item[1].get("State") != "active"))
    return usable[0] if usable else None


def find_session_display(run: Any = None, uid: int | None = None,
                         display: str | None = None) -> tuple[dict[str, Any] | None, set[str]]:
    """This user's X11 desktop session from logind, as ({display, source, ...} or None, types of the user's
    graphical sessions). With ``display``, only the session on that X server.

    An agent started at boot keeps the environment it started with, so it never sees the DISPLAY of a desktop
    signed in to later; logind knows it. Only the agent's own user's sessions are considered."""
    run = run or _run_loginctl
    uid = os.getuid() if uid is None else uid
    listed = run(["show-user", str(uid), "--property=Sessions", "--value"])
    sessions = []
    for sid in (listed or "").split()[:_MAX_SESSIONS]:
        if not _SESSION_ID.match(sid):
            continue
        text = run(["show-session", sid, *(f"--property={p}" for p in _LOGINCTL_PROPERTIES)])
        if text:
            sessions.append((sid, parse_loginctl(text)))
    kinds = {props.get("Type", "") for _, props in sessions
             if props.get("Class", "user") == "user" and props.get("Type") in ("x11", "wayland")}
    chosen = choose_x11_session(sessions, display)
    if chosen is None:
        return None, kinds
    sid, props = chosen
    found: dict[str, Any] = {"display": props["Display"], "source": f"session {sid}", "session": sid,
                             "service": props.get("Service") or None, "remote": props.get("Remote") == "yes"}
    # GDM keeps an X11 session's cookie in the runtime directory; xrdp, LightDM and startx use ~/.Xauthority,
    # which X clients read by default.
    gdm_cookie = f"/run/user/{uid}/gdm/Xauthority"
    if (props.get("Service") or "").startswith("gdm") and os.path.isfile(gdm_cookie):
        found["xauthority"] = gdm_cookie
    return found, kinds


def plan_linux_windows(environ: Any, found: dict[str, Any] | None, kinds: set[str],
                       wmctrl: str | None) -> tuple[list[dict[str, Any]], str | None]:
    """The X displays list_windows would try, in order, and why it cannot work when there is none.

    The agent's own DISPLAY comes first; the user's X11 session from logind follows, so an agent started before
    anyone signed in still finds the desktop."""
    if not wmctrl:
        return [], "wmctrl is not installed (install the wmctrl package)"
    plan: list[dict[str, Any]] = []
    if environ.get("DISPLAY"):
        plan.append({"display": str(environ["DISPLAY"])[:32], "source": "environment"})
    if found and all(entry["display"] != found["display"] for entry in plan):
        plan.append(found)
    if plan:
        return plan, None
    return [], WAYLAND_ONLY if environ.get("WAYLAND_DISPLAY") or "wayland" in kinds else NO_SESSION


class _CannotOpenDisplay(DesktopUnavailable):
    """wmctrl could not connect to this X display; another may still work."""


def _wmctrl(target: dict[str, Any]) -> list[dict[str, str]]:
    display = target["display"]
    env = dict(os.environ, DISPLAY=display)
    if target.get("xauthority") and not os.environ.get("XAUTHORITY"):
        env["XAUTHORITY"] = target["xauthority"]
    where = f"DISPLAY={display} ({target['source']})"
    try:
        result = subprocess.run(
            ["wmctrl", "-l"], capture_output=True, text=True, timeout=WMCTRL_TIMEOUT_SECONDS,
            check=False, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise DesktopUnavailable(
            f"window inventory unavailable: wmctrl -l did not answer within {WMCTRL_TIMEOUT_SECONDS}s on {where}"
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc) or type(exc).__name__
        raise DesktopUnavailable(f"window inventory unavailable: wmctrl could not run: {detail[:_MAX_DETAIL]}") from exc
    if result.returncode != 0:
        detail = _first_line(result.stderr) or "no error output"
        kind = _CannotOpenDisplay if "open display" in detail.lower() else DesktopUnavailable
        raise kind(f"window inventory unavailable: wmctrl -l exited with {result.returncode} on {where}: {detail}")
    windows = []
    for line in result.stdout.splitlines()[:200]:
        columns = line.split(None, 3)
        if len(columns) == 4 and columns[0].startswith("0x"):
            windows.append({"id": columns[0], "title": columns[3][:256]})
    return windows


def _linux_windows() -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Windows of the first X display that answers, and that display's description: the agent's own DISPLAY,
    then (when it is unset or does not open) the user's X11 session from logind."""
    wmctrl = shutil.which("wmctrl")
    if not wmctrl:
        raise DesktopUnavailable(plan_linux_windows(os.environ, None, set(), None)[1] or "wmctrl is not installed")
    failure: DesktopUnavailable | None = None
    if os.environ.get("DISPLAY"):
        own = plan_linux_windows(os.environ, None, set(), wmctrl)[0][0]
        try:
            return _wmctrl(own), own
        except _CannotOpenDisplay as exc:  # a stale DISPLAY, say: the session logind knows may still answer
            failure = exc
    found, kinds = find_session_display()
    plan, problem = plan_linux_windows(os.environ, found, kinds, wmctrl)
    for target in plan:
        if target["source"] != "environment":
            return _wmctrl(target), target
    if failure is not None:
        raise DesktopUnavailable(str(failure))
    raise DesktopUnavailable(problem or NO_SESSION)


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
    windows, target = _linux_windows()
    note = WAYLAND_ONLY_NOTE if os.environ.get("WAYLAND_DISPLAY") else None
    extra = {"display_from": f"{target['source']} ({target['display']})"} if target["source"] != "environment" else {}
    return _result(windows, note, **extra)


def _result(windows: list[dict[str, str]], note: str | None = None, **extra: str) -> dict:
    return {"windows": windows, "count": len(windows), **({"note": note} if note else {}), **extra}


# ------------------------------------------------------------------------------------------------------------------
# Milestone 2.2 (docs/phase-2-desktop-design.md): describe the desktop session, and lock the screen.
#
# Neither reads anything on the screen. get_desktop_session reports what kind of session the agent runs in and
# which phase 2 backends could work there; lock_screen can only take access away, and nothing unlocks.

WTS_CONNECT_STATES = (
    "active", "connected", "connect_query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init",
)
WTS_PROTOCOLS = {0: "console", 1: "ica", 2: "rdp"}
_WTS_USER_NAME, _WTS_DOMAIN_NAME = 5, 7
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
_LOGINCTL_PROPERTIES = ("Type", "Class", "State", "Active", "Remote", "LockedHint", "Desktop", "Display", "Service")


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


def windows_session_user(session_id: int) -> str | None:  # pragma: no cover - Windows
    """The signed-in user of ``session_id`` as DOMAIN\\name, for the audit log and to tell sessions apart."""
    import ctypes

    parts = []
    for info_class in (_WTS_DOMAIN_NAME, _WTS_USER_NAME):
        raw = _wts_query(ctypes.windll.wtsapi32, session_id, info_class)
        parts.append((raw or b"").decode("utf-16-le", "replace").split("\0", 1)[0])
    return "\\".join(p for p in parts if p) or None if parts[1] else None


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
    if session_type in (None, "unspecified", "tty"):
        # logind records X started from a console (startx) as a tty session; DISPLAY says what it really is.
        fallback = "wayland" if environ.get("WAYLAND_DISPLAY") else "x11" if environ.get("DISPLAY") else None
        session_type = fallback or session_type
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
    login = _linux_login_session(environ.get("XDG_SESSION_ID"))
    found = None
    if not (environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY")):
        # Started outside the desktop (at boot, say): describe the user's X11 session that list_windows will use.
        found, _ = find_session_display()
        if found is not None:
            environ.update(DISPLAY=found["display"], XDG_SESSION_TYPE="x11", XDG_SESSION_ID=found["session"])
            login = _linux_login_session(found["session"])
    elif not login and environ.get("DISPLAY"):
        # A systemd user unit can inherit the desktop's DISPLAY but never its XDG_SESSION_ID. Ask logind which
        # session has that display, or a locked or remote session would be reported as usable with nothing known.
        own, _ = find_session_display(display=environ["DISPLAY"])
        if own is not None:
            environ["XDG_SESSION_ID"] = own["session"]
            login = _linux_login_session(own["session"])
    result = describe_linux_session(environ, login, modules=modules, tools=tools)
    if found is not None:
        result["display_from"] = f"{found['source']} ({found['display']})"
    return result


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
