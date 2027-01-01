"""Application-level screen capture (phase 2, milestone 2.3; docs/phase-2-desktop-design.md).

``capture_screen`` takes a screenshot of a monitor, or of one window, that shows only the visible parts of the
applications the device's owner chose (``desktop.applications``). Everything else is filled before the image is
encoded: the desktop, the taskbar, every other program's windows, any window lying on top of a chosen one, and
any window matching ``desktop.sensitive_windows`` or the built-in sensitive list, even a chosen one.

The device decides what is shown, from the operating system's own record of which program owns each window
(``GetWindowThreadProcessId`` and ``QueryFullProcessImageNameW``), never from anything the caller sends.

Capture is Windows only for now (GDI ``BitBlt``, decided in the design). The geometry (which parts of the screen
may be shown) is plain Python, kept apart from the Windows calls so it is tested on every platform.
"""

from __future__ import annotations

import base64
import io
import math
import os
import re
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from .audit import mark_started
from .desktop import DesktopUnavailable

FILL = (32, 32, 32)  # what hidden parts of the screen are filled with
MAX_IMAGE_BYTES = 2 * 1024 * 1024
CAPTURE_TTL_SECONDS = 30.0
MAX_CAPTURES = 64
MAX_WINDOWS = 1024
SNAPSHOT_TRIES = 3
START_SECONDS = 2.0  # how long a live view waits for windows to rest before its first picture

# Never shown, at any level, whatever the config says (add-only: desktop.sensitive_windows adds to these).
# Process names are compared without ".exe", case-insensitively; titles by case-insensitive substring.
BUILTIN_SENSITIVE_PROCESSES = frozenset({
    "consent",  # UAC prompts
    "credentialuibroker",  # Windows credential prompts
    "logonui",  # sign-in screen
    "lockapp",  # lock screen
})
# ContextBridge's own pages, in any browser, and its own windows: the titles they have, and their address, which a browser
# shows until a page has loaded. Not the bare name: a chat or a repository about ContextBridge is none of them.
BUILTIN_SENSITIVE_TITLES = ("· contextbridge", "contextbridge:", "contextbridge authorization", "contextbridge.",
                            ".contextbridge")
# Password managers, as the consent prompt promises. The programs, by name:
PASSWORD_PROGRAMS = frozenset({
    "1password", "bitwarden", "dashlane", "enpass", "icloudpasswords", "keepass", "keepassxc", "keeperpasswordmanager",
    "lastpass", "nordpass", "proton pass", "protonpass", "roboform",
})
# And the pages of the browsers' own, while they are the open tab: by the whole name of the page, which the browser's own
# follows, so that an article or a chat about passwords stays visible. A page that is loading shows its address instead.
PASSWORD_PAGE = re.compile(
    r"(?:(?:(?:google|microsoft|edge) )?password manager|passwords|bitwarden web vault|[^|]+ \| bitwarden web vault)"
    r"(?: and \d+ more pages?)?"
    r"(?: [-\u2013\u2014] (?:(?:google chrome|chromium|brave|vivaldi|opera|mozilla firefox)\b.*|(?:.+ [-\u2013\u2014] )?microsoft edge.*))?"
    r"|(?:\w+://)?(?:password-manager|wallet/passwords|passwords\.google\.com)(?:/.*| .*)?")
# Edge shows its passwords, and the cards it keeps, within its settings, which are called the same on every page of them.
EDGE_PROGRAM = "msedge"
EDGE_SETTINGS = re.compile(r"settings(?: and \d+ more pages?)?(?: [-\u2013\u2014] (?:.+ [-\u2013\u2014] )?microsoft edge.*)?"
                           r"|edge://settings\b.*")
# What Windows' own shell may show whoever is open: everything else of its (the taskbar, its previews, Alt+Tab, Task View,
# whatever a later Windows calls them) names other programs' windows, or shows them.
SHELL_PROGRAM = "explorer"
SHELL_HARMLESS = frozenset({"progman", "workerw", "cabinetwclass", "explorewclass", "#32770"})  # desktop, folders, dialogs


class CaptureError(DesktopUnavailable):
    """A capture that could not be made; the message starts with ``capture_unavailable`` when the screen could
    not be read (locked, secure desktop, nothing of the chosen applications visible)."""


def capture_supported() -> bool:
    """Whether capture_screen is offered here: Windows only for now."""
    return os.name == "nt"


# ------------------------------------------------------------------------------------------------- geometry

@dataclass(frozen=True)
class Rect:
    left: int
    top: int
    right: int
    bottom: int

    @property
    def empty(self) -> bool:
        return self.right <= self.left or self.bottom <= self.top

    @property
    def width(self) -> int:
        return max(0, self.right - self.left)

    @property
    def height(self) -> int:
        return max(0, self.bottom - self.top)

    def intersect(self, other: Rect) -> Rect:
        return Rect(max(self.left, other.left), max(self.top, other.top),
                    min(self.right, other.right), min(self.bottom, other.bottom))

    def offset(self, dx: int, dy: int) -> Rect:
        return Rect(self.left + dx, self.top + dy, self.right + dx, self.bottom + dy)


def subtract(rect: Rect, cut: Rect) -> list[Rect]:
    """``rect`` minus ``cut``, as at most four disjoint rectangles."""
    inner = rect.intersect(cut)
    if inner.empty:
        return [] if rect.empty else [rect]
    parts = [
        Rect(rect.left, rect.top, rect.right, inner.top),  # above
        Rect(rect.left, inner.bottom, rect.right, rect.bottom),  # below
        Rect(rect.left, inner.top, inner.left, inner.bottom),  # left
        Rect(inner.right, inner.top, rect.right, inner.bottom),  # right
    ]
    return [p for p in parts if not p.empty]


@dataclass(frozen=True)
class Window:
    """One top-level window as the device sees it.

    ``outer`` is everything the window may cover (its window rectangle); ``frame`` is the part it visibly draws
    (DWM's extended frame bounds, without the invisible resize borders). A window that is shown uses ``frame``;
    a window that hides what is under it uses ``outer``, so an error always hides more, never less."""

    handle: int
    outer: Rect
    frame: Rect
    executable: str | None  # full path, or None when the device cannot tell
    title: str = ""
    cloaked: bool = False  # DWM does not draw it (another virtual desktop, a suspended app)
    minimized: bool = False
    kind: str = ""  # the window class
    tool: bool = False  # a tool window: the taskbar and Alt+Tab leave it out
    uncaptured: bool = False  # Windows leaves it out of every capture, and copies what lies under it
    unsure: bool = False  # its title could not be read, so it may be a sensitive one


@dataclass(frozen=True)
class Chooser:
    """What application-level capture may show: the chosen programs, minus the sensitive windows."""

    applications: frozenset[str]  # normalized full paths
    sensitive_processes: frozenset[str] = BUILTIN_SENSITIVE_PROCESSES
    sensitive_titles: tuple[str, ...] = BUILTIN_SENSITIVE_TITLES
    case_insensitive: bool = True

    def _norm(self, path: str) -> str:
        return path.lower() if self.case_insensitive else path

    def sensitive(self, window: Window) -> bool:
        return _program(window) in self.sensitive_processes or self._private(window)

    def _private(self, window: Window) -> bool:
        """Whether its title is one of the sensitive ones or couldn't be read, or it is a password manager."""
        if window.unsure:
            return True
        title = window.title.lower().replace("\u200b", "").strip()  # Edge puts one in its own name
        return (any(t in title for t in self.sensitive_titles) or _program(window) in PASSWORD_PROGRAMS
                or PASSWORD_PAGE.fullmatch(title) is not None
                or _program(window) == EDGE_PROGRAM and EDGE_SETTINGS.fullmatch(title) is not None)

    def hidden(self, windows: Iterable[Window]) -> frozenset[int]:
        """The windows never shown: the sensitive ones, those whose program can't be told, and, while a sensitive one is
        open, even minimized or on another desktop, the taskbar and whatever else of the shell would name or preview it.
        One whose program can't be told doesn't count for that either: each one running as administrator is such.

        Windows' own prompts don't count for that: they name nothing of the owner's, and the lock screen is always there."""
        windows = list(windows)
        named = any(not w.tool and (self._private(w) or _program(w) in self.sensitive_processes - BUILTIN_SENSITIVE_PROCESSES)
                    for w in windows)
        return frozenset(w.handle for w in windows if w.executable is None or self.sensitive(w) or (
            named and _program(w) == SHELL_PROGRAM and w.kind.lower() not in SHELL_HARMLESS))

    def chosen(self, window: Window) -> bool:
        return (window.executable is not None and self._norm(window.executable) in self.applications
                and not self.sensitive(window))


def _program(window: Window) -> str:
    """The name of the window's program, lower case and without .exe; empty when it can't be told."""
    name = os.path.basename((window.executable or "").replace("\\", "/")).lower()
    return name.removesuffix(".exe")


def drawn(windows: Iterable[Window]) -> list[Window]:
    return [w for w in windows if not w.cloaked and not w.minimized and not w.uncaptured]


def visible_chosen(windows_top_down: Sequence[Window], chooser: Chooser, area: Rect) -> list[Rect]:
    """The parts of ``area`` where the topmost window is a chosen, non-sensitive one: disjoint rectangles.

    ``windows_top_down`` is the z-order, topmost first, as ``EnumWindows`` returns it. Painted bottom to top: a
    chosen window adds its frame, any other window (and a sensitive chosen one) removes its whole outer
    rectangle from what came before."""
    shown: list[Rect] = []
    for window in reversed(drawn(windows_top_down)):
        cover = window.outer.intersect(area)
        if not cover.empty:
            shown = [part for rect in shown for part in subtract(rect, cover)]
        if chooser.chosen(window):
            frame = window.frame.intersect(window.outer).intersect(area)
            if not frame.empty:
                shown.append(frame)
    return shown


def windows_in_view(windows_top_down: Sequence[Window], chooser: Chooser, shown: Sequence[Rect]) -> list[Window]:
    """The chosen windows that have some part in ``shown`` (for the result and the audit)."""
    out = []
    for window in drawn(windows_top_down):
        if chooser.chosen(window) and any(not window.frame.intersect(r).empty for r in shown):
            out.append(window)
    return out


def count_hidden(windows_top_down: Sequence[Window], chooser: Chooser, area: Rect) -> int:
    """How many drawn windows overlapping the area are hidden because they are sensitive."""
    return sum(1 for w in drawn(windows_top_down) if chooser.sensitive(w) and not w.outer.intersect(area).empty)


def visible_whole(windows_top_down: Sequence[Window], chooser: Chooser, area: Rect) -> list[Rect]:
    """All of ``area`` except what :meth:`Chooser.hidden` names, for whole-desktop viewing: disjoint rectangles.

    Painted bottom to top like :func:`visible_chosen`. A window lying over a hidden one shows normally."""
    shown = [area]
    hidden = chooser.hidden(windows_top_down)
    for window in reversed(drawn(windows_top_down)):
        hide = window.handle in hidden
        cover = (window.outer if hide else window.frame.intersect(window.outer)).intersect(area)
        if cover.empty:
            continue
        shown = [part for rect in shown for part in subtract(rect, cover)]
        if not hide:
            shown.append(cover)
    return shown


# --------------------------------------------------------------------------------------------- composition

def compose(pixels: bytes, area: Rect, shown: Sequence[Rect]) -> Any:
    """An RGB image of ``area`` showing only ``shown`` (screen coordinates); ``pixels`` is the BGRA capture of
    ``area``, top-down rows. Hidden parts are filled before anything is encoded."""
    from PIL import Image

    source = Image.frombuffer("RGB", (area.width, area.height), pixels, "raw", "BGRX", 0, 1)
    image = Image.new("RGB", (area.width, area.height), FILL)
    for rect in shown:
        local = rect.offset(-area.left, -area.top)
        box = (local.left, local.top, local.right, local.bottom)
        image.paste(source.crop(box), box[:2])
    return image


def all_black(image: Any, shown: Sequence[Rect], area: Rect) -> bool:
    """Whether every shown pixel is black: what GDI returns for the lock screen, protected video, exclusive
    full-screen games and a session that is not drawing."""
    for rect in shown:
        local = rect.offset(-area.left, -area.top)
        if image.crop((local.left, local.top, local.right, local.bottom)).getbbox() is not None:
            return False
    return True


def encode(image: Any, max_pixels: int, max_bytes: int = MAX_IMAGE_BYTES) -> tuple[bytes, str, float]:
    """PNG (or JPEG when PNG is too big) within ``max_pixels`` and ``max_bytes``; returns (data, mime, scale)
    where scale is image pixels per screen pixel."""
    from PIL import Image

    width, height = image.size
    scale = min(1.0, math.sqrt(max_pixels / (width * height))) if width * height else 1.0
    for _ in range(8):
        size = (max(1, int(width * scale)), max(1, int(height * scale)))
        frame = image if size == image.size else image.resize(size, Image.Resampling.LANCZOS)
        for fmt, mime, options in (("PNG", "image/png", {}), ("JPEG", "image/jpeg", {"quality": 85})):
            out = io.BytesIO()
            frame.save(out, fmt, **options)
            data = out.getvalue()
            if len(data) <= max_bytes:
                return data, mime, size[0] / width
        scale *= 0.75
    raise CaptureError(f"the capture does not fit in {max_bytes // (1024 * 1024)} MB")


# ------------------------------------------------------------------------------------------------ capture ids

@dataclass
class CaptureRecord:
    """What a capture_id stands for, kept on the device for later milestones (bound coordinates, 2.4)."""

    capture_id: str
    area: Rect
    scale: float
    window: int | None
    window_frame: Rect | None
    taken: float = field(default_factory=time.monotonic)


class Captures:
    """Recent capture ids, bounded and short-lived."""

    def __init__(self, ttl: float = CAPTURE_TTL_SECONDS, limit: int = MAX_CAPTURES,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.ttl, self.limit, self.clock = ttl, limit, clock
        self._records: OrderedDict[str, CaptureRecord] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, area: Rect, scale: float, window: int | None, frame: Rect | None) -> CaptureRecord:
        record = CaptureRecord("cap_" + secrets.token_urlsafe(12), area, scale, window, frame, self.clock())
        with self._lock:
            self._records[record.capture_id] = record
            while len(self._records) > self.limit:
                self._records.popitem(last=False)
        return record

    def get(self, capture_id: str) -> CaptureRecord | None:
        """The record, or None when it is unknown or older than the time-to-live."""
        with self._lock:
            record = self._records.get(capture_id)
            if record is None:
                return None
            if self.clock() - record.taken > self.ttl:
                del self._records[capture_id]
                return None
            return record


CAPTURES = Captures()


# ----------------------------------------------------------------------------------------------- the capture

@dataclass(frozen=True)
class Screen:
    """What the platform layer provides: monitors, the window z-order, and pixels."""

    monitors: Callable[[], list[Rect]]
    windows: Callable[[], list[Window]]
    pixels: Callable[[Rect], bytes]  # BGRA, top-down rows
    session: Callable[[], dict[str, Any]]


def _snapshot_key(windows: Sequence[Window], chooser: Chooser) -> tuple:
    return tuple((w.handle, w.outer, w.frame, w.executable, w.cloaked, w.minimized, w.uncaptured, chooser.sensitive(w))
                 for w in windows)


def capture(screen: Screen, chooser: Chooser, *, max_pixels: int, monitor: int | None = None,
            window: str | None = None, captures: Captures = CAPTURES) -> dict[str, Any]:
    """Capture a monitor (``monitor``, an index into get_desktop_session's list, primary by default) or one chosen
    window (``window``, an id from list_windows), showing only the chosen applications."""
    if monitor is not None and window is not None:
        raise ValueError("give monitor or window, not both")
    if not chooser.applications:
        raise CaptureError("desktop.applications is empty, so there is nothing application-level capture may show")
    session = screen.session()
    if not session.get("usable"):
        raise CaptureError(f"capture_unavailable: {session.get('reason') or 'the desktop cannot be read'}")

    def listed() -> Sequence[Window]:
        windows = screen.windows()
        if len(windows) >= MAX_WINDOWS:  # cut off, so a sensitive window may be missing
            raise CaptureError("capture_unavailable: too many windows are open to tell which are sensitive")
        return windows

    for _ in range(SNAPSHOT_TRIES):
        before = listed()
        target_window = None
        if window is not None:
            try:
                handle = int(window, 0)
            except ValueError:
                raise ValueError(f"window {window!r} is not a window id from list_windows") from None
            target_window = next((w for w in drawn(before) if w.handle == handle), None)
            if target_window is None:
                raise CaptureError(f"window {window} is not open, or is minimized")
            if chooser.sensitive(target_window):
                raise CaptureError(f"window {window} is a sensitive window and is never captured")
            if not chooser.chosen(target_window):
                raise CaptureError(f"window {window} does not belong to a chosen application")
            area = target_window.frame.intersect(target_window.outer)
            monitors = screen.monitors()
            bounds = Rect(min(m.left for m in monitors), min(m.top for m in monitors),
                          max(m.right for m in monitors), max(m.bottom for m in monitors)) if monitors else area
            area = area.intersect(bounds)
        else:
            monitors = screen.monitors()
            index = 0 if monitor is None else monitor
            if not 0 <= index < len(monitors):
                raise ValueError(f"monitor {index} does not exist; get_desktop_session lists {len(monitors)}")
            area = monitors[index]
        if area.empty:
            raise CaptureError("capture_unavailable: the window is off screen")
        pixels = screen.pixels(area)
        after = listed()
        if _snapshot_key(before, chooser) == _snapshot_key(after, chooser):
            break
    else:
        raise CaptureError("capture_unavailable: windows kept moving while the screen was captured; try again")

    shown = visible_chosen(after, chooser, area)
    if not shown:
        raise CaptureError("capture_unavailable: no chosen application is visible there")
    image = compose(pixels, area, shown)
    if all_black(image, shown, area):
        raise CaptureError("capture_unavailable: the screen came back black (locked, protected content, or not drawn)")
    in_view = windows_in_view(after, chooser, shown)
    hidden = count_hidden(after, chooser, area)
    data, mime, scale = encode(image, max_pixels)
    record = captures.add(area, scale, target_window.handle if target_window else None,
                          target_window.frame if target_window else None)
    applications = sorted({w.executable for w in in_view if w.executable})
    mark_started(
        level="application", capture_id=record.capture_id,
        target=f"window {target_window.handle}" if target_window else f"monitor {0 if monitor is None else monitor}",
        **({"window_title": target_window.title[:256]} if target_window else {}),
        applications=applications, sensitive_hidden=hidden,
    )
    return {
        "capture_id": record.capture_id,
        "level": "application",
        "image": {"mime_type": mime, "data": base64.b64encode(data).decode("ascii")},
        "width": max(1, int(area.width * scale)),
        "height": max(1, int(area.height * scale)),
        # Screen point = origin + image point / scale (physical pixels, virtual-screen coordinates).
        "origin": {"x": area.left, "y": area.top},
        "scale": round(scale, 6),
        "windows": [{"id": str(w.handle), "application": w.executable} for w in in_view],
        "sensitive_hidden": hidden,
        "expires_in_seconds": int(captures.ttl),
    }


class WholeScreen:
    """Successive pictures of one monitor, with sensitive windows hidden, for a live view.

    The window list and the pixels can't be read at the same instant, and Windows can still be drawing a window where
    it was, or as it was, after it reports a change. While windows are moving, pictures therefore go on but hide more:
    every sensitive window in full, also where another window covers it, and one that moves along its whole way."""

    LINGER_SECONDS = 0.5  # how long after a change what was sensitive stays hidden
    MARGIN = 64  # pixels around the way of a moving sensitive window, which is seen only at some points of it

    def __init__(self, screen: Screen, chooser: Chooser, area: Rect, clock: Callable[[], float] = time.monotonic) -> None:
        self.screen, self.chooser, self.area, self.clock = screen, chooser, area, clock
        self._seen: dict[tuple[int, Rect], float] = {}  # which sensitive window was where, and when last
        self._key: tuple | None = None
        self._changed = clock()
        self._last: tuple[Sequence[Window], list[Rect]] = (), []  # the windows of the last picture, and what it shows
        self.settled = False  # whether the last picture hid no more than it must: nothing had changed for a while

    def _hidden(self, windows: Sequence[Window]) -> list[Window]:
        hidden = self.chooser.hidden(windows)
        return [w for w in drawn(windows) if w.handle in hidden]

    def picture(self) -> Any:
        """The next picture, or None when the screen can't be shown now (locked, a UAC prompt)."""
        if not self.screen.session().get("usable"):
            return None
        try:
            before = self.screen.windows()
            pixels = self.screen.pixels(self.area)
            after = self.screen.windows()
        except IncompleteList:
            return None
        if max(len(before), len(after)) >= MAX_WINDOWS:  # cut off, so a sensitive window may be missing
            return None
        now = self.clock()
        keys = _snapshot_key(before, self.chooser), _snapshot_key(after, self.chooser)
        if not self._key == keys[0] == keys[1]:
            self._changed = now
        self._key = keys[1]
        for window in (*self._hidden(before), *self._hidden(after)):
            self._seen[window.handle, window.outer] = now
        self._seen = {place: when for place, when in self._seen.items() if now - when <= self.LINGER_SECONDS}

        shown = visible_whole(after, self.chooser, self.area)
        self.settled = now - self._changed > self.LINGER_SECONDS
        if not self.settled:
            for handle in {handle for handle, _ in self._seen}:
                places = [outer for seen, outer in self._seen if seen == handle]
                margin = self.MARGIN if len(places) > 1 else 0
                way = Rect(min(r.left for r in places) - margin, min(r.top for r in places) - margin,
                           max(r.right for r in places) + margin, max(r.bottom for r in places) + margin)
                shown = [part for rect in shown for part in subtract(rect, way)]
        self._last = after, shown
        return compose(pixels, self.area, shown)

    def shows(self, handle: int) -> bool:
        """Whether the last picture leaves any of that window to be seen, rather than blanking all of it."""
        windows, shown = self._last
        found = next((w for w in drawn(windows) if w.handle == handle), None)
        return (found is not None and handle not in self.chooser.hidden(windows)
                and any(not found.frame.intersect(part).empty for part in shown))


def from_settled(whole: WholeScreen) -> Callable[[], Any]:
    """``whole``'s pictures, from the first one that hides no more than it must.

    At the start nothing is known of the moment before, so a covered sensitive window would black out everything over it,
    and that picture would be the first an AI gets. If windows never rest, pictures begin after ``START_SECONDS`` anyway."""
    began: float | None = None
    started = False

    def picture() -> Any:
        nonlocal began, started
        image = whole.picture()
        if started or image is None:
            return image
        began = whole.clock() if began is None else began
        started = whole.settled or whole.clock() - began > START_SECONDS
        return image if started else None

    return picture


# ------------------------------------------------------------------------------------------------- Windows

class IncompleteList(CaptureError):
    """Windows did not list all its windows, so one that must stay hidden may be missing."""

    def __init__(self) -> None:
        super().__init__("capture_unavailable: Windows did not list all its windows; try again")


def _title(hwnd: Any, user32: Any, set_error: Callable[[int], Any], get_error: Callable[[], int]) -> tuple[str, bool]:
    """A window's title, and whether it could be read. Windows gives 0 both for no title and for a failure; only the
    error number, cleared first, tells them apart."""
    import ctypes

    set_error(0)
    length = user32.GetWindowTextLengthW(hwnd)
    if length <= 0:
        return "", get_error() == 0
    buffer = ctypes.create_unicode_buffer(length + 1)
    if user32.GetWindowTextW(hwnd, buffer, len(buffer)) <= 0:
        return "", False
    return buffer.value, True


def _windows_screen() -> Screen:  # pragma: no cover - exercised on Windows
    import ctypes
    from ctypes import wintypes

    from . import desktop

    user32 = ctypes.windll.user32
    gdi32 = ctypes.windll.gdi32
    kernel32 = ctypes.windll.kernel32
    dwmapi = ctypes.windll.dwmapi

    HANDLE = wintypes.HANDLE
    user32.GetDC.restype = HANDLE
    user32.GetDC.argtypes = [wintypes.HWND]
    user32.ReleaseDC.argtypes = [wintypes.HWND, HANDLE]
    gdi32.CreateCompatibleDC.restype = HANDLE
    gdi32.CreateCompatibleDC.argtypes = [HANDLE]
    gdi32.CreateCompatibleBitmap.restype = HANDLE
    gdi32.CreateCompatibleBitmap.argtypes = [HANDLE, ctypes.c_int, ctypes.c_int]
    gdi32.SelectObject.restype = HANDLE
    gdi32.SelectObject.argtypes = [HANDLE, HANDLE]
    gdi32.DeleteObject.argtypes = [HANDLE]
    gdi32.DeleteDC.argtypes = [HANDLE]
    gdi32.BitBlt.argtypes = [HANDLE, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, HANDLE,
                             ctypes.c_int, ctypes.c_int, wintypes.DWORD]
    gdi32.GetDIBits.argtypes = [HANDLE, HANDLE, wintypes.UINT, wintypes.UINT, ctypes.c_void_p, ctypes.c_void_p,
                                wintypes.UINT]
    HWND = wintypes.HWND
    user32.IsWindowVisible.argtypes = user32.IsWindow.argtypes = [HWND]
    titles = ctypes.WinDLL("user32", use_last_error=True)  # only this way does the error number survive the call
    titles.GetWindowTextLengthW.argtypes = [HWND]
    titles.GetWindowTextW.argtypes = [HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.IsIconic.argtypes = [HWND]
    user32.GetWindowRect.argtypes = [HWND, ctypes.POINTER(wintypes.RECT)]
    user32.GetWindowThreadProcessId.argtypes = [HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowTextLengthW.argtypes = [HWND]
    user32.GetWindowTextW.argtypes = [HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.argtypes = [HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowLongW.argtypes = [HWND, ctypes.c_int]
    user32.GetWindowLongW.restype = ctypes.c_long
    user32.GetWindowDisplayAffinity.argtypes = [HWND, ctypes.POINTER(wintypes.DWORD)]
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = HANDLE
    kernel32.CloseHandle.argtypes = [HANDLE]
    kernel32.QueryFullProcessImageNameW.argtypes = [HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                    ctypes.POINTER(wintypes.DWORD)]
    dwmapi.DwmGetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]

    SRCCOPY, CAPTUREBLT = 0x00CC0020, 0x40000000
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    DWMWA_EXTENDED_FRAME_BOUNDS, DWMWA_CLOAKED = 9, 14
    WDA_EXCLUDEFROMCAPTURE = 0x11
    GWL_EXSTYLE, WS_EX_TOOLWINDOW, WS_EX_APPWINDOW = -20, 0x80, 0x40000

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [("biSize", wintypes.DWORD), ("biWidth", wintypes.LONG), ("biHeight", wintypes.LONG),
                    ("biPlanes", wintypes.WORD), ("biBitCount", wintypes.WORD), ("biCompression", wintypes.DWORD),
                    ("biSizeImage", wintypes.DWORD), ("biXPelsPerMeter", wintypes.LONG),
                    ("biYPelsPerMeter", wintypes.LONG), ("biClrUsed", wintypes.DWORD),
                    ("biClrImportant", wintypes.DWORD)]

    def rect(r: wintypes.RECT) -> Rect:
        return Rect(r.left, r.top, r.right, r.bottom)

    def executable(pid: int, cache: dict[int, str | None]) -> str | None:
        if pid in cache:
            return cache[pid]
        path = None
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            try:
                buffer = ctypes.create_unicode_buffer(32768)
                size = wintypes.DWORD(len(buffer))
                if kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
                    path = os.path.realpath(buffer.value)
            finally:
                kernel32.CloseHandle(handle)
        cache[pid] = path
        return path

    def windows() -> list[Window]:
        found: list[Window] = []
        cache: dict[int, str | None] = {}
        PROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

        @PROC
        def callback(hwnd: Any, _param: Any) -> bool:
            if len(found) >= MAX_WINDOWS:
                return False
            if not user32.IsWindowVisible(hwnd):
                return True
            outer = wintypes.RECT()
            if not user32.GetWindowRect(hwnd, ctypes.byref(outer)):
                return not user32.IsWindow(hwnd)  # closed just now; or somewhere, and where can't be told
            frame = wintypes.RECT()
            if dwmapi.DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, ctypes.byref(frame),
                                            ctypes.sizeof(frame)) != 0:
                frame = outer
            cloaked = wintypes.DWORD()
            if dwmapi.DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked)) != 0:
                cloaked.value = 0
            pid = wintypes.DWORD()
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            title, read = _title(hwnd, titles, ctypes.set_last_error, ctypes.get_last_error)
            handle = int(hwnd or 0)
            kind = ctypes.create_unicode_buffer(257)  # the longest class name there is; empty if it can't be read
            user32.GetClassNameW(hwnd, kind, len(kind))
            style = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            affinity = wintypes.DWORD()
            if not user32.GetWindowDisplayAffinity(hwnd, ctypes.byref(affinity)):
                affinity.value = 0
            found.append(Window(handle, rect(outer), rect(frame), executable(pid.value, cache), title,
                                cloaked=bool(cloaked.value), minimized=bool(user32.IsIconic(hwnd)), kind=kind.value,
                                tool=bool(style & WS_EX_TOOLWINDOW) and not style & WS_EX_APPWINDOW,
                                uncaptured=affinity.value == WDA_EXCLUDEFROMCAPTURE, unsure=not read))
            return True

        # False also when the callback ended it: at MAX_WINDOWS, which callers look for, at a failure or by an exception.
        if not user32.EnumWindows(callback, 0) and len(found) < MAX_WINDOWS:
            raise IncompleteList
        return found

    def monitors() -> list[Rect]:
        return [Rect(m["left"], m["top"], m["left"] + m["width"], m["top"] + m["height"])
                for m in desktop._windows_monitors(user32)]

    def pixels(area: Rect) -> bytes:
        screen_dc = user32.GetDC(None)
        if not screen_dc:
            raise CaptureError("capture_unavailable: no screen device context")
        memory_dc = bitmap = old = None
        try:
            memory_dc = gdi32.CreateCompatibleDC(screen_dc)
            bitmap = gdi32.CreateCompatibleBitmap(screen_dc, area.width, area.height)
            if not memory_dc or not bitmap:
                raise CaptureError("capture_unavailable: cannot allocate a bitmap")
            old = gdi32.SelectObject(memory_dc, bitmap)
            if not gdi32.BitBlt(memory_dc, 0, 0, area.width, area.height, screen_dc, area.left, area.top,
                                SRCCOPY | CAPTUREBLT):
                raise CaptureError(f"capture_unavailable: BitBlt failed (error {ctypes.GetLastError()})")
            header = BITMAPINFOHEADER()
            header.biSize = ctypes.sizeof(BITMAPINFOHEADER)
            header.biWidth, header.biHeight = area.width, -area.height  # negative: top-down rows
            header.biPlanes, header.biBitCount, header.biCompression = 1, 32, 0
            buffer = ctypes.create_string_buffer(area.width * area.height * 4)
            gdi32.SelectObject(memory_dc, old)
            old = None
            if gdi32.GetDIBits(memory_dc, bitmap, 0, area.height, buffer, ctypes.byref(header), 0) != area.height:
                raise CaptureError("capture_unavailable: cannot read the captured pixels")
            return buffer.raw
        finally:
            if old:
                gdi32.SelectObject(memory_dc, old)
            if bitmap:
                gdi32.DeleteObject(bitmap)
            if memory_dc:
                gdi32.DeleteDC(memory_dc)
            user32.ReleaseDC(None, screen_dc)

    return Screen(monitors=monitors, windows=windows, pixels=pixels, session=desktop._windows_session)


def capture_screen(chooser: Chooser, *, max_pixels: int, monitor: int | None = None,
                   window: str | None = None) -> dict[str, Any]:
    if not capture_supported():
        raise CaptureError("capture_screen is supported on Windows only")
    from .desktop import per_monitor_dpi

    with per_monitor_dpi() as physical:  # pragma: no cover - Windows
        if not physical:
            raise CaptureError("capture needs Windows 10 version 1703 or later (per-monitor DPI awareness)")
        return capture(_windows_screen(), chooser, max_pixels=max_pixels, monitor=monitor, window=window)


# ------------------------------------------------------------------------------------- chosen programs' folders

_FILE_PROBES = (0x0002, 0x0004, 0x00010000, 0x00040000, 0x00080000)  # write, append, DELETE, WRITE_DAC, WRITE_OWNER
_PARENT_PROBES = (0x0002, 0x0040, 0x00010000, 0x00040000, 0x00080000)  # add file, delete child, DELETE, DACL, owner
_ANCESTOR_PROBES = (0x0040, 0x00010000, 0x00040000, 0x00080000)  # delete child, DELETE, WRITE_DAC, WRITE_OWNER


def _windows_grants(path: str, access: int, directory: bool) -> bool:  # pragma: no cover - Windows
    """Whether this process is granted ``access`` to ``path``, found by opening it (nothing is changed)."""
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    share_all, open_existing, backup_semantics = 0x7, 3, 0x02000000
    invalid = wintypes.HANDLE(-1).value
    handle = kernel32.CreateFileW(path, access, share_all, None, open_existing,
                                  backup_semantics if directory else 0, None)
    if handle and handle != invalid:
        kernel32.CloseHandle(handle)
        return True
    # A sharing violation (a running program) comes after the access check, so the access was granted.
    return ctypes.get_last_error() == 32


def writable_location(path: str) -> str | None:
    """The first place from which this process could replace the program at ``path`` (the file, its folder, or
    a folder above it), or None when there is none. On Windows the ACLs are checked by opening each location
    for one kind of change at a time, which changes nothing; elsewhere ``os.access``."""
    parts = []
    current = path
    while True:
        parent = os.path.dirname(current)
        if not parent or parent == current:
            break
        parts.append(parent)
        current = parent
    if os.name == "nt":  # pragma: no cover - Windows
        if os.path.exists(path) and any(_windows_grants(path, a, False) for a in _FILE_PROBES):
            return path
        for index, folder in enumerate(parts):
            if not os.path.isdir(folder):
                continue
            probes = _PARENT_PROBES if index == 0 else _ANCESTOR_PROBES
            if any(_windows_grants(folder, a, True) for a in probes):
                return folder
        return None
    if os.path.exists(path) and os.access(path, os.W_OK):
        return path
    for folder in parts:
        if os.path.isdir(folder) and os.access(folder, os.W_OK):
            return folder
    return None
