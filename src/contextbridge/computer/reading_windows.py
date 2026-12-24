"""The engines behind reading.py on Windows: ``Windows.Media.Ocr`` through the winrt packages, and UI Automation
through comtypes. Imported only when a tool runs, because both come with the optional ``desktop`` extra.

Each call runs on a thread of its own in COM's multithreaded apartment. COM is never uninitialized there: Python
may release the last reference to an object later, from another thread, and that must still be safe.
"""

from __future__ import annotations

import math
import sys
import threading
from collections.abc import Callable, Iterator
from typing import Any

from .capture import CaptureError, Rect
from .desktop import per_monitor_dpi
from .reading import WALK_SECONDS, Line, Node, Walked

OCR_SECONDS = 20.0
UIA_TIMEOUT_MS = 2000  # for one answer from the window's program
MAX_DOUBLED_PIXELS = 16_000_000

_load_lock = threading.Lock()


def _on_thread(work: Callable[[], Any], timeout: float, what: str) -> Any:  # pragma: no cover - Windows
    outcome: list[Any] = []

    def run() -> None:
        try:
            with per_monitor_dpi():
                outcome.append((True, work()))
        except BaseException as exc:  # noqa: BLE001 -- re-raised on the calling thread
            outcome.append((False, exc))

    thread = threading.Thread(target=run, name="desktop-reading", daemon=True)
    thread.start()
    thread.join(timeout)
    if not outcome:
        raise CaptureError(f"capture_unavailable: {what} took too long")
    done, value = outcome[0]
    if not done:
        raise value
    return value


# ------------------------------------------------------------------------------------------------------- text

def recognize(image: Any) -> tuple[str, list[Line]]:  # pragma: no cover - Windows
    return _on_thread(lambda: _recognize(image), OCR_SECONDS + 5, "text recognition")


def straighten(left: float, top: float, right: float, bottom: float, angle: float, size: tuple[int, int],
               scale: float) -> Rect:
    """Where a recognized box really is, in pixels of the picture before it was scaled.

    The recognizer turns the picture about its centre by the tilt it detects (``angle``, clockwise degrees), and
    gives positions in the turned one. Text on a screen isn't tilted, but it sometimes detects a degree or two,
    which moves a box far from the centre by tens of pixels. So the box's middle is turned back."""
    middle_x, middle_y = size[0] / 2, size[1] / 2
    x, y = (left + right) / 2 - middle_x, (top + bottom) / 2 - middle_y
    turn = math.radians(angle)
    x, y = x * math.cos(turn) - y * math.sin(turn) + middle_x, x * math.sin(turn) + y * math.cos(turn) + middle_y
    half_width, half_height = (right - left) / 2, (bottom - top) / 2
    return Rect(max(0, round((x - half_width) / scale)), max(0, round((y - half_height) / scale)),
                min(round(size[0] / scale), round((x + half_width) / scale)),
                min(round(size[1] / scale), round((y + half_height) / scale)))


def _recognize(image: Any) -> tuple[str, list[Line]]:  # pragma: no cover - Windows
    from PIL import Image
    from winrt.runtime import ApartmentType, init_apartment

    init_apartment(ApartmentType.MULTI_THREADED)
    import winrt.windows.foundation.collections  # noqa: F401 -- the result's lists need it
    import winrt.windows.globalization  # noqa: F401 -- recognizer_language needs it
    from winrt.windows.foundation import AsyncStatus
    from winrt.windows.graphics.imaging import BitmapPixelFormat, SoftwareBitmap
    from winrt.windows.media.ocr import OcrEngine
    from winrt.windows.storage.streams import DataWriter

    engine = OcrEngine.try_create_from_user_profile_languages()
    if engine is None:
        raise CaptureError("text recognition has no language for this user; add one with its optical character "
                           "recognition feature in Windows language settings")
    # Screen text is small for the recognizer; doubling it reads noticeably better.
    scale = 2.0 if image.width * image.height * 4 <= MAX_DOUBLED_PIXELS else 1.0
    scale = min(scale, OcrEngine.max_image_dimension / max(image.width, image.height))
    if scale != 1.0:
        image = image.resize((max(1, int(image.width * scale)), max(1, int(image.height * scale))),
                             Image.Resampling.LANCZOS)
    writer = DataWriter()
    writer.write_bytes(image.convert("RGBA").tobytes("raw", "BGRA"))
    bitmap = SoftwareBitmap.create_copy_from_buffer(writer.detach_buffer(), BitmapPixelFormat.BGRA8, image.width,
                                                    image.height)
    operation = engine.recognize_async(bitmap)
    if operation.wait(OCR_SECONDS) != AsyncStatus.COMPLETED:
        operation.cancel()
        raise CaptureError("capture_unavailable: text recognition did not finish")
    result = operation.get_results()
    angle = result.text_angle or 0.0
    lines = []
    for line in result.lines:
        boxes = [word.bounding_rect for word in line.words]
        if boxes:
            lines.append(Line(line.text, straighten(
                min(b.x for b in boxes), min(b.y for b in boxes), max(b.x + b.width for b in boxes),
                max(b.y + b.height for b in boxes), angle, image.size, scale)))
    return engine.recognizer_language.language_tag, lines


# --------------------------------------------------------------------------------------------------- elements

# Control types 50000 onwards, in order.
ROLES = (
    "button", "calendar", "check_box", "combo_box", "edit", "hyperlink", "image", "list_item", "list", "menu",
    "menu_bar", "menu_item", "progress_bar", "radio_button", "scroll_bar", "slider", "spinner", "status_bar", "tab",
    "tab_item", "text", "tool_bar", "tool_tip", "tree", "tree_item", "custom", "group", "thumb", "data_grid",
    "data_item", "document", "split_button", "window", "pane", "header", "header_item", "table", "title_bar",
    "separator", "semantic_zoom", "app_bar",
)
_BOUNDS, _PROCESS, _TYPE, _NAME, _FOCUS, _ENABLED, _PASSWORD, _WINDOW, _OFFSCREEN = (
    30001, 30002, 30003, 30005, 30008, 30010, 30019, 30020, 30022)
_EXPANDED, _SELECTED, _TOGGLED = 30070, 30079, 30086


def role_name(control_type: int) -> str:
    index = control_type - 50000
    return ROLES[index] if 0 <= index < len(ROLES) else "custom"


def states(*, enabled: bool, focused: bool, password: bool, toggled: Any, selected: Any, expanded: Any) -> dict[str, bool]:
    """Only what is worth saying: the usual state (enabled, not focused) is left out. A property the control
    doesn't have arrives as something other than a number."""
    out: dict[str, bool] = {}
    if not enabled:
        out["enabled"] = False
    if focused:
        out["focused"] = True
    if password:
        out["password"] = True
    if isinstance(toggled, int) and toggled in (0, 1):  # 2 is "neither"
        out["checked"] = bool(toggled)
    if isinstance(selected, int):
        out["selected"] = bool(selected)
    if isinstance(expanded, int) and expanded in (0, 1, 2):  # 3 is a leaf, which can't expand
        out["expanded"] = expanded != 0
    return out


def _load() -> Any:  # pragma: no cover - Windows
    """comtypes and the UI Automation type library, with COM ready on the calling thread."""
    with _load_lock:
        if "comtypes" not in sys.modules:
            # comtypes initializes COM as it is imported, single-threaded unless told otherwise.
            before = getattr(sys, "coinit_flags", None)
            sys.coinit_flags = 0
            try:
                import comtypes
            finally:
                if before is None:
                    del sys.coinit_flags
                else:
                    sys.coinit_flags = before
        else:
            import comtypes

            comtypes.CoInitializeEx(0)
        import comtypes.client

        comtypes.client.gen_dir = None  # generate the interfaces in memory, not into a folder
        return comtypes, comtypes.client.GetModule("UIAutomationCore.dll")


class _UiaTree:  # pragma: no cover - Windows
    def __init__(self) -> None:
        self._comtypes, uia = _load()
        self.incomplete = False
        self._uia = self._comtypes.CoCreateInstance(
            uia.CUIAutomation8._reg_clsid_, interface=uia.IUIAutomation2,
            clsctx=self._comtypes.CLSCTX_INPROC_SERVER)
        self._uia.ConnectionTimeout = self._uia.TransactionTimeout = UIA_TIMEOUT_MS
        self._request = self._uia.CreateCacheRequest()
        for name in (_BOUNDS, _PROCESS, _TYPE, _NAME, _FOCUS, _ENABLED, _PASSWORD, _WINDOW, _OFFSCREEN, _EXPANDED,
                     _SELECTED, _TOGGLED):
            self._request.AddProperty(name)
        self._walker = self._uia.ControlViewWalker

    def _node(self, element: Any) -> Node:
        rect = element.CachedBoundingRectangle
        return Node(
            role=role_name(element.CachedControlType),
            name=element.CachedName or "",
            rect=Rect(rect.left, rect.top, rect.right, rect.bottom),
            pid=element.CachedProcessId,
            window=int(element.CachedNativeWindowHandle or 0),
            offscreen=bool(element.CachedIsOffscreen),
            states=states(
                enabled=bool(element.CachedIsEnabled), focused=bool(element.CachedHasKeyboardFocus),
                password=bool(element.CachedIsPassword),
                toggled=element.GetCachedPropertyValueEx(_TOGGLED, True),
                selected=element.GetCachedPropertyValueEx(_SELECTED, True),
                expanded=element.GetCachedPropertyValueEx(_EXPANDED, True)),
            runtime_id=tuple(element.GetRuntimeId() or ()),
            source=element,
        )

    def root(self, window: int) -> Node:
        try:
            return self._node(self._uia.ElementFromHandleBuildCache(window, self._request))
        except self._comtypes.COMError as exc:
            raise CaptureError(f"capture_unavailable: the window's program did not answer ({exc.hresult & 0xFFFFFFFF:#x})") from exc

    def children(self, node: Node) -> Iterator[Node]:
        try:
            element = self._walker.GetFirstChildElementBuildCache(node.source, self._request)
            while element:
                yield self._node(element)
                element = self._walker.GetNextSiblingElementBuildCache(element, self._request)
        except self._comtypes.COMError:
            self.incomplete = True  # it went away, or its program stopped answering: go on with the rest


def with_tree(walk: Callable[[Any], Walked]) -> Walked:  # pragma: no cover - Windows
    return _on_thread(lambda: walk(_UiaTree()), WALK_SECONDS + 15, "reading the window's controls")
