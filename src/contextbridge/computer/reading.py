"""Reading the screen as text and as controls (phase 2, milestone 2.3b; docs/phase-2-desktop-design.md).

``read_screen_text`` recognizes the text in the same picture ``capture_screen`` would return: everything that may
not be shown is filled before the recognizer sees it, so hidden text cannot be read.

``get_ui_elements`` lists the controls of one chosen window from the operating system's accessibility tree. That
tree knows more than the screen shows, so it is cut down to what the person could see: a control is listed only
where some of it is in a visible part of the window, and never when it belongs to another program or another
top-level window. What a field contains is never returned, only its name.

Both need the ``desktop`` extra (``pip install contextbridge[desktop]``) and are not offered without it. The rules
are here, in plain Python; the engines are in ``reading_windows.py``.
"""

from __future__ import annotations

import importlib.util
import secrets
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from . import capture
from .audit import mark_started
from .capture import (
    CAPTURES,
    MAX_WINDOWS,
    SNAPSHOT_TRIES,
    CaptureError,
    Captures,
    Chooser,
    Rect,
    Screen,
    chosen_window,
    desktop_bounds,
    real_screen,
    require_usable,
    take,
    visible_chosen,
)
from .desktop import INSTALL_READING

OCR_MODULES = ("winrt.windows.media.ocr", "winrt.windows.graphics.imaging", "winrt.windows.storage.streams",
               "winrt.windows.globalization", "winrt.windows.foundation.collections")

MAX_ELEMENTS = 500  # listed
MAX_VISITED = 5000  # looked at, listed or not
MAX_DEPTH = 60
MAX_ELEMENT_NAME = 200
WALK_SECONDS = 10.0


def _installed(modules: Iterable[str]) -> bool:
    try:
        return all(importlib.util.find_spec(name) is not None for name in modules)
    except (ImportError, ValueError):  # a parent package is missing
        return False


def ocr_installed() -> bool:
    return _installed(OCR_MODULES)


def ui_automation_installed() -> bool:
    return _installed(("comtypes",))


def text_supported() -> bool:
    """Whether read_screen_text can work here."""
    return capture.capture_supported() and ocr_installed()


def elements_supported() -> bool:
    """Whether get_ui_elements can work here."""
    return capture.capture_supported() and ui_automation_installed()


# ------------------------------------------------------------------------------------------------------- text

@dataclass(frozen=True)
class Line:
    text: str
    box: Rect  # image pixels


Recognizer = Callable[[Any], tuple[str, list[Line]]]  # an RGB image -> (language, lines)


def read_text(screen: Screen, chooser: Chooser, recognize: Recognizer, *, max_chars: int, monitor: int | None = None,
              window: str | None = None, captures: Captures = CAPTURES) -> dict[str, Any]:
    shot = take(screen, chooser, monitor=monitor, window=window)
    language, found = recognize(shot.image)
    lines, used, truncated = [], 0, False
    for line in found:
        if used + len(line.text) > max_chars:
            truncated = True
            break
        used += len(line.text)
        lines.append({"text": line.text, **_box(line.box)})
    record = shot.remember(captures, 1.0)
    mark_started(capture_id=record.capture_id, lines=len(lines), characters=used, **shot.audited())
    return {
        "capture_id": record.capture_id,
        "level": "application",
        "language": language,
        "lines": lines,
        "truncated": truncated,
        "origin": {"x": shot.area.left, "y": shot.area.top},
        "scale": 1.0,
        **shot.described(),
        "expires_in_seconds": int(captures.ttl),
    }


def _box(rect: Rect) -> dict[str, int]:
    return {"x": rect.left, "y": rect.top, "width": rect.width, "height": rect.height}


# --------------------------------------------------------------------------------------------------- elements

@dataclass(frozen=True)
class Node:
    """One control as the accessibility tree describes it. ``source`` is the engine's own object."""

    role: str
    name: str
    rect: Rect  # screen pixels
    pid: int
    window: int = 0  # its own window handle, when it has one
    offscreen: bool = False
    states: dict[str, bool] = field(default_factory=dict)
    runtime_id: tuple[int, ...] = ()
    source: Any = None


class Tree(Protocol):
    incomplete: bool  # some part of the tree could not be read

    def root(self, window: int) -> Node: ...

    def children(self, node: Node) -> Iterable[Node]: ...


Reader = Callable[[Callable[[Tree], "Walked"]], "Walked"]  # runs a walk where the engine's calls may be made


@dataclass
class Walked:
    nodes: list[tuple[Node, int | None]] = field(default_factory=list)  # with the index of its listed parent
    other_programs: int = 0  # parts left out because another program draws them
    truncated: bool = False


def walk(tree: Tree, window: int, visible: Sequence[Rect], *, may_read: Callable[[int], bool],
         top_level: Callable[[int], int], max_chars: int, check: Callable[[], None] = lambda: None,
         clock: Callable[[], float] = time.monotonic, deadline: float | None = None) -> Walked:
    """The controls of ``window`` that have some part in ``visible``, parents first."""
    out = Walked()
    deadline = clock() + WALK_SECONDS if deadline is None else deadline
    programs: dict[int, bool] = {}
    visited = used = 0
    # Each entry is a level: the children still to look at, and the index of their closest listed ancestor.
    levels: list[tuple[Any, int | None]] = [(iter((tree.root(window),)), None)]
    while levels:
        siblings, parent = levels[-1]
        node = next(siblings, None)
        if node is None:
            levels.pop()
            continue
        visited += 1
        if visited % 50 == 1:
            check()  # access may have ended meanwhile
        if visited > MAX_VISITED or clock() > deadline:
            out.truncated = True
            break
        if node.window and node.window != window and top_level(node.window) != window:
            continue  # a dialog or menu this window owns: a window of its own, with its own id and checks
        if node.pid not in programs:
            programs[node.pid] = may_read(node.pid)
        if not programs[node.pid]:
            out.other_programs += 1
            continue
        in_view = any(not node.rect.intersect(part).empty for part in visible)
        if not in_view and not node.rect.empty:
            continue  # scrolled away or covered, and so is what it contains
        index = parent
        if in_view and not node.offscreen:
            name = node.name if len(node.name) <= MAX_ELEMENT_NAME else node.name[:MAX_ELEMENT_NAME - 1] + "\u2026"
            if len(out.nodes) >= MAX_ELEMENTS or used + len(name) > max_chars:
                out.truncated = True
                break
            used += len(name)
            index = len(out.nodes)
            out.nodes.append((Node(node.role, name, node.rect, node.pid, node.window, False, node.states,
                                   node.runtime_id), parent))
        if len(levels) >= MAX_DEPTH:
            out.truncated = True
            continue
        levels.append((iter(tree.children(node)), index))
    out.truncated = out.truncated or tree.incomplete
    return out


def read_elements(screen: Screen, chooser: Chooser, reader: Reader, *, window: str, max_chars: int,
                  check: Callable[[], None] = lambda: None, captures: Captures = CAPTURES) -> dict[str, Any]:
    require_usable(screen, chooser)

    def view() -> tuple[Any, list[Rect]]:
        windows = screen.windows()[:MAX_WINDOWS]
        target = chosen_window(windows, chooser, window)
        area = target.frame.intersect(target.outer)
        return target, visible_chosen(windows, chooser, area.intersect(desktop_bounds(screen) or area), only=target.handle)

    def may_read(pid: int) -> bool:
        return chooser.program_chosen(screen.program(pid))

    deadline = time.monotonic() + WALK_SECONDS  # for every try together
    for _ in range(SNAPSHOT_TRIES):
        target, visible = view()
        if not visible:
            raise CaptureError(f"capture_unavailable: no part of window {window} is visible")
        found = reader(lambda tree, handle=target.handle, parts=tuple(visible): walk(
            tree, handle, parts, may_read=may_read, top_level=screen.top_level, max_chars=max_chars, check=check,
            deadline=deadline))
        # Reading takes a moment: what was visible must still be, or it is read again.
        after, still_visible = view()
        if (after.outer, after.frame, still_visible) == (target.outer, target.frame, visible):
            break
    else:
        raise CaptureError("capture_unavailable: the window kept changing while it was read; try again")

    area = target.frame.intersect(target.outer)
    area = area.intersect(desktop_bounds(screen) or area)
    record = captures.add(area, 1.0, target.handle, target.frame)
    prefix = "el_" + secrets.token_urlsafe(6)
    elements = []
    for index, (node, parent) in enumerate(found.nodes):
        element_id = f"{prefix}_{index}"
        record.elements[element_id] = node.runtime_id
        elements.append({
            "id": element_id,
            **({"parent": f"{prefix}_{parent}"} if parent is not None else {}),
            "role": node.role,
            "name": node.name,
            **_box(node.rect.intersect(area).offset(-area.left, -area.top)),
            **node.states,
        })
    mark_started(capture_id=record.capture_id, level="application", target=f"window {target.handle}",
                 window_title=target.title[:256], applications=[target.executable], elements=len(elements))
    return {
        "capture_id": record.capture_id,
        "level": "application",
        "window": {"id": str(target.handle), "application": target.executable},
        "elements": elements,
        "truncated": found.truncated,
        "other_programs_hidden": found.other_programs,
        "origin": {"x": area.left, "y": area.top},
        "scale": 1.0,
        "expires_in_seconds": int(captures.ttl),
    }


# ------------------------------------------------------------------------------------------------------ tools

def read_screen_text(chooser: Chooser, *, max_chars: int, monitor: int | None = None,
                     window: str | None = None) -> dict[str, Any]:
    if not ocr_installed():
        raise CaptureError(f"read_screen_text needs the Windows text recognition packages; {INSTALL_READING}")
    with real_screen("read_screen_text") as screen:  # pragma: no cover - Windows
        from .reading_windows import recognize

        return read_text(screen, chooser, recognize, max_chars=max_chars, monitor=monitor, window=window)


def get_ui_elements(chooser: Chooser, *, window: str, max_chars: int,
                    check: Callable[[], None] = lambda: None) -> dict[str, Any]:
    if not ui_automation_installed():
        raise CaptureError(f"get_ui_elements needs comtypes; {INSTALL_READING}")
    with real_screen("get_ui_elements") as screen:  # pragma: no cover - Windows
        from .reading_windows import with_tree

        return read_elements(screen, chooser, with_tree, window=window, max_chars=max_chars, check=check)
