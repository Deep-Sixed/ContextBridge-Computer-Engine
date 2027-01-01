"""An AI's mouse and keyboard in a live view (docs/webrtc-desktop-design.md, milestone W2), on the device.

Each action is complete in itself: a click, a drag, some text, one key combination. Nothing stays held down between two
actions, so a model that thinks for a minute leaves no key pressed. Before anything moves, and again between its steps,
the action is checked: the person's permission, the person's own mouse and keyboard, who else is in control, and which
window would receive it. What is typed is never logged, only counted.
"""

from __future__ import annotations

import contextlib
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from .capture import Chooser, Window
from .remote_input import KEYS, MAX_TEXT, YIELD_SECONDS, Bounds, Event, InputState

ACTIONS = ("click", "move", "drag", "scroll", "type", "press")
MAX_TYPED = 2000
TYPED_AT_ONCE = 10  # characters between two checks
MAX_NOTCHES = 20
DRAG_STEPS = 12
PAUSE = 0.02
TYPING_PAUSE = 0.04  # about 250 characters a second: what a slow program hasn't shown yet can't be taken back
LISTEN = 0.2  # before each action: is the person moving the mouse or typing?
_MOUSE_BUTTONS = {"left": 0, "middle": 1, "right": 2}
_NAMES = {
    "ctrl": "ControlLeft", "control": "ControlLeft", "alt": "AltLeft", "altgr": "AltRight", "shift": "ShiftLeft",
    "win": "MetaLeft", "windows": "MetaLeft", "meta": "MetaLeft", "enter": "Enter", "return": "Enter", "esc": "Escape",
    "escape": "Escape", "tab": "Tab", "space": "Space", "backspace": "Backspace", "delete": "Delete", "del": "Delete",
    "insert": "Insert", "home": "Home", "end": "End", "pageup": "PageUp", "pagedown": "PageDown", "up": "ArrowUp",
    "down": "ArrowDown", "left": "ArrowLeft", "right": "ArrowRight", "menu": "ContextMenu", "printscreen": "PrintScreen",
    "capslock": "CapsLock", "-": "Minus", "=": "Equal", "[": "BracketLeft", "]": "BracketRight", ";": "Semicolon",
    "'": "Quote", "`": "Backquote", "\\": "Backslash", ",": "Comma", ".": "Period", "/": "Slash", "plus": "NumpadAdd",
    **{c: f"Key{c.upper()}" for c in "abcdefghijklmnopqrstuvwxyz"}, **{d: f"Digit{d}" for d in "0123456789"},
    **{f"f{n}": f"F{n}" for n in range(1, 13)},
}
_MODIFIERS = frozenset({"ControlLeft", "AltLeft", "AltRight", "ShiftLeft", "MetaLeft"})
_COMMANDS = frozenset({"ControlLeft", "AltLeft", "MetaLeft"})
_SILENT = frozenset(_MODIFIERS | {code for code in KEYS if code.startswith(("Arrow", "Page")) or code[1:].isdigit()} | {
    "Enter", "Escape", "Tab", "Backspace", "Delete", "Insert", "Home", "End", "ContextMenu", "PrintScreen", "CapsLock"})


class ActionRefused(Exception):
    """The action didn't run, or stopped part of the way; the message is for the AI."""


class Backend(Protocol):
    def play(self, events: list[Event]) -> None: ...

    def someone_else(self, within: float = ...) -> bool: ...

    def window_at(self, x: int, y: int) -> int:
        """The top-level window a click there would reach."""

    def window_in_front(self) -> int:
        """The top-level window that would receive keys."""

    def elevated(self, window: int) -> bool:
        """Whether that window's program would silently ignore this one's input."""

    def close(self) -> None: ...


def key_codes(keys: Any) -> list[str]:
    """``ctrl+shift+s`` as key codes: any modifiers, then at most one other key."""
    if not isinstance(keys, str) or not 0 < len(keys) <= 64:
        raise ValueError("keys must be a combination such as ctrl+s, alt+tab or enter")
    codes = []
    for name in keys.lower().replace(" ", "").split("+"):
        code = _NAMES.get(name)
        if code is None or code not in KEYS:
            raise ValueError(f"unknown key {name[:20]!r}; use names such as ctrl, alt, shift, win, enter, tab, f5, a or 1")
        codes.append(code)
    if len(set(codes)) != len(codes) or any(c not in _MODIFIERS for c in codes[:-1]):
        raise ValueError("keys must be modifiers followed by at most one other key")
    return codes


def _fraction(action: dict[str, Any], *names: str) -> tuple[float, ...]:
    values = tuple(action.get(n) for n in names)
    if any(isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v <= 1 for v in values):
        raise ValueError(f"{' and '.join(names)} must lie inside the picture")
    return values  # type: ignore[return-value]


Message = dict[str, Any]


def plan(action: dict[str, Any]) -> tuple[list[tuple[float, float]], list[Message]]:
    """The points an action touches and its steps, as :class:`.remote_input.InputState` messages.
    ValueError for anything malformed."""
    kind = action.get("action")
    held = key_codes(action["keys"]) if kind in ("click", "drag", "scroll") and action.get("keys") else []
    if any(c not in _MODIFIERS for c in held):
        raise ValueError(f"with {kind}, keys may only be ctrl, alt, shift or win")
    down = [{"type": "key", "code": c, "down": True} for c in held]
    up = [{"type": "key", "code": c, "down": False} for c in reversed(held)]
    if kind in ("click", "move", "drag", "scroll"):
        x, y = _fraction(action, "x", "y")
        here = {"x": x, "y": y}
        move = {"type": "move", **here}
        if kind == "move":
            return [(x, y)], [move]
        if kind == "scroll":
            notches = action.get("scroll_x") or 0, action.get("scroll_y") or 0
            if any(isinstance(n, bool) or not isinstance(n, int) or abs(n) > MAX_NOTCHES for n in notches) or not any(notches):
                raise ValueError(f"scroll_x or scroll_y must be a whole number of notches, at most {MAX_NOTCHES}")
            # Down is positive for the caller, as on a page; Windows counts the other way.
            return [(x, y)], [move, *down, {"type": "wheel", "x": notches[0] * 120, "y": -notches[1] * 120}, *up]
        button = _MOUSE_BUTTONS.get(action.get("button") or "left")
        if button is None:
            raise ValueError("button must be left, right or middle")
        press, let_go = ({"type": "button", "button": button, "down": True, **here},
                         {"type": "button", "button": button, "down": False})
        if kind == "click":
            twice = action.get("double") or False
            if not isinstance(twice, bool):
                raise ValueError("double must be true or false")
            return [(x, y)], [move, *down, *[press, let_go] * (2 if twice else 1), *up]
        to_x, to_y = _fraction(action, "to_x", "to_y")
        way = [{"type": "move", "x": x + (to_x - x) * i / DRAG_STEPS, "y": y + (to_y - y) * i / DRAG_STEPS}
               for i in range(1, DRAG_STEPS + 1)]
        return [(x, y), (to_x, to_y)], [move, *down, press, *way, let_go, *up]
    if kind == "press":
        codes = key_codes(action.get("keys"))
        return [], [*({"type": "key", "code": c, "down": True} for c in codes),
                    *({"type": "key", "code": c, "down": False} for c in reversed(codes))]
    if kind == "type":
        text = action.get("text")
        if not isinstance(text, str) or not 0 < len(text) <= MAX_TYPED:
            raise ValueError(f"text must have 1 to {MAX_TYPED} characters")
        size = min(TYPED_AT_ONCE, MAX_TEXT)
        return [], [{"type": "text", "text": text[i:i + size]} for i in range(0, len(text), size)]
    raise ValueError(f"action must be one of {', '.join(ACTIONS)}")


def describe(action: dict[str, Any]) -> dict[str, Any]:
    """What the audit log says about an action: never the text, nor a single key, which could be part of a password."""
    found: dict[str, Any] = {"action": action["action"]}
    if action["action"] == "type":
        found["characters"] = len(action["text"])
    elif action["action"] == "press":
        codes = key_codes(action["keys"])
        types = not _COMMANDS & {*codes} and codes[-1] not in _SILENT
        found["keys"] = "one character" if types else "+".join(codes)
    elif action.get("button"):
        found["button"] = action["button"]
    return found


class LiveInput:
    """Runs one client's actions, one at a time, while its access session lives."""

    def __init__(
        self,
        bounds: Bounds,
        chooser: Chooser,
        backend: Callable[[], Backend],
        windows: Callable[[], Sequence[Window]],
        *,
        allowed: Callable[[], None],
        occupied: Callable[[], str | None],
        record: Callable[..., None],
        pause: Callable[[float], None] = time.sleep,
        bar: Callable[[], Any] = lambda: None,
        acted: Callable[[], None] = lambda: None,
    ) -> None:
        """``allowed`` raises when the permission is gone; ``occupied`` says who else has the computer now, if anyone;
        ``record`` writes the audit log and raises when it can't. ``bar`` is the one the person at the computer sees and
        the AI doesn't, so its clicks go to what lies under it; ``acted`` hears of each action that sent something."""
        self._bar, self._acted = bar, acted
        self._bounds, self._chooser, self._make, self._windows = bounds, chooser, backend, windows
        self._allowed, self._occupied, self._record, self._pause = allowed, occupied, record, pause
        self._lock = threading.Lock()
        self._stopped = False

    def stop(self) -> None:
        """End it, whatever is running: an action lets go of everything at its next step, within a moment."""
        self._stopped = True

    def run(self, action: Any) -> dict[str, Any]:
        """Carry out ``action``; ``outcome`` is completed, refused (nothing was sent) or indeterminate (part was)."""
        with self._lock:
            state, sent, backend = InputState(), 0, None
            described: dict[str, Any] = {}
            try:
                if not isinstance(action, dict):
                    raise ActionRefused("malformed action")
                points, steps = plan(action)
                described = describe(action)
                self._check(None)
                # Opened for each action: only one part of a program can hear this computer's own mouse and keyboard at a
                # time, and the owner's remote desktop needs that too. One kept open could have gone deaf unnoticed.
                backend = self._make()
                self._pause(LISTEN)
                self._check(backend)
                if points:
                    self._tell_bar("let_through")
                target = self._target(backend, points)
                described["program"] = target.executable
                self._record("live_input_started", **described)  # audited before it takes effect
                for step in steps:
                    self._check(backend)
                    if action["action"] == "type" and backend.window_in_front() != target.handle:
                        raise ActionRefused("another window came to the front")
                    if points:
                        self._tell_bar("let_through")
                    events = state.events(step, self._bounds)
                    backend.play(events)
                    sent += len(step["text"]) if step["type"] == "text" else len(events)
                    self._pause(TYPING_PAUSE if step["type"] == "text" else PAUSE)
                result: dict[str, Any] = {"outcome": "completed"}
            except Exception as exc:  # noqa: BLE001 -- refused above, the permission is gone, the log can't be written, ...
                result = {"outcome": "indeterminate" if sent else "refused", "reason": str(exc) or type(exc).__name__}
                self._tell_bar("solid")  # perhaps the person here wants to press Stop
                if sent and action["action"] == "type":
                    result["characters_sent"] = sent
            finally:
                if backend is not None:
                    for end in (lambda: backend.play(state.release()), backend.close, *((self._acted,) if sent else ())):
                        with contextlib.suppress(Exception):
                            end()
            with contextlib.suppress(Exception):
                self._record("live_input_ended", **described, **{**result, "reason": result.get("reason", "")[:200] or None})
            return result

    def _tell_bar(self, what: str) -> None:
        with contextlib.suppress(Exception):  # it turns solid by itself
            getattr(self._bar(), what, lambda: None)()

    def _check(self, backend: Backend | None) -> None:
        if self._stopped:
            raise ActionRefused("consent_required: the desktop access ended")
        self._allowed()
        who = self._occupied()
        if who == "owner":
            raise ActionRefused("the owner is controlling this computer through remote desktop; wait until they finish")
        if who is not None:
            raise ActionRefused(who)
        if backend is not None and backend.someone_else(YIELD_SECONDS):
            raise ActionRefused("the person at the computer is using the mouse or keyboard; wait, then look again")

    def _target(self, backend: Backend, points: list[tuple[float, float]]) -> Window:
        """The window that would receive the action, if the AI may use it."""
        left, top, width, height = self._bounds
        handles = [backend.window_at(left + min(width - 1, int(x * width)), top + min(height - 1, int(y * height)))
                   for x, y in points] or [backend.window_in_front()]
        windows = self._windows()
        found, hidden = {w.handle: w for w in windows}, self._chooser.hidden(windows)
        for handle in handles:
            window = found.get(handle)
            if window is None or handle in hidden:
                raise ActionRefused("that window is hidden from you, so you can't use it" if points else
                                    "the window in front is hidden from you, or there is none, so keys can't go to it")
            if backend.elevated(handle):
                raise ActionRefused("that program runs as administrator, and Windows doesn't let this one control it; ask "
                                    "the person at the computer")
        return found[handles[0]]
