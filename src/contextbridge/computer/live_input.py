"""An AI's mouse and keyboard in a live view (docs/webrtc-desktop-design.md, milestone W2), on the device.

Each action is complete in itself: a click, a drag, some text, one key combination. Nothing stays held down between two
actions, so a model that thinks for a minute leaves no key pressed. Before anything moves, and again right before
each step, the action is checked: the person's permission, the person's own mouse and keyboard, who else is in control,
and which window would receive it: the same one as at the start, and still one the AI may see. If that can't be told, the
action stops. Windows can't check and send in one go, so a window that changes in the moment between the two is still
missed. What is typed is never logged, only counted.
"""

from __future__ import annotations

import contextlib
import re
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any, Protocol

from .capture import MAX_WINDOWS, Chooser, Rect, Window
from .remote_input import KEYS, MAX_TEXT, YIELD_SECONDS, Bounds, Event, InputState

ACTIONS = ("click", "move", "drag", "scroll", "type", "press")
MAX_TYPED = 2000
TYPED_AT_ONCE = 10  # characters between two checks
MAX_NOTCHES = 20
DRAG_STEPS = 12
PAUSE = 0.02
MAX_BREAKS = 100  # line breaks and tabs in one text: each may move the focus, so each is waited for
BREAK_PAUSE = 0.1
UNDER_WAY = 0.25  # how long before it arrived a picture may have been taken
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
_RESERVED = frozenset({"KeyS", "KeyP"})  # with ctrl, alt and shift: Stop and Pause, for the person at the computer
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

    def windows_with_focus(self) -> list[int]:
        """The top-level windows that the program in front gives keys to: of its control with the focus, of its menu."""

    def windows_holding_mouse(self) -> list[int]:
        """The top-level windows that get all mouse input now, wherever the pointer is; usually none."""

    def elevated(self, window: int) -> bool:
        """Whether that window's program runs as administrator, or this can't be told."""

    def let_go(self) -> bool:
        """Release what typing left down when it failed half way; False if some of it may still be down."""

    def close(self) -> None: ...


def key_codes(keys: Any) -> list[str]:
    """``ctrl+shift+s`` as key codes: any modifiers, then at most one other key."""
    if not isinstance(keys, str) or not 0 < len(keys) <= 64:
        raise ValueError("keys must be a combination such as ctrl+s, alt+tab or enter")
    codes = []
    for name in keys.lower().replace(" ", "").split("+"):
        code = _NAMES.get(name)
        if code is None or code not in KEYS:
            # Not repeated, since it is logged: it could be a password that was meant to be typed.
            raise ValueError("unknown key; use names such as ctrl, alt, shift, win, enter, tab, f5, a or 1")
        codes.append(code)
    if len(set(codes)) != len(codes) or any(c not in _MODIFIERS for c in codes[:-1]):
        raise ValueError("keys must be modifiers followed by at most one other key")
    held = {*codes, *(("ControlLeft", "AltLeft") if "AltRight" in codes else ())}  # AltGr is both
    if held >= {"ControlLeft", "AltLeft", "ShiftLeft"} and held & _RESERVED:
        raise ValueError("that combination is for the person at the computer")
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
        if text.count("\n") + text.count("\t") > MAX_BREAKS:
            raise ValueError(f"text may have at most {MAX_BREAKS} line breaks and tabs; type it in parts")
        size = min(TYPED_AT_ONCE, MAX_TEXT)
        # Enter and Tab can move the focus, so what follows one waits for the next check.
        parts = re.findall(rf"[^\n\t]{{0,{size - 1}}}[\n\t]|[^\n\t]{{1,{size}}}", text)
        return [], [{"type": "text", "text": part} for part in parts]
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


class FrontWatch:
    """Notes when another window comes to the front, so that keys go only to the one the AI saw there."""

    def __init__(self, look: Callable[[], int], while_: Callable[[], bool], pause: float = 0.05) -> None:
        self._look, self._while, self._pause = look, while_, pause
        self._now = -1, time.monotonic()  # the window, and since when
        threading.Thread(target=self._run, name="live-input-front", daemon=True).start()

    def _run(self) -> None:
        while self._while():
            self.note()
            time.sleep(self._pause)

    def note(self) -> None:
        try:
            window = self._look()
        except Exception:  # noqa: BLE001 -- not knowing counts as a change
            window = -1
        if window != self._now[0] or window == -1:
            self._now = window, time.monotonic()

    def changed_since(self, when: float) -> bool:
        self.note()
        return self._now[1] > when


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
        turn: threading.Lock | None = None,
        front: Callable[[float], bool] = lambda when: False,
    ) -> None:
        """``allowed`` raises when the permission is gone; ``occupied`` says who else has the computer now, if anyone;
        ``record`` writes the audit log and raises when it can't. ``bar`` is the one the person at the computer sees and
        the AI doesn't, so its clicks go to what lies under it; ``acted`` hears of each action that sent something. Those
        that share ``turn`` run one at a time: one that is ending lets go of everything before the next begins. ``front`` says whether
        another window came to the front since a time."""
        self._bar, self._acted, self._front_changed = bar, acted, front
        self._bounds, self._chooser, self._make, self._windows = bounds, chooser, backend, windows
        self._allowed, self._occupied, self._record, self._pause = allowed, occupied, record, pause
        self._area = Rect(bounds[0], bounds[1], bounds[0] + bounds[2], bounds[1] + bounds[3])
        self._lock = turn or threading.Lock()
        self._stopped = False

    def stop(self) -> None:
        """End it, whatever is running: an action lets go of everything at its next step, within a moment."""
        self._stopped = True

    def run(self, action: Any, age: Any = 0.0) -> dict[str, Any]:
        """Carry out ``action``, decided on a picture that arrived ``age`` seconds ago; ``outcome`` is completed, refused (nothing was sent) or indeterminate (part was)."""
        asked = time.monotonic()
        with self._lock:
            state, sent, tried, backend = InputState(), 0, False, None
            described: dict[str, Any] = {}
            owed: list[Event] = []  # what the step under way lets go of, until it has
            try:
                if not isinstance(action, dict):
                    raise ActionRefused("malformed action")
                _, steps = plan(action)
                described = describe(action)
                self._check(None)
                # Opened for each action: only one part of a program can hear this computer's own mouse and keyboard at a
                # time, and the owner's remote desktop needs that too. One kept open could have gone deaf unnoticed.
                backend = self._make()
                self._pause(LISTEN)
                self._check(backend)
                route = _Route(steps, action["action"] == "drag")
                if route.pointer:
                    self._tell_bar("let_through")
                windows = self._listed()
                route.found = {place: self._receiver(backend, place, windows) for place in route.places}
                if route.uses_front:
                    route.front = self._receiver(backend, None, windows)
                if route.uses_front or not route.pointer:
                    # Keys have no place in the picture to compare, so the window in front must have been there then.
                    known = isinstance(age, (int, float)) and not isinstance(age, bool) and 0 <= age < 86400
                    if not known or self._front_changed(asked - age - UNDER_WAY):
                        raise ActionRefused("another window came to the front since that picture; look again")
                described["program"] = route.target.executable
                self._record("live_input_started", **described)  # audited before it takes effect
                for step in steps:
                    self._check(backend)
                    if route.pointer:
                        self._tell_bar("let_through")
                    self._aim(backend, route, step)
                    events = state.events(step, self._bounds)
                    tried = True  # it may have been sent even if this fails
                    owed = [e for e in events if e[0] in ("button", "key") and e[-1] is False]
                    backend.play(events)
                    owed = []
                    sent += len(step["text"]) if step["type"] == "text" else len(events)
                    self._pause(PAUSE if step["type"] != "text" else
                                BREAK_PAUSE if step["text"][-1] in "\n\t" else TYPING_PAUSE)
                result: dict[str, Any] = {"outcome": "completed"}
            except Exception as exc:  # noqa: BLE001 -- refused above, the permission is gone, the log can't be written, ...
                result = {"outcome": "indeterminate" if tried else "refused", "reason": str(exc) or type(exc).__name__}
                self._tell_bar("solid")  # perhaps the person here wants to press Stop
                if tried and action["action"] == "type":
                    result["characters_sent"] = sent
            finally:
                if backend is not None:
                    released = self._let_go(backend, [*owed, *state.release()])
                    try:
                        released = backend.let_go() and released
                    except Exception:  # noqa: BLE001 -- not knowing counts as still down
                        released = False
                    if not released:
                        result = {**result, "outcome": "indeterminate", "reason": "a key or mouse button may still be held "
                                  "down on the computer; ask the person there to press and release it"}
                    for end in (backend.close, *((self._acted,) if tried else ())):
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

    @staticmethod
    def _let_go(backend: Backend, events: list[Event]) -> bool:
        """Release everything held; False if some of it may still be down."""
        if not events:
            return True
        with contextlib.suppress(Exception):
            backend.play(events)
            return True
        released = True
        for event in events:  # one that fails must not keep the others down
            try:
                backend.play([event])
            except Exception:  # noqa: BLE001 -- said in the result
                released = False
        return released

    def _aim(self, backend: Backend, route: _Route, step: Message) -> None:
        """Right before a step: whether it would still reach the window the action began with, and one the AI may use."""
        place = route.follow(step)
        lets_go = step.get("down") is False
        if lets_go and not (route.drag and step["type"] == "button"):
            return  # always allowed: a key left down would be worse. What a drag drops is still looked at, to say so
        windows = self._listed()
        # The place is looked up after the list, so that as little as possible lies between that and the input.
        self._receiver(backend, place, windows, route.expected(place))
        if route.held:  # it gets the rest of the drag, whatever lies under the pointer
            self._permit(backend, route.target.handle, windows, route.target)
        if route.uses_front:
            # Modifiers go to the window in front even here, and so does the wheel on a computer set that way.
            self._receiver(backend, None, windows, route.expected_front())

    def _listed(self) -> dict[int, Window]:
        try:
            windows = self._windows()
        except Exception as exc:  # noqa: BLE001 -- not knowing counts as hidden
            raise ActionRefused(_UNSURE) from exc
        if len(windows) >= MAX_WINDOWS:  # cut off
            raise ActionRefused(_UNSURE)
        return {w.handle: w for w in windows}

    def _receiver(self, backend: Backend, place: Place | None, windows: dict[int, Window],
                  expected: Sequence[Window] | None = None) -> Window:
        """The window that would receive input now, at ``place`` or, for keys, in front; refused unless the AI may use it
        and, if any are ``expected``, it is one of those."""
        try:
            if place is None:
                handle = backend.window_in_front()
            else:
                left, top, width, height = self._bounds
                handle = backend.window_at(left + min(width - 1, int(place[0] * width)),
                                           top + min(height - 1, int(place[1] * height)))
            window = windows.get(handle)
            if expected is not None and not any(
                    handle == w.handle and window is not None and window.executable == w.executable for w in expected):
                raise ActionRefused("another window came to the front" if place is None else "another window is there now")
            # Windows gives keys to the control with the focus, and the mouse to a window that holds it.
            others = backend.windows_with_focus() if place is None else backend.windows_holding_mouse()
        except ActionRefused:
            raise
        except Exception as exc:  # noqa: BLE001 -- not knowing counts as hidden
            raise ActionRefused(_UNSURE) from exc
        found = self._permit(backend, handle, windows, keys=place is None)
        for other in others:
            # A menu or a tool window of the same program is usual; any other is not where the AI meant it to go.
            if other and other != handle and self._permit(backend, other, windows, keys=place is None).executable not in {
                    w.executable for w in (found, *(expected or ()))}:
                raise ActionRefused("another program's window takes that input now; look again")
        return found

    def _permit(self, backend: Backend, handle: int, windows: dict[int, Window], same: Window | None = None,
                keys: bool = False) -> Window:
        """That window, if the AI may use it and, with ``same``, it is still the same program's."""
        window = windows.get(handle)
        if window is None or handle in self._chooser.hidden(windows.values()):  # the taskbar too, if it could name one
            raise ActionRefused("the window in front is hidden from you, or there is none, so keys can't go to it" if keys else
                                "that window is hidden from you, so you can't use it")
        if same is not None and window.executable != same.executable:
            raise ActionRefused("another window is there now")
        if window.uncaptured or window.cloaked or window.minimized or window.frame.intersect(self._area).empty:
            raise ActionRefused("that window isn't in your picture, so you can't use it")
        try:
            elevated = backend.elevated(handle)
        except Exception as exc:  # noqa: BLE001 -- not knowing counts as such
            raise ActionRefused(_UNSURE) from exc
        if elevated:
            raise ActionRefused("that program runs as administrator, so you can't control it; ask the person at the computer")
        return window


Place = tuple[float, float]
_UNSURE = "this computer couldn't tell which window would receive the input"


class _Route:
    """Where an action goes: each place its pointer touches, in order, or the window in front for keys (``None``)."""

    def __init__(self, steps: list[Message], drag: bool) -> None:
        self.drag = drag
        places = [place for step in steps if (place := self._place(step)) is not None]
        # A drag is looked at along its whole way before it starts: stopping half way would drop it there.
        self.places: list[Place | None] = list(dict.fromkeys(places)) or [None]
        self.found: dict[Place | None, Window] = {}
        self._at: Place | None = None
        # A pointer action with modifiers or the wheel depends on two windows, which can change one without the other.
        self.uses_front = bool(places) and any(step["type"] in ("key", "wheel") for step in steps)
        self.front: Window | None = None
        self._pressing = self._pressed = False
        self.held = False  # whether the drag's button is down already

    @staticmethod
    def _place(step: Message) -> Place | None:
        return (step["x"], step["y"]) if step["type"] in ("move", "button") and "x" in step else None

    @property
    def pointer(self) -> bool:
        """Whether it uses the mouse pointer, and so depends on what lies under it."""
        return self.places != [None]

    @property
    def target(self) -> Window:
        return self.found[self.places[0]]

    def follow(self, step: Message) -> Place | None:
        """Where the pointer is for this step; None for keys alone."""
        self._at = self._place(step) or self._at
        self.held = self.drag and (self.held or self._pressing)
        self._pressing = step["type"] == "button" and step["down"]
        return self._at

    def expected(self, place: Place | None) -> list[Window]:
        """What may be there: what was there at the start and, during a drag, the window dragged from, which may follow."""
        return [self.found[place], *([self.target] if self.drag else [])]

    def expected_front(self) -> list[Window]:
        """What may be in front: what was at the start and, once a button was pressed, the window that was clicked."""
        assert self.front is not None
        allowed = [self.front, *([self.target] if self._pressed else [])]
        self._pressed = self._pressed or self._pressing
        return allowed
