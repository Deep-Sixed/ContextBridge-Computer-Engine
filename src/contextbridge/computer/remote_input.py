"""Mouse and keyboard for the owner's remote desktop (milestone R2a; docs/remote-desktop-design.md).

:class:`InputState` turns a viewer's messages into input events and remembers what is held down,
so that everything can be let go of when the viewer goes quiet. It has no Windows calls and is tested everywhere.
:class:`InputThread` plays the events through a :class:`Backend` on a thread of its own.

What is typed is never logged, only counted.
"""

from __future__ import annotations

import contextlib
import math
import os
import queue
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol

QUIET_SECONDS = 2.0  # a viewer that says nothing for this long lets go of everything
YIELD_SECONDS = 1.0  # after the person at the computer moves or types, remote input waits this long
MAX_TEXT = 500
MAX_QUEUED = 512
WHEEL_LIMIT = 120 * 20
BY_LIMIT = 4000  # the farthest one message moves the pointer, in mouse steps

# KeyboardEvent.code -> (scan code, extended). Physical keys, so the device's own layout decides the letter.
_PLAIN = {
    "Escape": 0x01, "Digit1": 0x02, "Digit2": 0x03, "Digit3": 0x04, "Digit4": 0x05, "Digit5": 0x06, "Digit6": 0x07,
    "Digit7": 0x08, "Digit8": 0x09, "Digit9": 0x0A, "Digit0": 0x0B, "Minus": 0x0C, "Equal": 0x0D, "Backspace": 0x0E,
    "Tab": 0x0F, "KeyQ": 0x10, "KeyW": 0x11, "KeyE": 0x12, "KeyR": 0x13, "KeyT": 0x14, "KeyY": 0x15, "KeyU": 0x16,
    "KeyI": 0x17, "KeyO": 0x18, "KeyP": 0x19, "BracketLeft": 0x1A, "BracketRight": 0x1B, "Enter": 0x1C,
    "ControlLeft": 0x1D, "KeyA": 0x1E, "KeyS": 0x1F, "KeyD": 0x20, "KeyF": 0x21, "KeyG": 0x22, "KeyH": 0x23,
    "KeyJ": 0x24, "KeyK": 0x25, "KeyL": 0x26, "Semicolon": 0x27, "Quote": 0x28, "Backquote": 0x29, "ShiftLeft": 0x2A,
    "Backslash": 0x2B, "KeyZ": 0x2C, "KeyX": 0x2D, "KeyC": 0x2E, "KeyV": 0x2F, "KeyB": 0x30, "KeyN": 0x31,
    "KeyM": 0x32, "Comma": 0x33, "Period": 0x34, "Slash": 0x35, "ShiftRight": 0x36, "NumpadMultiply": 0x37,
    "AltLeft": 0x38, "Space": 0x39, "CapsLock": 0x3A, "F1": 0x3B, "F2": 0x3C, "F3": 0x3D, "F4": 0x3E, "F5": 0x3F,
    "F6": 0x40, "F7": 0x41, "F8": 0x42, "F9": 0x43, "F10": 0x44, "NumLock": 0x45, "ScrollLock": 0x46, "Numpad7": 0x47,
    "Numpad8": 0x48, "Numpad9": 0x49, "NumpadSubtract": 0x4A, "Numpad4": 0x4B, "Numpad5": 0x4C, "Numpad6": 0x4D,
    "NumpadAdd": 0x4E, "Numpad1": 0x4F, "Numpad2": 0x50, "Numpad3": 0x51, "Numpad0": 0x52, "NumpadDecimal": 0x53,
    "IntlBackslash": 0x56, "F11": 0x57, "F12": 0x58, "IntlRo": 0x73, "IntlYen": 0x7D,
}
_EXTENDED = {
    "NumpadEnter": 0x1C, "ControlRight": 0x1D, "NumpadDivide": 0x35, "PrintScreen": 0x37, "AltRight": 0x38,
    "Home": 0x47, "ArrowUp": 0x48, "PageUp": 0x49, "ArrowLeft": 0x4B, "ArrowRight": 0x4D, "End": 0x4F,
    "ArrowDown": 0x50, "PageDown": 0x51, "Insert": 0x52, "Delete": 0x53, "MetaLeft": 0x5B, "MetaRight": 0x5C,
    "ContextMenu": 0x5D,
}
KEYS: dict[str, tuple[int, bool]] = {**{k: (v, False) for k, v in _PLAIN.items()},
                                     **{k: (v, True) for k, v in _EXTENDED.items()}}
BUTTONS = ("left", "middle", "right", "back", "forward")  # by PointerEvent.button

Bounds = tuple[int, int, int, int]  # left, top, width, height of the streamed monitor, in physical pixels
Event = tuple[Any, ...]


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


class InputState:
    """What one viewer has asked for and is holding down."""

    def __init__(self) -> None:
        self.keys: dict[str, None] = {}  # held, in the order pressed
        self.buttons: dict[str, None] = {}
        self.clicks = self.presses = 0  # for the audit log
        self._wheel = [0.0, 0.0]
        self._by = [0.0, 0.0]

    def events(self, message: dict[str, Any], bounds: Bounds | None) -> list[Event]:
        """The input events for one message; none for anything malformed, unknown or outside the picture."""
        kind = message.get("type")
        if kind == "move":
            return self._move(message, bounds)
        if kind == "by":  # how far a locked mouse moved: for programs that turn a view with it, past any edge
            for i, axis in enumerate(("x", "y")):
                amount = _number(message.get(axis))
                if amount is None or bounds is None:
                    return []
                self._by[i] = max(-BY_LIMIT, min(BY_LIMIT, self._by[i] + amount))
            x, y = int(self._by[0]), int(self._by[1])
            self._by = [self._by[0] - x, self._by[1] - y]
            return [("by", x, y)] if x or y else []
        if kind == "button":
            index, down = message.get("button"), message.get("down")
            if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(BUTTONS) \
                    or not isinstance(down, bool):
                return []
            name = BUTTONS[index]
            if not down:
                return [("button", name, False)] if self._let_go(self.buttons, name) else []
            here = message.get("here") is True and bounds is not None  # a locked mouse presses where the pointer is
            place = [] if here else self._move(message, bounds)
            if not (place or here) or name in self.buttons:
                return []
            self.buttons[name] = None
            self.clicks += 1
            return [*place, ("button", name, True)]
        if kind == "wheel":
            found: list[Event] = []
            for i, axis in enumerate(("x", "y")):
                amount = _number(message.get(axis))
                if amount is None:
                    continue
                self._wheel[i] = max(-WHEEL_LIMIT, min(WHEEL_LIMIT, self._wheel[i] + amount))
                whole = int(self._wheel[i])
                if whole:
                    self._wheel[i] -= whole
                    found.append(("wheel", axis, whole))
            return found
        if kind == "key":
            code, down = message.get("code"), message.get("down")
            if not isinstance(code, str) or code not in KEYS or not isinstance(down, bool):
                return []
            if not down:
                return [("key", *KEYS[code], False)] if self._let_go(self.keys, code) else []
            if code not in self.keys:
                self.presses += 1
                self.keys[code] = None
            return [("key", *KEYS[code], True)]  # again while held: the viewer's own key repeat
        if kind == "text":
            text = message.get("text")
            if not isinstance(text, str) or not text or len(text) > MAX_TEXT:
                return []
            text = "".join(c for c in text.replace("\r\n", "\n") if c in "\n\t" or c.isprintable())
            self.presses += len(text)
            return [*self.release(), ("text", text)] if text else []
        if kind == "release":
            return self.release()
        return []

    @staticmethod
    def _let_go(held: dict[str, None], name: str) -> bool:
        if name not in held:
            return False
        del held[name]
        return True

    @staticmethod
    def _move(message: dict[str, Any], bounds: Bounds | None) -> list[Event]:
        x, y = _number(message.get("x")), _number(message.get("y"))
        if bounds is None or x is None or y is None or not (0 <= x <= 1 and 0 <= y <= 1):
            return []
        left, top, width, height = bounds
        return [("move", left + min(width - 1, int(x * width)), top + min(height - 1, int(y * height)))]

    def release(self) -> list[Event]:
        """Let go of everything, last pressed first."""
        found: list[Event] = [("button", b, False) for b in reversed(self.buttons)]
        found += [("key", *KEYS[k], False) for k in reversed(self.keys)]
        self.buttons.clear()
        self.keys.clear()
        self._wheel = [0.0, 0.0]
        self._by = [0.0, 0.0]
        return found


class Backend(Protocol):
    def play(self, events: list[Event]) -> None: ...

    def someone_else(self) -> bool:
        """Whether this computer's own mouse or keyboard is in use at this moment."""

    def blocked(self) -> bool:
        """Whether the window in front belongs to a program that ignores this one's input."""

    def pointer(self) -> tuple[int, int, str] | None:
        """Where the pointer is, and its shape as a CSS cursor name."""

    def close(self) -> None: ...


class InputThread:
    """Plays a session's input in order, on its own thread: a slow program must not hold up the stream."""

    def __init__(self, backend: Backend, *, refused: Callable[[], bool] = lambda: False,
                 clock: Callable[[], float] = time.monotonic, bar: Any = None) -> None:
        """``bar`` is the session's bar on this computer's screen, which the viewer doesn't see: remote clicks go through
        it, and it is there again for the person at the computer as soon as they move."""
        self.state, self._bar = InputState(), bar
        self.backend, self._refused, self._clock = backend, refused, clock
        self._queue: queue.Queue[tuple[dict[str, Any], Bounds | None] | None] = queue.Queue(MAX_QUEUED)
        self._heard = clock()
        self.yielding = False
        self._yield_until = 0.0
        self._thread = threading.Thread(target=self._run, name="remote-input", daemon=True)
        self._thread.start()

    def heard(self) -> None:
        """The viewer is still there, whatever it said."""
        self._heard = self._clock()

    def pressed_here(self) -> bool:
        """Whether a press just now came from this computer's own mouse or keyboard, not from the viewer."""
        try:
            return bool(self.backend.someone_else())
        except Exception:  # noqa: BLE001 -- not knowing counts as someone being there
            return True

    def put(self, message: dict[str, Any], bounds: Bounds | None) -> None:
        with contextlib.suppress(queue.Full):  # far behind: drop rather than play it late
            self._queue.put_nowait((message, bounds))

    def close(self) -> None:
        """Let go of everything and stop. Blocks briefly, so call it off the event loop."""
        with contextlib.suppress(queue.Full):
            self._queue.put_nowait(None)
        self._closing = True
        self._thread.join(3)

    _closing = False

    def _run(self) -> None:
        try:
            while not self._closing:
                try:
                    item = self._queue.get(timeout=0.25)
                except queue.Empty:
                    self._notice()
                    if self.yielding or self._clock() - self._heard > QUIET_SECONDS:
                        self._play(self.state.release())
                    continue
                if item is None:
                    return
                self._one(*item)
        finally:
            self._play(self.state.release())
            with contextlib.suppress(Exception):
                self.backend.close()

    def _notice(self) -> None:
        try:
            if self.backend.someone_else():
                self._yield_until = self._clock() + YIELD_SECONDS
            self.yielding = self._refused() or self._clock() < self._yield_until
        except Exception:  # noqa: BLE001 -- not knowing counts as someone being there
            self.yielding = True

    def _one(self, message: dict[str, Any], bounds: Bounds | None) -> None:
        # Later moves replace this one when it is only a move and more are waiting.
        if message.get("type") == "move" and not self._queue.empty():
            with self._queue.mutex:
                following = self._queue.queue[0]
            if following is not None and following[0].get("type") == "move":
                return
        self._notice()
        if self.yielding and not (message.get("type") in ("key", "button") and message.get("down") is False):
            self._play(self.state.release())
            self._tell_bar("solid")
            return
        if message.get("here") is True and message.get("down") is True and not self._shown(bounds):
            return
        if message.get("type") in ("move", "by", "button", "wheel"):
            self._tell_bar("let_through")
        self._play(self.state.events(message, bounds))

    def _shown(self, bounds: Bounds | None) -> bool:
        """Whether the pointer is on the monitor being streamed. A locked mouse can leave it, and a press there would
        land on something nobody watching can see."""
        try:
            found = self.backend.pointer()
        except Exception:  # noqa: BLE001 -- not knowing counts as elsewhere
            return False
        return found is not None and bounds is not None and (
            0 <= found[0] - bounds[0] < bounds[2] and 0 <= found[1] - bounds[1] < bounds[3])

    def _tell_bar(self, what: str) -> None:
        if self._bar is not None:
            with contextlib.suppress(Exception):  # it turns solid by itself, so the worst is a remote press on Stop
                getattr(self._bar, what)()

    def _play(self, events: list[Event]) -> None:
        if events:
            with contextlib.suppress(Exception):  # Windows refused it, for example on the secure desktop
                self.backend.play(events)


def _input_types() -> tuple[Any, Any, Any]:
    """``MOUSEINPUT``, ``KEYBDINPUT`` and ``INPUT`` of ``SendInput``."""
    import ctypes
    from ctypes import wintypes as w

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [("dx", w.LONG), ("dy", w.LONG), ("mouseData", w.DWORD), ("dwFlags", w.DWORD), ("time", w.DWORD),
                    ("dwExtraInfo", ctypes.c_size_t)]

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [("wVk", w.WORD), ("wScan", w.WORD), ("dwFlags", w.DWORD), ("time", w.DWORD),
                    ("dwExtraInfo", ctypes.c_size_t)]

    class BODY(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT)]

    class INPUT(ctypes.Structure):
        _fields_ = [("type", w.DWORD), ("body", BODY)]

    return MOUSEINPUT, KEYBDINPUT, INPUT


def window_in_front() -> int:  # pragma: no cover - Windows
    """The top-level window in front, without opening a backend."""
    import ctypes
    from ctypes import wintypes as w

    user = ctypes.WinDLL("user32")
    user.GetForegroundWindow.restype, user.GetForegroundWindow.argtypes = w.HWND, []
    user.GetAncestor.restype, user.GetAncestor.argtypes = w.HWND, [w.HWND, w.UINT]
    window = user.GetForegroundWindow()
    return int(user.GetAncestor(window, 2) or window or 0) if window else 0


class WindowsBackend:  # pragma: no cover - Windows
    """``SendInput``, from this process's own rights: Windows drops it silently for programs with more of them."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes as w

        self._c, self._w = ctypes, w
        self._u = u = ctypes.WinDLL("user32", use_last_error=True)
        self._k = k = ctypes.WinDLL("kernel32", use_last_error=True)
        self._a = a = ctypes.WinDLL("advapi32", use_last_error=True)

        class CURSORINFO(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("flags", w.DWORD), ("hCursor", w.HANDLE), ("ptScreenPos", w.POINT)]

        self._MOUSE, self._KEY, self._INPUT = _input_types()
        INPUT = self._INPUT
        self._CURSOR = CURSORINFO

        class GUITHREADINFO(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("flags", w.DWORD), ("hwndActive", w.HWND), ("hwndFocus", w.HWND),
                        ("hwndCapture", w.HWND), ("hwndMenuOwner", w.HWND), ("hwndMoveSize", w.HWND),
                        ("hwndCaret", w.HWND), ("rcCaret", w.RECT)]

        self._GUI = GUITHREADINFO

        def sig(fn: Any, result: Any, *args: Any) -> None:
            fn.restype, fn.argtypes = result, list(args)

        sig(u.SendInput, w.UINT, w.UINT, ctypes.POINTER(INPUT), ctypes.c_int)
        sig(u.GetSystemMetrics, ctypes.c_int, ctypes.c_int)
        sig(u.GetMessageW, ctypes.c_int, ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT)
        sig(u.DispatchMessageW, ctypes.c_ssize_t, ctypes.POINTER(w.MSG))
        sig(u.PostThreadMessageW, w.BOOL, w.DWORD, w.UINT, w.WPARAM, w.LPARAM)
        sig(u.DestroyWindow, w.BOOL, w.HWND)
        sig(u.GetCursorInfo, w.BOOL, ctypes.POINTER(CURSORINFO))
        sig(u.LoadCursorW, w.HANDLE, w.HINSTANCE, ctypes.c_void_p)
        sig(u.GetForegroundWindow, w.HWND)
        sig(u.GetGUIThreadInfo, w.BOOL, w.DWORD, ctypes.POINTER(GUITHREADINFO))
        sig(u.GetAncestor, w.HWND, w.HWND, w.UINT)
        sig(u.WindowFromPoint, w.HWND, w.POINT)
        sig(u.GetWindowThreadProcessId, w.DWORD, w.HWND, ctypes.POINTER(w.DWORD))
        sig(k.GetCurrentThreadId, w.DWORD)
        sig(k.OpenProcess, w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        sig(k.CloseHandle, w.BOOL, w.HANDLE)
        sig(a.OpenProcessToken, w.BOOL, w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE))
        sig(a.GetTokenInformation, w.BOOL, w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD))
        names = {32512: "default", 32513: "text", 32514: "wait", 32515: "crosshair", 32642: "nwse-resize",
                 32643: "nesw-resize", 32644: "ew-resize", 32645: "ns-resize", 32646: "move", 32648: "not-allowed",
                 32649: "pointer", 32650: "progress", 32651: "help"}
        self._shapes = {u.LoadCursorW(None, number): name for number, name in names.items()}
        self._own = self._elevated(None)
        self._owed: list[Any] = []
        self._person, self._listener, self.hears_person = -1e9, 0, False
        ready = threading.Event()
        threading.Thread(target=self._listen, args=(ready,), name="remote-input-person", daemon=True).start()
        ready.wait(5)
        if not self.hears_person:  # then nobody here could take over from the remote mouse
            raise OSError("this computer's own mouse and keyboard can't be heard")

    # ------------------------------------------------------------------------------------------------- playing

    _BUTTON = {"left": (0x0002, 0x0004, 0), "right": (0x0008, 0x0010, 0), "middle": (0x0020, 0x0040, 0),
               "back": (0x0080, 0x0100, 1), "forward": (0x0080, 0x0100, 2)}

    def _mouse(self, flags: int, x: int = 0, y: int = 0, data: int = 0) -> Any:
        item = self._INPUT(type=0)
        item.body.mi = self._MOUSE(x, y, data & 0xFFFFFFFF, flags, 0, 0)
        return item

    def _key(self, scan: int, flags: int) -> Any:
        item = self._INPUT(type=1)
        item.body.ki = self._KEY(0, scan, flags, 0, 0)
        return item

    def play(self, events: list[Event]) -> None:
        from .desktop import per_monitor_dpi

        self.let_go()  # first, whatever an earlier one left down
        items: list[Any] = []
        lifts: dict[int, int] = {}  # each typed key's press and its release, which nobody above knows of
        with per_monitor_dpi():
            for event in events:
                kind = event[0]
                if kind == "move":
                    metric = self._u.GetSystemMetrics
                    left, top, width, height = metric(76), metric(77), max(1, metric(78)), max(1, metric(79))
                    # Windows turns 0..65535 back into pixels by rounding down, so round up here.
                    items.append(self._mouse(0x8000 | 0x4000 | 0x0001, -((left - event[1]) * 65536 // width),
                                             -((top - event[2]) * 65536 // height)))
                elif kind == "by":
                    items.append(self._mouse(0x0001, event[1], event[2]))
                elif kind == "button":
                    down, up, data = self._BUTTON[event[1]]
                    items.append(self._mouse(down if event[2] else up, data=data))
                elif kind == "wheel":
                    items.append(self._mouse(0x1000 if event[1] == "x" else 0x0800, data=event[2]))
                elif kind == "key":
                    flags = 0x0008 | (0x0001 if event[2] else 0) | (0 if event[3] else 0x0002)
                    items.append(self._key(event[1], flags))
                elif kind == "text":
                    for character in event[1]:
                        if character in "\n\t":
                            scan = 0x1C if character == "\n" else 0x0F
                            lifts[len(items)] = len(items) + 1
                            items += [self._key(scan, 0x0008), self._key(scan, 0x0008 | 0x0002)]
                            continue
                        raw = character.encode("utf-16-le")
                        for i in range(0, len(raw), 2):
                            unit = int.from_bytes(raw[i:i + 2], "little")
                            lifts[len(items)] = len(items) + 1
                            items += [self._key(unit, 0x0004), self._key(unit, 0x0004 | 0x0002)]
            taken = 0
            for start in range(0, len(items), 64):
                part = items[start:start + 64]
                took = self._send(part)
                taken += took
                if took < len(part):  # on the secure desktop, say. For a program with more rights Windows doesn't tell
                    break  # what follows would arrive with a hole in it
            if taken < len(items):  # Windows takes them in order, so what it took is the first ones
                self._owed += [items[up] for down, up in lifts.items() if down < taken <= up]
                self.let_go()
                raise OSError(f"Windows took only {taken} of {len(items)} input events")

    def _send(self, items: list[Any]) -> int:
        return int(self._u.SendInput(len(items), (self._INPUT * len(items))(*items), self._c.sizeof(self._INPUT)))

    def let_go(self) -> bool:
        """Release typed keys whose press Windows took but not their release; False if one may still be down."""
        self._owed = [item for item in self._owed if self._send([item]) != 1]
        return not self._owed

    # ------------------------------------------------------------------------------------------------- looking

    def someone_else(self, within: float = 0.25) -> bool:
        return time.monotonic() - self._person < within

    def _top(self, window: Any) -> int:
        return int(self._u.GetAncestor(window, 2) or window or 0)  # GA_ROOT

    def window_at(self, x: int, y: int) -> int:
        """The top-level window a click there would reach."""
        from .desktop import per_monitor_dpi

        with per_monitor_dpi():
            return self._top(self._u.WindowFromPoint(self._w.POINT(x, y)))

    def window_in_front(self) -> int:
        return self._top(self._u.GetForegroundWindow())

    def _in_front(self) -> Any:
        """What the program in front says of its focus, its menu and the mouse it holds."""
        info = self._GUI(cbSize=self._c.sizeof(self._GUI))
        if not self._u.GetGUIThreadInfo(0, self._c.byref(info)):
            raise OSError("Windows didn't say which window has the focus")
        return info

    def windows_with_focus(self) -> list[int]:
        info = self._in_front()
        return [self._top(window) for window in (info.hwndFocus, info.hwndMenuOwner) if window]

    def windows_holding_mouse(self) -> list[int]:
        info = self._in_front()
        return [self._top(window) for window in (info.hwndCapture, info.hwndMoveSize) if window]

    def window_with_menu(self) -> int:
        return self._top(self._in_front().hwndMenuOwner)

    def elevated(self, window: int) -> bool:
        """Whether that window's program runs as administrator, or this can't be told. Asked even when this one does too:
        Windows would then let the input through, but an AI has no business there."""
        pid = self._w.DWORD()
        return not self._u.GetWindowThreadProcessId(window, self._c.byref(pid)) or self._elevated(pid.value)

    def _listen(self, ready: threading.Event) -> None:
        """Hear this computer's own mice and keyboards. Raw input names the device each event came from, and none for
        input a program sent; the time of the last input alone couldn't tell the two apart while both are busy."""
        c, w, u = self._c, self._w, self._u

        class DEVICE(c.Structure):
            _fields_ = [("page", w.USHORT), ("usage", w.USHORT), ("flags", w.DWORD), ("target", w.HWND)]

        class HEADER(c.Structure):
            _fields_ = [("type", w.DWORD), ("size", w.DWORD), ("device", w.HANDLE), ("wparam", w.WPARAM)]

        u.CreateWindowExW.restype = w.HWND
        u.CreateWindowExW.argtypes = [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, *[c.c_int] * 4, w.HWND, w.HMENU,
                                      w.HINSTANCE, w.LPVOID]
        u.RegisterRawInputDevices.argtypes = [c.POINTER(DEVICE), w.UINT, w.UINT]
        u.GetRawInputData.restype = w.UINT
        u.GetRawInputData.argtypes = [w.HANDLE, w.UINT, c.c_void_p, c.POINTER(w.UINT), w.UINT]
        window = None
        try:
            self._listener = self._k.GetCurrentThreadId()
            window = u.CreateWindowExW(0, "STATIC", None, 0, 0, 0, 0, 0, w.HWND(-3), None, None, None)
            wanted = (DEVICE * 2)(DEVICE(1, 2, 0x100, window), DEVICE(1, 6, 0x100, window))  # mouse, keyboard
            self.hears_person = bool(window) and bool(u.RegisterRawInputDevices(wanted, 2, c.sizeof(DEVICE)))
            ready.set()
            if not self.hears_person:
                return
            message, header, size = w.MSG(), HEADER(), w.UINT()
            while u.GetMessageW(c.byref(message), None, 0, 0) > 0:
                if message.message == 0x00FF and time.monotonic() - self._person > 0.05:
                    size.value = c.sizeof(HEADER)
                    got = u.GetRawInputData(message.lParam, 0x10000005, c.byref(header), c.byref(size),
                                            c.sizeof(HEADER))
                    if got == c.sizeof(HEADER) and header.device:
                        self._person = time.monotonic()
                u.DispatchMessageW(c.byref(message))
        finally:
            ready.set()
            if window:
                u.DestroyWindow(window)

    def close(self) -> None:
        self.let_go()
        if self._listener:
            self._u.PostThreadMessageW(self._listener, 0x0012, 0, 0)  # WM_QUIT

    def _elevated(self, pid: int | None) -> bool:
        process = self._k.OpenProcess(0x1000, False, pid if pid is not None else os.getpid())
        if not process:
            return True  # a program this one may not even look at has more rights
        token = self._w.HANDLE()
        try:
            if not self._a.OpenProcessToken(process, 0x0008, self._c.byref(token)):
                return True
            value, size = self._w.DWORD(), self._w.DWORD()
            ok = self._a.GetTokenInformation(token, 20, self._c.byref(value), 4, self._c.byref(size))
            return not ok or bool(value.value)
        finally:
            if token:
                self._k.CloseHandle(token)
            self._k.CloseHandle(process)

    def blocked(self) -> bool:
        if self._own:
            return False
        window, pid = self._u.GetForegroundWindow(), self._w.DWORD()
        if not window or not self._u.GetWindowThreadProcessId(window, self._c.byref(pid)):
            return False
        return self._elevated(pid.value)

    def pointer(self) -> tuple[int, int, str] | None:
        from .desktop import per_monitor_dpi

        info = self._CURSOR(self._c.sizeof(self._CURSOR))
        with per_monitor_dpi():
            if not self._u.GetCursorInfo(self._c.byref(info)):
                return None
        shape = self._shapes.get(info.hCursor, "default") if info.flags & 1 else "none"
        return info.ptScreenPos.x, info.ptScreenPos.y, shape
