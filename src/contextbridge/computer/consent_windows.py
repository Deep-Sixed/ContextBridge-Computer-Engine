"""The consent prompt and the access banner on Windows (milestone 2.3c), with plain Win32 windows.

Each window has its own thread and message loop. Only that loop decides that a button was pressed: it takes a
mouse or key message straight from the queue and asks Windows where it came from
(``GetCurrentInputMessageSource``). ``WM_COMMAND`` is ignored, so ``SendInput``, a posted click, ``BM_CLICK`` and
UI Automation's ``Invoke`` (which sends ``BM_CLICK``) can't allow anything. Remote-control programs click with
``SendInput`` too, so they can refuse but not allow, and the prompt says so. This still isn't a security boundary: another
program of the same user can interfere with this process in other ways.

All windows' titles begin with "ContextBridge:", which is on the built-in sensitive list, so an AI's captures blank them.

The bar shown while someone sees the whole screen, the owner or an AI, is also left out of every capture by Windows itself:
it is for the person at the computer, and only covered part of the picture for the viewer. Since the viewer can't see it,
remote clicks pass through.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from .consent import (
    ALLOW,
    CANCELLED,
    DENY,
    DENY_TODAY,
    DISMISSED,
    INTERRUPTED,
    PAUSED_HEADLINE,
    TIMEOUT,
    Prompt,
    SessionStatus,
)
from .desktop import DesktopUnavailable, per_monitor_dpi

if TYPE_CHECKING:
    from .clipboard_access import TextPrompt
    from .remote_desktop import OwnerPrompt

GUARD_SECONDS = 1.0  # clicks and keys already on their way when the prompt appears are ignored
REFUSALS = (("Deny", DENY, 110), ("Don't ask again today", DENY_TODAY, 190))  # (label, answer, width)
BUTTON_GAP = 12
ALLOW_DELAY_SECONDS = 3  # the Allow button is off this long, so a click meant for something else can't grant access
IMO_HARDWARE = 1
NEEDS_HARDWARE_TEXT = ("It was not allowed. \u201c{}\u201d only works with this computer's own mouse or "
                       "keyboard, not over remote control. The other buttons work either way.")
BANNER_TITLE = "ContextBridge: an AI can see your screen"
# Red with white text (0x00BBGGRR): a grey bar went unnoticed by the person it was there to warn.
BANNER_COLOR, BANNER_TEXT_COLOR = 0x001C1CB7, 0x00FFFFFF
# The session bar: the viewer's own colours, and the same red behind who is connected.
BAR_COLOR, BAR_LABEL_COLOR, BAR_TEXT_COLOR = 0x001E1916, 0x00AFA39A, 0x00EDEAE8
LET_THROUGH_SECONDS = 0.4  # how long the bar lets clicks through after the last remote one

WM_DESTROY, WM_CLOSE, WM_SETFONT, WM_CTLCOLORSTATIC = 0x0002, 0x0010, 0x0030, 0x0138
WM_KEYDOWN, WM_KEYUP, WM_KEYLAST, WM_TIMER = 0x0100, 0x0101, 0x0109, 0x0113
WM_LBUTTONDOWN, WM_LBUTTONUP, WM_LBUTTONDBLCLK = 0x0201, 0x0202, 0x0203
WM_COMMAND, WM_NCHITTEST, WM_HOTKEY, WM_WTSSESSION_CHANGE = 0x0111, 0x0084, 0x0312, 0x02B1
VK_TAB, VK_RETURN, VK_SHIFT, VK_ESCAPE, VK_SPACE = 0x09, 0x0D, 0x10, 0x1B, 0x20
VK_LEFT, VK_UP, VK_DOWN = 0x25, 0x26, 0x28
# WTS_CONSOLE_DISCONNECT, WTS_REMOTE_DISCONNECT, WTS_SESSION_LOGOFF, WTS_SESSION_LOCK
SESSION_ENDS = {2: "disconnected", 4: "disconnected", 6: "signed_out", 7: "locked"}


class ButtonPresses:
    """Which button was pressed, from the messages one window thread receives, and whether by hand.

    A press is a button-down and button-up on the same button, or Space down and up while it has the focus. It is
    physical only if both halves came from hardware. Kept free of Windows calls so the rule itself is tested
    everywhere."""

    def __init__(self) -> None:
        self._mouse: tuple[Any, bool] = (None, False)
        self._space: tuple[Any, bool] = (None, False)

    def feed(self, message: int, window: Any, key: int, *, hardware: bool, inside: bool) -> tuple[Any, bool] | None:
        """(the pressed button's window, whether the press was physical), or None."""
        if message in (WM_LBUTTONDOWN, WM_LBUTTONDBLCLK):
            self._mouse = (window, hardware)
        elif message == WM_LBUTTONUP:
            (down, physical), self._mouse = self._mouse, (None, False)
            if window is not None and inside and down == window:
                return window, physical and hardware
        elif message == WM_KEYDOWN and key == VK_SPACE:
            self._space = (window, hardware)
        elif message == WM_KEYUP and key == VK_SPACE:
            (down, physical), self._space = self._space, (None, False)
            if window is not None and down == window:
                return window, physical and hardware
        return None


def accepts(answer: str, physical: bool) -> bool:
    """Allowing takes a physical press. Refusing is always safe, so any press does, remote control included."""
    return physical or answer in (DENY, DENY_TODAY)


def allow_wait(shown_for: float) -> int:
    """Whole seconds until the Allow button can be used, for a prompt shown that long; 0 when it can."""
    return max(0, math.ceil(ALLOW_DELAY_SECONDS - shown_for))


def with_countdown(label: str, wait: int) -> str:
    return f"{label} ({wait})" if wait else label


class _Api:  # pragma: no cover - Windows
    """The Win32 functions used here, with their types, on private DLL handles."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes as w

        self.ctypes, self.w = ctypes, w
        self.user32 = u = ctypes.WinDLL("user32", use_last_error=True)
        self.gdi32 = g = ctypes.WinDLL("gdi32", use_last_error=True)
        self.kernel32 = k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.wtsapi32 = t = ctypes.WinDLL("wtsapi32", use_last_error=True)
        LRESULT, PTR, INT = ctypes.c_ssize_t, ctypes.c_void_p, ctypes.c_int
        self.WNDPROC = ctypes.WINFUNCTYPE(LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [("cbSize", w.UINT), ("style", w.UINT), ("lpfnWndProc", self.WNDPROC), ("cbClsExtra", INT),
                        ("cbWndExtra", INT), ("hInstance", w.HINSTANCE), ("hIcon", w.HANDLE), ("hCursor", w.HANDLE),
                        ("hbrBackground", w.HANDLE), ("lpszMenuName", w.LPCWSTR), ("lpszClassName", w.LPCWSTR),
                        ("hIconSm", w.HANDLE)]

        class INPUT_MESSAGE_SOURCE(ctypes.Structure):
            _fields_ = [("deviceType", INT), ("originId", INT)]

        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("rcMonitor", w.RECT), ("rcWork", w.RECT), ("dwFlags", w.DWORD)]

        self.WNDCLASSEXW, self.INPUT_MESSAGE_SOURCE, self.MONITORINFO = WNDCLASSEXW, INPUT_MESSAGE_SOURCE, MONITORINFO

        def sig(fn: Any, result: Any, *args: Any) -> None:
            fn.restype, fn.argtypes = result, list(args)

        sig(k.GetModuleHandleW, w.HMODULE, w.LPCWSTR)
        sig(u.RegisterClassExW, w.ATOM, ctypes.POINTER(WNDCLASSEXW))
        sig(u.UnregisterClassW, w.BOOL, w.LPCWSTR, w.HINSTANCE)
        sig(u.CreateWindowExW, w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, INT, INT, INT, INT, w.HWND, w.HANDLE,
            w.HINSTANCE, PTR)
        sig(u.DefWindowProcW, LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
        sig(u.DestroyWindow, w.BOOL, w.HWND)
        sig(u.GetMessageW, INT, ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT)
        sig(u.TranslateMessage, w.BOOL, ctypes.POINTER(w.MSG))
        sig(u.DispatchMessageW, LRESULT, ctypes.POINTER(w.MSG))
        sig(u.PostMessageW, w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
        sig(u.PostQuitMessage, None, INT)
        sig(u.SendMessageW, LRESULT, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
        sig(u.SetWindowTextW, w.BOOL, w.HWND, w.LPCWSTR)
        sig(u.EnableWindow, w.BOOL, w.HWND, w.BOOL)
        sig(u.SetTimer, PTR, w.HWND, PTR, w.UINT, PTR)
        sig(u.ShowWindow, w.BOOL, w.HWND, INT)
        sig(u.SetWindowPos, w.BOOL, w.HWND, w.HWND, INT, INT, INT, INT, w.UINT)
        sig(u.SetForegroundWindow, w.BOOL, w.HWND)
        sig(u.SetFocus, w.HWND, w.HWND)
        sig(u.GetFocus, w.HWND)
        sig(u.GetKeyState, ctypes.c_short, INT)
        sig(u.GetClientRect, w.BOOL, w.HWND, ctypes.POINTER(w.RECT))
        sig(u.AdjustWindowRectEx, w.BOOL, ctypes.POINTER(w.RECT), w.DWORD, w.BOOL, w.DWORD)
        sig(u.LoadCursorW, w.HANDLE, w.HINSTANCE, PTR)
        sig(u.GetDC, w.HDC, w.HWND)
        sig(u.ReleaseDC, INT, w.HWND, w.HDC)
        sig(u.DrawTextW, INT, w.HDC, w.LPCWSTR, INT, ctypes.POINTER(w.RECT), w.UINT)
        sig(u.GetCursorPos, w.BOOL, ctypes.POINTER(w.POINT))
        sig(u.MonitorFromPoint, w.HANDLE, w.POINT, w.DWORD)
        sig(u.GetMonitorInfoW, w.BOOL, w.HANDLE, ctypes.POINTER(MONITORINFO))
        sig(u.GetDpiForWindow, w.UINT, w.HWND)
        sig(u.RegisterHotKey, w.BOOL, w.HWND, INT, w.UINT, w.UINT)
        sig(u.UnregisterHotKey, w.BOOL, w.HWND, INT)
        sig(u.GetCurrentInputMessageSource, w.BOOL, ctypes.POINTER(INPUT_MESSAGE_SOURCE))
        sig(u.SetWindowDisplayAffinity, w.BOOL, w.HWND, w.DWORD)
        sig(u.SetLayeredWindowAttributes, w.BOOL, w.HWND, w.DWORD, ctypes.c_ubyte, w.DWORD)
        sig(u.SetWindowLongPtrW, ctypes.c_ssize_t, w.HWND, INT, ctypes.c_ssize_t)
        sig(g.CreateFontW, w.HANDLE, INT, INT, INT, INT, INT, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD,
            w.DWORD, w.DWORD, w.LPCWSTR)
        sig(g.SelectObject, w.HANDLE, w.HDC, w.HANDLE)
        sig(g.DeleteObject, w.BOOL, w.HANDLE)
        sig(g.CreateSolidBrush, w.HANDLE, w.DWORD)
        sig(g.SetTextColor, w.DWORD, w.HDC, w.DWORD)
        sig(g.SetBkColor, w.DWORD, w.HDC, w.DWORD)
        sig(t.WTSRegisterSessionNotification, w.BOOL, w.HWND, w.DWORD)
        sig(t.WTSUnRegisterSessionNotification, w.BOOL, w.HWND)

    def from_hardware(self) -> bool:
        """Whether the input message just taken from the queue came from a physical device."""
        source = self.INPUT_MESSAGE_SOURCE()
        return bool(self.user32.GetCurrentInputMessageSource(self.ctypes.byref(source))) \
            and source.originId == IMO_HARDWARE


WM_CHANGEUISTATE, UIS_CLEAR, UISF_HIDEFOCUS = 0x0127, 2, 1
WS_POPUP, WS_CAPTION, WS_SYSMENU, WS_CHILD, WS_VISIBLE = 0x80000000, 0x00C00000, 0x00080000, 0x40000000, 0x10000000
WS_TABSTOP, WS_BORDER = 0x00010000, 0x00800000
WS_EX_TOPMOST, WS_EX_TOOLWINDOW, WS_EX_NOACTIVATE = 0x8, 0x80, 0x08000000
WS_EX_TRANSPARENT, WS_EX_LAYERED = 0x20, 0x80000
WDA_EXCLUDEFROMCAPTURE, LWA_ALPHA, GWL_EXSTYLE = 0x11, 0x2, -20
SS_NOPREFIX, SS_CENTERIMAGE, SS_CENTER = 0x80, 0x200, 0x1
DT_SINGLELINE = 0x20
DT_WORDBREAK, DT_CALCRECT, DT_NOPREFIX = 0x10, 0x400, 0x800
HWND_TOPMOST = -1
SWP_NOSIZE, SWP_NOMOVE, SWP_NOACTIVATE = 0x1, 0x2, 0x10
MOD_ALT_CTRL_SHIFT_NOREPEAT = 0x0001 | 0x0002 | 0x0004 | 0x4000
HOTKEY_ID, PAUSE_HOTKEY_ID = 1, 2


class _Window:  # pragma: no cover - Windows
    """A top-level window on the current thread, sized for the monitor the pointer is on."""

    def __init__(self, api: _Api, title: str, *, style: int, ex_style: int,
                 on_message: Callable[[int, int, int], int | None], color: int | None = None) -> None:
        self.api = api
        self._brush = api.gdi32.CreateSolidBrush(color) if color is not None else None
        u = api.user32
        self.instance = api.kernel32.GetModuleHandleW(None)
        self.class_name = f"ContextBridgeConsent{threading.get_ident()}_{time.monotonic_ns()}"
        self._on_message = on_message
        self._fonts: list[Any] = []
        self.hwnd: Any = None

        def procedure(hwnd: Any, message: int, wparam: int, lparam: int) -> int:
            try:
                handled = on_message(message, wparam, lparam)
            except Exception:  # noqa: BLE001 -- an exception can't cross into Windows; closing is the safe answer
                handled = None
                u.PostMessageW(hwnd, WM_CLOSE, 0, 0)
            if handled is not None:
                return handled
            if message == WM_CTLCOLORSTATIC and self._brush:
                api.gdi32.SetTextColor(wparam, BANNER_TEXT_COLOR)
                api.gdi32.SetBkColor(wparam, color)
                return self._brush
            if message == WM_CLOSE:
                u.DestroyWindow(hwnd)
                return 0
            if message == WM_DESTROY:
                u.PostQuitMessage(0)
                return 0
            return u.DefWindowProcW(hwnd, message, wparam, lparam)

        self._procedure = api.WNDPROC(procedure)  # kept alive as long as the window
        cls = api.WNDCLASSEXW()
        cls.cbSize = api.ctypes.sizeof(cls)
        cls.lpfnWndProc = self._procedure
        cls.hInstance = self.instance
        cls.hCursor = u.LoadCursorW(None, 32512)  # IDC_ARROW
        cls.hbrBackground = self._brush or 16  # COLOR_BTNFACE + 1, which the text controls also use
        cls.lpszClassName = self.class_name
        if not u.RegisterClassExW(api.ctypes.byref(cls)):
            raise DesktopUnavailable(f"cannot show a window (error {api.ctypes.get_last_error()})")
        self.style, self.ex_style = style, ex_style
        self.work = self._work_area()
        self.hwnd = u.CreateWindowExW(ex_style, self.class_name, title, style, self.work.left, self.work.top, 10, 10,
                                      None, None, self.instance, None)
        if not self.hwnd:
            error = api.ctypes.get_last_error()
            u.UnregisterClassW(self.class_name, self.instance)
            raise DesktopUnavailable(f"cannot show a window (error {error})")
        self.scale = (u.GetDpiForWindow(self.hwnd) or 96) / 96

    def px(self, value: float) -> int:
        return round(value * self.scale)

    def _work_area(self) -> Any:
        api = self.api
        point = api.w.POINT()
        api.user32.GetCursorPos(api.ctypes.byref(point))
        info = api.MONITORINFO()
        info.cbSize = api.ctypes.sizeof(info)
        api.user32.GetMonitorInfoW(api.user32.MonitorFromPoint(point, 1), api.ctypes.byref(info))
        return info.rcWork

    def font(self, points: float, bold: bool = False) -> Any:
        height = -round(points * 96 / 72 * self.scale)
        font = self.api.gdi32.CreateFontW(height, 0, 0, 0, 700 if bold else 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI")
        self._fonts.append(font)
        return font

    def text_height(self, text: str, font: Any, width: int) -> int:
        api = self.api
        rect = api.w.RECT(0, 0, width, 0)
        dc = api.user32.GetDC(self.hwnd)
        try:
            old = api.gdi32.SelectObject(dc, font)
            api.user32.DrawTextW(dc, text, -1, api.ctypes.byref(rect), DT_WORDBREAK | DT_CALCRECT | DT_NOPREFIX)
            api.gdi32.SelectObject(dc, old)
        finally:
            api.user32.ReleaseDC(self.hwnd, dc)
        return rect.bottom + self.px(2)

    def text_width(self, text: str, font: Any) -> int:
        api = self.api
        rect = api.w.RECT(0, 0, 0, 0)
        dc = api.user32.GetDC(self.hwnd)
        try:
            old = api.gdi32.SelectObject(dc, font)
            api.user32.DrawTextW(dc, text, -1, api.ctypes.byref(rect), DT_SINGLELINE | DT_CALCRECT | DT_NOPREFIX)
            api.gdi32.SelectObject(dc, old)
        finally:
            api.user32.ReleaseDC(self.hwnd, dc)
        return rect.right + self.px(2)

    def child(self, kind: str, text: str, font: Any, x: int, y: int, width: int, height: int, style: int = 0) -> Any:
        hwnd = self.api.user32.CreateWindowExW(0, kind, text, WS_CHILD | WS_VISIBLE | style, x, y, width, height,
                                               self.hwnd, None, self.instance, None)
        if not hwnd:
            raise DesktopUnavailable("cannot show a control")
        self.api.user32.SendMessageW(hwnd, WM_SETFONT, font or 0, 1)
        return hwnd

    def place(self, client_width: int, client_height: int, *, top: bool, bottom: bool = False) -> None:
        """Size the window for its content and show it on top: centered, or centered at the top or bottom edge."""
        api = self.api
        rect = api.w.RECT(0, 0, client_width, client_height)
        api.user32.AdjustWindowRectEx(api.ctypes.byref(rect), self.style, False, self.ex_style)
        width, height = rect.right - rect.left, rect.bottom - rect.top
        x = self.work.left + max(0, (self.work.right - self.work.left - width) // 2)
        y = self.work.top if top else self.work.top + max(0, (self.work.bottom - self.work.top - height) // 2)
        if bottom:
            y = max(self.work.top, self.work.bottom - height)
        api.user32.SetWindowPos(self.hwnd, HWND_TOPMOST, x, y, width, height, SWP_NOACTIVATE)
        api.user32.ShowWindow(self.hwnd, 4 if self.ex_style & WS_EX_NOACTIVATE else 5)

    def keep_on_top(self) -> None:
        self.api.user32.SetWindowPos(self.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE)

    def inside(self, hwnd: Any, lparam: int) -> bool:
        """Whether a mouse message's position (its lparam) lies within ``hwnd``."""
        x = self.api.ctypes.c_short(lparam & 0xFFFF).value
        y = self.api.ctypes.c_short((lparam >> 16) & 0xFFFF).value
        rect = self.api.w.RECT()
        self.api.user32.GetClientRect(hwnd, self.api.ctypes.byref(rect))
        return 0 <= x < rect.right and 0 <= y < rect.bottom

    def dispose(self) -> None:
        if self.hwnd:
            self.api.user32.DestroyWindow(self.hwnd)  # does nothing when it is already gone
        for font in self._fonts:
            if font:
                self.api.gdi32.DeleteObject(font)
        self.api.user32.UnregisterClassW(self.class_name, self.instance)  # which also deletes its brush


def _ask(api: _Api, prompt: Prompt | OwnerPrompt | TextPrompt, timeout: float, cancelled: Callable[[], bool]) -> str:  # pragma: no cover - Windows
    u = api.user32
    outcome: list[str] = []
    allow_label = getattr(prompt, "allow_label", "Allow viewing")
    # (label, answer, width) of each button that allows something; they wait and need hardware alike.
    allow_buttons = getattr(prompt, "allow_buttons", ((allow_label, ALLOW, 150),))
    needs_hardware = NEEDS_HARDWARE_TEXT.format(allow_label)
    opened = time.monotonic()  # set again once the prompt is on the screen
    waiting = ALLOW_DELAY_SECONDS  # the seconds the Allow button shows; it is enabled at 0

    def finish(result: str) -> None:
        if not outcome:
            outcome.append(result)
        u.DestroyWindow(window.hwnd)

    def count_down() -> None:
        nonlocal waiting
        wait = allow_wait(time.monotonic() - opened)
        if wait != waiting:
            waiting = wait
            for button, (label, _, _) in zip(allows, allow_buttons, strict=True):
                u.SetWindowTextW(button, with_countdown(label, wait))
                if not wait:
                    u.EnableWindow(button, True)

    def on_message(message: int, wparam: int, _lparam: int) -> int | None:
        if message == WM_TIMER:
            if cancelled():
                finish(CANCELLED)
            elif time.monotonic() - opened >= timeout:
                finish(TIMEOUT)
            else:
                count_down()
                window.keep_on_top()
            return 0
        if message == WM_WTSSESSION_CHANGE and wparam in SESSION_ENDS:
            finish(INTERRUPTED)
            return 0
        if message == WM_CLOSE:
            finish(DISMISSED)
            return 0
        return None

    window = _Window(api, prompt.title, style=WS_POPUP | WS_CAPTION | WS_SYSMENU, ex_style=WS_EX_TOPMOST,
                     on_message=on_message)
    try:
        margin, width, gap = window.px(24), window.px(getattr(prompt, "width", 520)), window.px(BUTTON_GAP)
        y = margin
        for text, font in ((prompt.heading, window.font(14, bold=True)),
                           *((p, window.font(10.5)) for p in prompt.paragraphs)):
            height = window.text_height(text, font, width)
            if text == prompt.paragraphs[-1]:  # may be replaced by the note, so leave room for either
                height = max(height, window.text_height(needs_hardware, font, width))
            last_text = window.child("STATIC", text, font, margin, y, width, height, SS_NOPREFIX)
            y += height + gap
        y += window.px(8)
        font, button_height = window.font(10.5), window.px(34)
        buttons: list[tuple[Any, str]] = []
        x = margin
        for index, (label, answer, w) in enumerate((*REFUSALS, *((with_countdown(text, waiting), answer, w)
                                                                 for text, answer, w in allow_buttons))):
            if index == len(REFUSALS):  # the Allow buttons go to the right edge
                x = margin + width - sum(window.px(w) for *_, w in allow_buttons) - gap * (len(allow_buttons) - 1)
            buttons.append((window.child("BUTTON", label, font, x, y, window.px(w), button_height, WS_TABSTOP), answer))
            x += window.px(w) + gap
        answers = dict(buttons)
        order = [hwnd for hwnd, _ in buttons]
        allows = order[-len(allow_buttons):]
        for button in allows:
            u.EnableWindow(button, False)
        if not api.wtsapi32.WTSRegisterSessionNotification(window.hwnd, 0):
            raise DesktopUnavailable("cannot watch for the session being locked")
        if not u.SetTimer(window.hwnd, 1, 200, None):
            raise DesktopUnavailable("cannot time the prompt")
        window.place(width + 2 * margin, y + button_height + margin, top=False)
        opened = time.monotonic()
        u.SetForegroundWindow(window.hwnd)
        u.SetFocus(order[0])  # Deny
        u.SendMessageW(window.hwnd, WM_CHANGEUISTATE, UIS_CLEAR | UISF_HIDEFOCUS << 16, 0)  # show where the focus is

        presses = ButtonPresses()
        message = api.w.MSG()
        while u.GetMessageW(api.ctypes.byref(message), None, 0, 0) > 0:
            kind = message.message
            if WM_KEYDOWN <= kind <= WM_KEYLAST or kind in (WM_LBUTTONDOWN, WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                if time.monotonic() - opened < GUARD_SECONDS:
                    continue  # on its way before the prompt could be read
                hardware = api.from_hardware()
                if kind == WM_KEYDOWN and message.wParam == VK_ESCAPE:
                    finish(DISMISSED)
                    continue
                target = message.hWnd if message.hWnd in answers else None
                if target in allows and waiting:
                    target = None  # a press that starts now doesn't count, even if it ends after the wait
                pressed = presses.feed(kind, target, message.wParam, hardware=hardware,
                                       inside=target is not None and window.inside(target, message.lParam))
                if pressed is not None:
                    if accepts(answers[pressed[0]], pressed[1]):
                        finish(answers[pressed[0]])
                    else:
                        u.SetWindowTextW(last_text, needs_hardware)
                    continue
                if not hardware:
                    continue  # software must not move the focus either: a person's next Space could then allow
                if kind == WM_KEYDOWN and (message.wParam == VK_TAB or VK_LEFT <= message.wParam <= VK_DOWN):
                    focus = u.GetFocus()
                    back = message.wParam in (VK_LEFT, VK_UP) or (message.wParam == VK_TAB and u.GetKeyState(VK_SHIFT) < 0)
                    usable = order[:-len(allows)] if waiting else order
                    index = usable.index(focus) if focus in usable else (0 if back else -1)
                    u.SetFocus(usable[(index + (-1 if back else 1)) % len(usable)])
                    continue
                if message.wParam == VK_RETURN and kind in (WM_KEYDOWN, WM_KEYUP):
                    continue  # Enter alone does nothing
            u.TranslateMessage(api.ctypes.byref(message))
            u.DispatchMessageW(api.ctypes.byref(message))
        return outcome[0] if outcome else DISMISSED
    finally:
        api.wtsapi32.WTSUnRegisterSessionNotification(window.hwnd)
        window.dispose()


class WindowsBanner:  # pragma: no cover - Windows
    """The banner that stays up while an AI can see the screen. It can be dragged, but not covered or hidden."""

    def __init__(self, api: _Api, text: Callable[[], str], on_stop: Callable[[str], None],
                 title: str = BANNER_TITLE, bottom: bool = False) -> None:
        self._api, self._text, self._on_stop, self._title = api, text, on_stop, title
        self._bottom = bottom  # a second banner, below the one for screen access, which keeps the stop hotkey
        self._hwnd: Any = None
        self._ready = threading.Event()
        self._error: Exception | None = None
        self._closing = threading.Event()
        self._thread = threading.Thread(target=self._run, name="consent-banner", daemon=True)
        self._thread.start()
        if not self._ready.wait(10):
            self._closing.set()
            raise DesktopUnavailable("the banner did not appear")
        if self._error is not None:
            raise DesktopUnavailable(f"the banner could not be shown: {self._error}")

    def close(self) -> None:
        """Safe from any thread, including the banner's own; doesn't wait."""
        self._closing.set()
        if self._hwnd:
            self._api.user32.PostMessageW(self._hwnd, WM_CLOSE, 0, 0)

    def _run(self) -> None:
        why = "banner_closed"  # however it disappears, the access ends with it
        try:
            with per_monitor_dpi():
                why = self._loop()
        except Exception as exc:  # noqa: BLE001 -- reported to whoever is showing the banner, or ends the session
            self._error = exc
        finally:
            shown = self._ready.is_set()
            self._ready.set()
            if shown and not self._closing.is_set():
                self._on_stop(why)

    def _loop(self) -> str:
        api, u = self._api, self._api.user32
        why: list[str] = []

        def stop(reason: str) -> None:
            why.append(reason)
            u.DestroyWindow(window.hwnd)

        def on_message(message: int, wparam: int, _lparam: int) -> int | None:
            if message == WM_TIMER:
                if self._closing.is_set():
                    u.DestroyWindow(window.hwnd)
                    return 0
                u.SetWindowTextW(label, self._text())
                window.keep_on_top()
                return 0
            if message == WM_COMMAND and wparam >> 16 == 0:  # BN_CLICKED
                stop("stop_button")  # stopping is always safe, so any press counts here, physical or not
                return 0
            if message == WM_HOTKEY:
                stop("hotkey")
                return 0
            if message == WM_WTSSESSION_CHANGE and wparam in SESSION_ENDS:
                stop(SESSION_ENDS[wparam])
                return 0
            if message == WM_NCHITTEST:
                return 2  # HTCAPTION: the banner can be dragged by its text
            return None

        window = _Window(api, self._title, style=WS_POPUP | WS_BORDER,
                         ex_style=WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, on_message=on_message,
                         color=BANNER_COLOR)
        try:
            pad, width, button_width = window.px(16), window.px(640), window.px(120)
            font = window.font(13, bold=True)
            text = self._text()
            height = max(window.text_height(text, font, width), window.px(44))
            label = window.child("STATIC", text, font, pad, pad, width, height, SS_NOPREFIX)
            window.child("BUTTON", "Stop", window.font(13, bold=True), pad + width + pad, pad, button_width,
                         window.px(44))
            if not api.wtsapi32.WTSRegisterSessionNotification(window.hwnd, 0):
                raise DesktopUnavailable("cannot watch for the session being locked")
            if not self._bottom:
                u.RegisterHotKey(window.hwnd, HOTKEY_ID, MOD_ALT_CTRL_SHIFT_NOREPEAT, ord("S"))
            if not u.SetTimer(window.hwnd, 1, 1000, None):
                raise DesktopUnavailable("cannot update the banner")
            window.place(pad + width + pad + button_width + pad, height + 2 * pad, top=True, bottom=self._bottom)
            self._hwnd = window.hwnd
            self._ready.set()

            message = api.w.MSG()
            while u.GetMessageW(api.ctypes.byref(message), None, 0, 0) > 0:
                u.TranslateMessage(api.ctypes.byref(message))
                u.DispatchMessageW(api.ctypes.byref(message))
            return why[0] if why else "banner_closed"
        finally:
            self._hwnd = None
            u.UnregisterHotKey(window.hwnd, HOTKEY_ID)
            api.wtsapi32.WTSUnRegisterSessionNotification(window.hwnd)
            window.dispose()


class WindowsSessionBar(WindowsBanner):  # pragma: no cover - Windows
    """The bar on the computer while the owner's remote desktop or an AI has the whole screen, like the one in the viewer.
    Whoever is watching doesn't see it."""

    # The widest each figure gets, so that the bar doesn't jump about as they change.
    _WIDEST = {"Connection": "Finding a route", "Latency": "8888 ms", "Bitrate": "88.8 Mbit/s", "FPS": "888",
               "Time left": "888 min", "Actions": "8888"}
    _NEEDS_HARDWARE = "Resume works only with this computer\u2019s own mouse"

    def __init__(self, api: _Api, status: Callable[[], SessionStatus], on_stop: Callable[[str], None], title: str,
                 on_pause: Callable[[bool], None] | None = None) -> None:
        self._status, self._on_pause = status, on_pause
        self._hidden = self._through = False
        self._through_until = 0.0
        super().__init__(api, lambda: status().headline, on_stop, title)

    def let_through(self) -> None:
        self._through_until = time.monotonic() + LET_THROUGH_SECONDS
        if not self._through:
            self._set(True)

    def solid(self) -> None:
        self._through_until = 0.0
        if self._through:
            self._set(False)

    def _set(self, through: bool) -> None:
        # No lock: Windows sends this to the bar's own thread and waits, which may be about to do the same. If the two
        # cross, the bar's next tick makes it solid.
        hwnd = self._hwnd
        if self._hidden and hwnd:  # a bar the viewer does see works for them too
            self._through = through
            self._api.user32.SetWindowLongPtrW(hwnd, GWL_EXSTYLE, self._ex_style | (WS_EX_TRANSPARENT if through else 0))

    _ex_style = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED

    def _loop(self) -> str:
        api, u = self._api, self._api.user32
        why: list[str] = []
        colors: dict[int, tuple[int, int, Any]] = {}  # each text's own colour, background and brush
        values: dict[str, Any] = {}
        ticks = 0
        pause: Any = None
        pressed = False  # whether the click being handled came from this computer's own mouse
        note_until = 0.0

        def stop(reason: str) -> None:
            why.append(reason)
            u.DestroyWindow(window.hwnd)

        def refresh() -> None:
            status = self._status()
            note = time.monotonic() < note_until and status.paused
            colors[int(headline)] = (BAR_TEXT_COLOR, BAR_COLOR, window._brush) if status.paused else \
                (BANNER_TEXT_COLOR, BANNER_COLOR, red)
            u.SetWindowTextW(headline, self._NEEDS_HARDWARE if note else status.headline)
            for name, value in status.figures:
                if name in values:
                    u.SetWindowTextW(values[name], value)
            if pause:
                u.SetWindowTextW(pause, "Resume" if status.paused else "Pause")

        def toggle(may_resume: bool) -> None:
            nonlocal note_until
            paused = self._status().paused
            if paused and not may_resume:
                note_until = time.monotonic() + 4
            elif self._on_pause is not None:
                self._on_pause(not paused)
            refresh()

        def on_message(message: int, wparam: int, lparam: int) -> int | None:
            nonlocal ticks
            if message == WM_CTLCOLORSTATIC and lparam in colors:
                text, back, brush = colors[lparam]
                api.gdi32.SetTextColor(wparam, text)
                api.gdi32.SetBkColor(wparam, back)
                return brush
            if message == WM_TIMER:
                if self._closing.is_set():
                    u.DestroyWindow(window.hwnd)
                    return 0
                if time.monotonic() >= self._through_until:
                    self._set(False)  # whatever became of the remote input, the person here can always press Stop
                ticks += 1
                if ticks % 5 == 0:
                    refresh()
                    window.keep_on_top()
                return 0
            if message == WM_COMMAND and wparam >> 16 == 0 and pause and lparam == int(pause):
                toggle(pressed)  # pausing is always safe; going on again shows the screen, like Allow
                return 0
            if message == WM_COMMAND and wparam >> 16 == 0:  # BN_CLICKED
                stop("stop_button")  # stopping is always safe, so any press counts here, physical or not
                return 0
            if message == WM_HOTKEY and wparam == PAUSE_HOTKEY_ID:
                if not self._status().paused:
                    toggle(False)
                return 0
            if message == WM_HOTKEY:
                stop("hotkey")
                return 0
            if message == WM_WTSSESSION_CHANGE and wparam in SESSION_ENDS:
                stop(SESSION_ENDS[wparam])
                return 0
            if message == WM_NCHITTEST:
                return 2  # HTCAPTION: the bar can be dragged by its text
            return None

        window = _Window(api, self._title, style=WS_POPUP, ex_style=self._ex_style, on_message=on_message, color=BAR_COLOR)
        red = api.gdi32.CreateSolidBrush(BANNER_COLOR)
        try:
            u.SetLayeredWindowAttributes(window.hwnd, 0, 255, LWA_ALPHA)  # fully opaque; only so that clicks can pass
            # Before Windows 10 2004 this fails: then the viewer sees the bar, and may press Stop, as before.
            self._hidden = bool(u.SetWindowDisplayAffinity(window.hwnd, WDA_EXCLUDEFROMCAPTURE))
            status, pad, gap, height = self._status(), window.px(16), window.px(6), window.px(48)
            bold, plain = window.font(12, bold=True), window.font(11)

            def text(what: str, font: Any, x: int, width: int, color: int, back: int, brush: Any, style: int = 0) -> Any:
                hwnd = window.child("STATIC", what, font, x, 0, width, height, SS_NOPREFIX | SS_CENTERIMAGE | style)
                colors[int(hwnd)] = color, back, brush
                return hwnd

            widest = [status.headline, *((PAUSED_HEADLINE, self._NEEDS_HARDWARE) if self._on_pause else ())]
            x = max(window.text_width(line, bold) for line in widest) + 2 * pad
            headline = text(status.headline, bold, 0, x, BANNER_TEXT_COLOR, BANNER_COLOR, red, SS_CENTER)
            for name, value in status.figures:
                x += pad
                width = window.text_width(name, plain)
                text(name, plain, x, width, BAR_LABEL_COLOR, BAR_COLOR, window._brush)
                x += width + gap
                width = window.text_width(self._WIDEST.get(name, value), plain)
                values[name] = text(value, plain, x, width, BAR_TEXT_COLOR, BAR_COLOR, window._brush)
                x += width
            x += pad
            if self._on_pause is not None:
                pause = window.child("BUTTON", "Pause", bold, x, window.px(7), window.px(96), height - window.px(14))
                x += window.px(96) + gap
                u.RegisterHotKey(window.hwnd, PAUSE_HOTKEY_ID, MOD_ALT_CTRL_SHIFT_NOREPEAT, ord("P"))
            window.child("BUTTON", "Stop", bold, x, window.px(7), window.px(96), height - window.px(14))
            if not api.wtsapi32.WTSRegisterSessionNotification(window.hwnd, 0):
                raise DesktopUnavailable("cannot watch for the session being locked")
            u.RegisterHotKey(window.hwnd, HOTKEY_ID, MOD_ALT_CTRL_SHIFT_NOREPEAT, ord("S"))
            if not u.SetTimer(window.hwnd, 1, 200, None):
                raise DesktopUnavailable("cannot update the bar")
            window.place(x + window.px(96) + pad, height, top=True)
            self._hwnd = window.hwnd
            self._ready.set()

            message = api.w.MSG()
            down = 0  # the button a physical press began on
            while u.GetMessageW(api.ctypes.byref(message), None, 0, 0) > 0:
                # The button reports its click while this is being dispatched, so the source is known by then.
                if message.message in (WM_LBUTTONDOWN, WM_LBUTTONDBLCLK):
                    down = int(message.hWnd or 0) if api.from_hardware() else 0
                pressed = message.message == WM_LBUTTONUP and down == int(message.hWnd or 0) != 0 and api.from_hardware()
                if message.message == WM_LBUTTONUP:
                    down = 0  # one press counts for one click
                u.TranslateMessage(api.ctypes.byref(message))
                u.DispatchMessageW(api.ctypes.byref(message))
                pressed = False
            return why[0] if why else "banner_closed"
        finally:
            self._hwnd = None
            u.UnregisterHotKey(window.hwnd, PAUSE_HOTKEY_ID)
            u.UnregisterHotKey(window.hwnd, HOTKEY_ID)
            api.wtsapi32.WTSUnRegisterSessionNotification(window.hwnd)
            window.dispose()
            api.gdi32.DeleteObject(red)


class WindowsConsentUI:  # pragma: no cover - Windows
    def __init__(self) -> None:
        self._api: _Api | None = None

    @property
    def api(self) -> _Api:
        if self._api is None:
            self._api = _Api()
        return self._api

    def session(self) -> dict[str, Any]:
        from . import desktop

        found = desktop._windows_session()
        found["user"] = desktop.windows_session_user(found["session_id"])
        return found

    def hotkey_available(self) -> bool:
        """Whether the stop hotkey is free: another program may own it, and then the prompt doesn't promise it."""
        if not self.api.user32.RegisterHotKey(None, HOTKEY_ID, MOD_ALT_CTRL_SHIFT_NOREPEAT, ord("S")):
            return False
        self.api.user32.UnregisterHotKey(None, HOTKEY_ID)
        return True

    def ask(self, prompt: Prompt | OwnerPrompt | TextPrompt, timeout: float, cancelled: Callable[[], bool]) -> str:
        """Runs on a thread of its own: the calling worker thread may already own other windows or messages."""
        result: list[Any] = []

        def run() -> None:
            try:
                with per_monitor_dpi():
                    result.append(_ask(self.api, prompt, timeout, cancelled))
            except Exception as exc:  # noqa: BLE001 -- re-raised on the calling thread
                result.append(exc)

        thread = threading.Thread(target=run, name="consent-prompt", daemon=True)
        thread.start()
        thread.join(timeout + 10)
        if not result:
            return TIMEOUT
        if isinstance(result[0], Exception):
            raise DesktopUnavailable(f"the prompt could not be shown: {result[0]}") from result[0]
        return result[0]

    def show_banner(self, text: Callable[[], str], on_stop: Callable[[str], None], *,
                    title: str = BANNER_TITLE, bottom: bool = False) -> WindowsBanner:
        return WindowsBanner(self.api, text, on_stop, title, bottom)

    def show_session_bar(self, status: Callable[[], SessionStatus], on_stop: Callable[[str], None], *,
                         title: str, on_pause: Callable[[bool], None] | None = None) -> WindowsSessionBar:
        return WindowsSessionBar(self.api, status, on_stop, title, on_pause)
