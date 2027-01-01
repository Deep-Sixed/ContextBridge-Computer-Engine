"""The clipboard tools, milestone C1 (docs/clipboard-design.md)."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import struct
from contextlib import contextmanager
from dataclasses import replace

import anyio
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError
from PIL import Image
from test_computer_server import allow_scopes

from contextbridge.computer import clipboard
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    needs_explicit_authorization,
    required_scopes,
)
from contextbridge.computer.clipboard import (
    CF_BITMAP,
    CF_DIB,
    CF_DIBV5,
    CF_HDROP,
    CF_UNICODETEXT,
    Clipboard,
    ClipboardError,
)
from contextbridge.computer.dispatch import CLIPBOARD_TOOLS, Engine, available_tools
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_CLIPBOARD_OBSERVE,
    SCOPE_CLIPBOARD_READ_IMAGE,
)
from contextbridge.computer.server import create_computer_server

INFO, IMAGE = "get_clipboard_info", "read_clipboard_image"
PNG = 0xC001
MARK = 0xC002
RED = (200, 10, 20)
SECRET = "hunter2-correct-horse"


def png(image: Image.Image, **options) -> bytes:
    out = io.BytesIO()
    image.save(out, "PNG", **options)
    return out.getvalue()


def dib(image: Image.Image) -> bytes:
    out = io.BytesIO()
    image.save(out, "DIB")
    return out.getvalue()


def text(value: str) -> bytes:
    return (value + "\0").encode("utf-16-le")


class Board:
    """A fake clipboard: formats in order, and what was read from it."""

    def __init__(self, *entries, usable=True):
        self.entries = [(number, name, data) for number, name, data in entries]
        self.read: list[int] = []
        self.opened = self.closed = 0
        self.usable = usable

    def formats(self, strict=False):
        return [(number, name) for number, name, _ in self.entries]

    def size(self, fmt):
        return next((len(d) for n, _, d in self.entries if n == fmt and d is not None), None)

    def data(self, fmt, limit=None):
        self.read.append(fmt)
        found = next((d for n, _, d in self.entries if n == fmt), None)
        return found if found is None else found[:limit]

    @property
    def clipboard(self) -> Clipboard:
        @contextmanager
        def opened(ready=lambda: None):
            ready()
            self.opened += 1
            try:
                yield self
            finally:
                self.closed += 1

        return Clipboard(open=opened, session=lambda: (
            {"usable": True} if self.usable else {"usable": False, "reason": "the session is locked"}))


def screenshot(size=(40, 30)) -> Board:
    """What Windows+Shift+S leaves: bitmaps, and a PNG."""
    image = Image.new("RGB", size, RED)
    return Board((CF_BITMAP, "", None), (CF_DIB, "", dib(image)), (PNG, "PNG", png(image)), (CF_DIBV5, "", b"x"))


def shown(result) -> Image.Image:
    return Image.open(io.BytesIO(base64.b64decode(result["image"]["data"])))


@pytest.fixture
def started(monkeypatch):
    fields: list[dict] = []
    monkeypatch.setattr(clipboard, "mark_started", lambda **kw: fields.append(kw))
    return fields


# --------------------------------------------------------------------------------------------------- images

def test_reads_a_screenshot(started):
    board = screenshot()
    result = clipboard.read_image(board.clipboard, max_pixels=10**6)
    image = shown(result)
    assert image.format == "PNG" and image.size == (40, 30) and image.getpixel((5, 5)) == RED
    assert (result["width"], result["height"], result["original_width"], result["scale"]) == (40, 30, 40, 1.0)
    assert result["content_types"] == ["image"]
    assert board.opened == board.closed == 1
    assert started == [{"content_types": ["image"], "width": 40, "height": 30,
                        "returned_bytes": len(base64.b64decode(result["image"]["data"]))}]


def test_uses_the_bitmap_when_there_is_no_usable_png():
    image = Image.new("RGB", (8, 6), RED)
    for board in (Board((CF_BITMAP, "", None), (CF_DIB, "", dib(image))),
                  Board((PNG, "PNG", b"\x89PNG broken"), (CF_DIB, "", dib(image))),
                  Board((PNG, "PNG", png(Image.effect_noise((8, 6), 90))[:60]), (CF_DIB, "", dib(image)))):
        assert shown(clipboard.read_image(board.clipboard, max_pixels=10**6)).getpixel((1, 1)) == RED


def test_a_32_bit_bitmap_ignores_its_unused_byte():
    # BI_RGB with 32 bits: the fourth byte means nothing, and screenshots leave it at zero.
    header = struct.pack("<IiiHHIIiiII", 40, 2, 2, 1, 32, 0, 16, 0, 0, 0, 0)
    board = Board((CF_DIB, "", header + bytes((20, 10, 200, 0)) * 4))
    assert shown(clipboard.read_image(board.clipboard, max_pixels=10**6)).getpixel((0, 0)) == RED


def test_large_images_are_scaled_down():
    result = clipboard.read_image(screenshot((800, 600)).clipboard, max_pixels=120_000)
    assert shown(result).size == (result["width"], result["height"]) == (400, 300)
    assert (result["original_width"], result["original_height"], result["scale"]) == (800, 600, 0.5)


def test_metadata_and_hidden_pixels_stay_on_the_device():
    from PIL.PngImagePlugin import PngInfo

    info = PngInfo()
    info.add_text("Comment", SECRET)
    image = Image.new("RGBA", (4, 4), (*RED, 255))
    image.putpixel((0, 0), (1, 2, 3, 0))  # fully transparent, but the color is still in the file
    raw = png(image, pnginfo=info, icc_profile=SECRET.encode())
    result = clipboard.read_image(Board((PNG, "PNG", raw)).clipboard, max_pixels=10**6)
    out = shown(result)
    assert out.info == {} and out.mode == "RGB"
    assert out.getpixel((0, 0)) == (255, 255, 255) and out.getpixel((1, 1)) == RED


def test_an_image_with_alpha_left_at_zero_is_not_blank():
    raw = png(Image.new("RGBA", (4, 4), (*RED, 0)))
    assert shown(clipboard.read_image(Board((PNG, "PNG", raw)).clipboard, max_pixels=10**6)).getpixel((0, 0)) == RED


def test_refuses_an_enormous_image(monkeypatch):
    monkeypatch.setattr(clipboard, "MAX_SOURCE_PIXELS", 100)
    with pytest.raises(ClipboardError, match="too large"):
        clipboard.read_image(screenshot().clipboard, max_pixels=10**6)


def test_only_a_png_is_accepted_as_png():
    out = io.BytesIO()
    Image.new("RGB", (4, 4), RED).save(out, "GIF")
    with pytest.raises(ClipboardError, match="could not be decoded"):
        clipboard.read_image(Board((PNG, "PNG", out.getvalue())).clipboard, max_pixels=10**6)


# --------------------------------------------------------------------------------------- what is not returned

@pytest.mark.parametrize(("board", "said"), [
    (Board(), "empty"),
    (Board((CF_UNICODETEXT, "", text(SECRET))), "holds text, not"),
    (Board((CF_HDROP, "", b"C:\\private.png")), "holds files, not"),
    (Board((0xC0AA, "Some App Format", SECRET.encode())), "holds other, not"),
])
def test_anything_but_an_image_is_refused_unread(board, said, started):
    with pytest.raises(ClipboardError, match=f"no_image: .*{said}") as caught:
        clipboard.read_image(board.clipboard, max_pixels=10**6)
    assert SECRET not in str(caught.value) and "private" not in str(caught.value)
    assert board.read == [] and started == [] and board.opened == board.closed


@pytest.mark.parametrize(("name", "value", "sensitive"), [
    ("ExcludeClipboardContentFromMonitorProcessing", b"", True),
    ("excludeclipboardcontentfrommonitorprocessing", None, True),  # present is enough
    ("Clipboard Viewer Ignore", b"\1", True),
    ("CanIncludeInClipboardHistory", bytes(4), True),
    ("CanUploadToCloudClipboard", bytes(4), True),
    ("CanIncludeInClipboardHistory", None, True),  # can't be read: assume the worst
    ("CanIncludeInClipboardHistory", b"\0", True),
    ("CanIncludeInClipboardHistory", b"\1\0\0\0", False),
    ("CanUploadToCloudClipboard", b"\1\0\0\0", False),
])
def test_content_marked_private_is_never_read(name, value, sensitive, started):
    raw = png(Image.new("RGB", (4, 4), RED))
    board = Board((CF_UNICODETEXT, "", text(SECRET)), (PNG, "PNG", raw), (MARK, name, value))
    info = clipboard.describe(board.clipboard)
    if not sensitive:
        assert info["sensitive"] is False and info["content_types"] == ["image", "text"]
        assert clipboard.read_image(board.clipboard, max_pixels=10**6)["image"]
        return
    marks = info.pop("private_marks")
    assert [m.lower().removesuffix(" (unreadable)") for m in marks] == [name.lower()]
    assert info == {"empty": False, "sensitive": True, "content_types": []}  # no type, no length
    assert started == [{"content_types": [], "sensitive": True, "private_marks": marks}]
    with pytest.raises(ClipboardError, match=f"clipboard_sensitive: .*{re.escape(marks[0])}"):
        clipboard.read_image(board.clipboard, max_pixels=10**6)
    assert set(board.read) <= {MARK}


@pytest.mark.parametrize(("history", "upload", "marks"), [
    (bytes(4), b"\1\0\0\0", []),  # Snipping Tool, Windows 11: not in the history, but may go to other devices
    (bytes(4), bytes(4), ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"]),  # Remote Desktop
    (b"\1\0\0\0", bytes(4), ["CanUploadToCloudClipboard"]),
    (bytes(4), None, ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard (unreadable)"]),
    (None, b"\1\0\0\0", ["CanIncludeInClipboardHistory (unreadable)"]),  # can't be read: assume the worst
    (b"\1\0\0\0", b"\1\0\0\0", []),
    # Only a 1 says "allowed"; any other number is not taken as permission.
    (bytes(4), b"\2\0\0\0", ["CanIncludeInClipboardHistory"]),
    (bytes(4), b"\0\1\0\0", ["CanIncludeInClipboardHistory"]),
    (bytes(4), b"\xff\xff\xff\xff", ["CanIncludeInClipboardHistory"]),
])
def test_history_and_upload_marks_together(history, upload, marks):
    raw = png(Image.new("RGB", (4, 4), RED))
    entries = [(PNG, "PNG", raw), (MARK, "CanIncludeInClipboardHistory", history),
               (MARK + 1, "CanUploadToCloudClipboard", upload)]
    info = clipboard.describe(Board(*entries).clipboard)
    assert info.get("private_marks", []) == marks and info["sensitive"] is bool(marks)
    if not marks:
        assert shown(clipboard.read_image(Board(*entries).clipboard, max_pixels=10**6)).getpixel((0, 0)) == RED
    # Permission to go to other devices never outweighs an explicit "keep out" mark.
    excluded = Board(*entries, (MARK + 2, "ExcludeClipboardContentFromMonitorProcessing", b""))
    with pytest.raises(ClipboardError, match="ExcludeClipboardContentFromMonitorProcessing"):
        clipboard.read_image(excluded.clipboard, max_pixels=10**6)


@pytest.mark.parametrize("other", [(CF_UNICODETEXT, "", text(SECRET)), (CF_HDROP, "", b"C:\\private.png")])
@pytest.mark.parametrize("picture", [True, False])
def test_the_exception_is_for_a_picture_alone(other, picture):
    # Text marked like a Snipping Tool screenshot may be a password: not read, and not even its size is told.
    raw = png(Image.new("RGB", (4, 4), RED))
    board = Board(*([(PNG, "PNG", raw)] if picture else []), other, (MARK, "CanIncludeInClipboardHistory", bytes(4)),
                  (MARK + 1, "CanUploadToCloudClipboard", b"\1\0\0\0"))
    assert clipboard.describe(board.clipboard) == {
        "empty": False, "sensitive": True, "content_types": [], "private_marks": ["CanIncludeInClipboardHistory"]}
    with pytest.raises(ClipboardError, match="clipboard_sensitive"):
        clipboard.read_image(board.clipboard, max_pixels=10**6)
    assert set(board.read) <= {MARK, MARK + 1}


@pytest.mark.parametrize("marks", [
    # What these programs set for a password, from their source code.
    {"ExcludeClipboardContentFromMonitorProcessing": b"1", "CanIncludeInClipboardHistory": bytes(4),
     "CanUploadToCloudClipboard": bytes(4)},  # KeePassXC
    {"Clipboard Viewer Ignore": b"KeePass", "ExcludeClipboardContentFromMonitorProcessing": b"\1\0\0\0",
     "CanUploadToCloudClipboard": bytes(4), "CanIncludeInClipboardHistory": bytes(4)},  # KeePass
    {"CanIncludeInClipboardHistory": bytes(4), "CanUploadToCloudClipboard": bytes(4)},  # Chromium
    {"CanIncludeInClipboardHistory": bytes(4)},  # the arboard library, keeping it out of the history only
])
def test_password_managers_stay_private(marks):
    entries = [(MARK + i, name, value) for i, (name, value) in enumerate(marks.items())]
    for content in ((CF_UNICODETEXT, "", text(SECRET)), (PNG, "PNG", png(Image.new("RGB", (4, 4), RED)))):
        info = clipboard.describe(Board(content, *entries).clipboard)
        assert info["sensitive"] and set(info["private_marks"]) == set(marks) and info["content_types"] == []


def test_nothing_is_opened_while_the_session_is_locked():
    board = screenshot()
    board.usable = False
    for call in (lambda: clipboard.describe(board.clipboard),
                 lambda: clipboard.read_image(board.clipboard, max_pixels=10**6)):
        with pytest.raises(ClipboardError, match="clipboard_unavailable: the session is locked"):
            call()
    assert board.opened == 0


# ---------------------------------------------------------------------------------------------------- info

def test_info_describes_without_content(started):
    raw = png(Image.new("RGB", (40, 30), RED))
    board = Board((CF_UNICODETEXT, "", text(SECRET)), (PNG, "PNG", raw), (CF_HDROP, "", b"C:\\private.png"))
    info = clipboard.describe(board.clipboard)
    assert info == {
        "empty": False, "sensitive": False, "content_types": ["image", "text", "files"],
        "image": {"width": 40, "height": 30, "size_bytes": len(raw)}, "text": {"length": "short"},
    }
    assert CF_UNICODETEXT not in board.read and CF_HDROP not in board.read
    assert started == [{"content_types": ["image", "text", "files"], "sensitive": False}]
    assert clipboard.describe(Board().clipboard) == {"empty": True, "sensitive": False, "content_types": []}
    broken = clipboard.describe(Board((PNG, "PNG", b"nope")).clipboard)
    assert "could not be decoded" in broken["image"]["problem"]


# ------------------------------------------------------------------------------------------ policy and scopes

def clip_policy(windows=True, **section):
    return load_policy({"filesystem": {"roots": ["/"]}, "clipboard": section}, windows=windows)


def test_policy_is_off_by_default_and_strict():
    off = load_policy({"filesystem": {"roots": ["/"]}}).clipboard
    assert (off.observe, off.read_image) == (False, False)
    assert clip_policy(read_image=True).clipboard.observe is False
    for section, said in (({"observe": "yes"}, "true or false"), ({"read_text": "yes"}, "true or false"),
                          ({"write_text": False}, "not available yet"), ({"history": True}, "unknown setting"),
                          ({"max_image_pixels": 1}, "whole number"), ({"max_image_pixels": True}, "whole number")):
        with pytest.raises(PolicyError, match=said):
            clip_policy(**section)
    with pytest.raises(PolicyError, match="mapping"):
        load_policy({"filesystem": {"roots": ["/"]}, "clipboard": True})


def test_each_tool_has_its_own_switch(monkeypatch):
    monkeypatch.setattr(clipboard, "clipboard_supported", lambda: True)
    assert not CLIPBOARD_TOOLS & available_tools(clip_policy())
    assert CLIPBOARD_TOOLS & available_tools(clip_policy(observe=True)) == {INFO}
    image = clip_policy(read_image=True)
    assert CLIPBOARD_TOOLS & available_tools(image) == {IMAGE}
    assert not CLIPBOARD_TOOLS & available_tools(replace(image, windows=False))
    monkeypatch.setattr(clipboard, "clipboard_supported", lambda: False)
    assert not CLIPBOARD_TOOLS & available_tools(image)


def test_handlers_check_the_policy_themselves(tmp_path, monkeypatch):
    monkeypatch.setattr(clipboard, "platform_clipboard", lambda: pytest.fail("touched the clipboard"))
    engine = Engine(clip_policy(), transfer_dir=tmp_path / "state")
    for tool in CLIPBOARD_TOOLS:
        with pytest.raises(PolicyViolation, match="not enabled"):
            engine.execute(tool, {})
    engine.tools = engine.tools | CLIPBOARD_TOOLS
    for tool in CLIPBOARD_TOOLS:
        with pytest.raises(PolicyViolation, match="disabled"):
            engine.execute(tool, {})


def test_scopes_are_separate_and_never_granted_by_default():
    for tool, scope in ((INFO, SCOPE_CLIPBOARD_OBSERVE), (IMAGE, SCOPE_CLIPBOARD_READ_IMAGE)):
        assert scope in ALL_SCOPES and scope not in LEGACY_SCOPES and scope not in load_host_scopes(None)
        assert required_scopes(tool) == (scope,) and needs_explicit_authorization(tool)
        others = [s for s in ALL_SCOPES if s != scope]
        for ceiling, authorized in ((ALL_SCOPES, others), (others, [scope]), (ALL_SCOPES, None)):
            with pytest.raises(HostScopeDenied):
                host_authorize(tool, {}, ceiling=ceiling, authorized=authorized)
        assert host_authorize(tool, {}, ceiling=ALL_SCOPES, authorized=[scope]) == {}


def test_every_scope_has_words_on_the_consent_page_and_the_dashboard():
    from contextbridge.oauth.dashboard import SCOPE_LABELS
    from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

    assert set(SCOPE_DESCRIPTIONS) == set(ALL_SCOPES) == set(SCOPE_LABELS)
    assert len({label for label, _ in SCOPE_LABELS.values()}) == len(SCOPE_LABELS)


# ------------------------------------------------------------------------------------------ through the gateway

def test_gateway_returns_an_image_and_audits_none_of_it(tmp_path, monkeypatch):
    monkeypatch.setattr(clipboard, "clipboard_supported", lambda: True)
    board = screenshot()
    monkeypatch.setattr(clipboard, "platform_clipboard", lambda: board.clipboard)
    path = tmp_path / "audit.jsonl"
    policy = clip_policy(observe=True, read_image=True)

    async def connect(scopes, fn):
        server = create_computer_server(policy, audit=ComputerAuditLog(path, echo=False), authorize=allow_scopes(*scopes))
        async with Client(server) as client:
            return await fn(client)

    async def names(client):
        return {t.name for t in await client.list_tools()}

    async def look(client):
        with pytest.raises(ToolError):
            await client.call_tool(INFO, {})
        return await client.call_tool(IMAGE, {})

    assert not CLIPBOARD_TOOLS & anyio.run(connect, LEGACY_SCOPES, names)
    assert CLIPBOARD_TOOLS & anyio.run(connect, (SCOPE_CLIPBOARD_READ_IMAGE,), names) == {IMAGE}
    result = anyio.run(connect, (SCOPE_CLIPBOARD_READ_IMAGE,), look)
    image, details = result.content
    assert image.type == "image" and image.mimeType == "image/png"
    assert json.loads(details.text)["original_width"] == 40 and "image" not in json.loads(details.text)
    log = path.read_text(encoding="utf-8")
    assert image.data not in log and image.data[:40] not in log
    done = [e for e in map(json.loads, log.splitlines()) if e.get("tool") == IMAGE]
    assert [e["event"] for e in done] == ["requested", "started", "completed"]
    assert done[1]["width"] == 40


def test_windows_only(monkeypatch):
    monkeypatch.setattr(clipboard, "clipboard_supported", lambda: False)
    with pytest.raises(ClipboardError, match="Windows only"):
        clipboard.get_clipboard_info()
    with pytest.raises(ClipboardError, match="Windows only"):
        clipboard.read_clipboard_image(max_pixels=10**6)


# ------------------------------------------------------------------------------------------- the real clipboard

@contextmanager
def real_clipboard():
    """A function that replaces what is on the Windows clipboard, as a program that copies does."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GlobalAlloc.argtypes, kernel32.GlobalAlloc.restype = [wintypes.UINT, ctypes.c_size_t], wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes, kernel32.GlobalLock.restype = [wintypes.HGLOBAL], ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.RegisterClipboardFormatW.argtypes, user32.RegisterClipboardFormatW.restype = [wintypes.LPCWSTR], wintypes.UINT
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    owner = user32.CreateWindowExW(0, "STATIC", "test", 0, 0, 0, 0, 0, None, None, None, None)
    assert owner, ctypes.get_last_error()

    def put(*entries):
        for _ in range(100):
            if user32.OpenClipboard(owner):
                break
            clipboard.time.sleep(0.05)
        else:
            pytest.fail("the clipboard stayed busy")
        try:
            assert user32.EmptyClipboard()
            for fmt, data in entries:
                number = user32.RegisterClipboardFormatW(fmt) if isinstance(fmt, str) else fmt
                handle = kernel32.GlobalAlloc(0x0002, len(data))
                ctypes.memmove(kernel32.GlobalLock(handle), data, len(data))
                kernel32.GlobalUnlock(handle)
                assert user32.SetClipboardData(number, handle), ctypes.get_last_error()
        finally:
            user32.CloseClipboard()

    try:
        yield put
    finally:
        user32.DestroyWindow(owner)


@pytest.mark.skipif(os.name != "nt", reason="the Windows clipboard")
def test_the_real_windows_clipboard(monkeypatch):
    if not os.environ.get("CI"):
        pytest.skip("replaces what is on the clipboard, so it runs in CI only")
    # A CI runner's session may not count as usable; the clipboard itself is what is tested here.
    real = clipboard._windows_clipboard()
    monkeypatch.setattr(clipboard, "platform_clipboard", lambda: replace(real, session=lambda: {"usable": True}))
    image = Image.new("RGB", (64, 48), RED)
    with real_clipboard() as put:
        put((CF_DIB, dib(image)))
        info = clipboard.get_clipboard_info()
        assert info["content_types"] == ["image"] and info["image"]["width"] == 64
        assert shown(clipboard.read_clipboard_image(max_pixels=10**6)).getpixel((9, 9)) == RED
        put(("PNG", png(image)))
        assert shown(clipboard.read_clipboard_image(max_pixels=10**6)).size == (64, 48)
        put((CF_UNICODETEXT, text(SECRET)))
        info = clipboard.get_clipboard_info()
        assert info["content_types"] == ["text"] and info["text"] == {"length": "short"}
        with pytest.raises(ClipboardError, match="no_image"):
            clipboard.read_clipboard_image(max_pixels=10**6)
        put((CF_DIB, dib(image)), ("CanIncludeInClipboardHistory", bytes(4)))
        assert clipboard.get_clipboard_info() == {
            "empty": False, "sensitive": True, "content_types": [], "private_marks": ["CanIncludeInClipboardHistory"]}
        with pytest.raises(ClipboardError, match="clipboard_sensitive"):
            clipboard.read_clipboard_image(max_pixels=10**6)
        put((CF_DIB, dib(image)), ("CanIncludeInClipboardHistory", bytes(4)),
            ("CanUploadToCloudClipboard", b"\1\0\0\0"))  # as Snipping Tool does
        assert clipboard.read_clipboard_image(max_pixels=10**6)["original_width"] == 64
        put()
        assert clipboard.get_clipboard_info()["empty"] is True


def test_doctor_names_the_missing_scope(tmp_path):
    import yaml

    from contextbridge import doctor as D

    (tmp_path / "ws").mkdir()
    config = tmp_path / "agent.yaml"

    def finding(**extra):
        config.write_text(yaml.safe_dump({
            "name": "box", "gateway": {"url": "wss://agents.example.test"}, "identity": "state/identity.json",
            "audit_log": "audit.jsonl", "filesystem": {"roots": [str(tmp_path / "ws")]}, **extra,
        }), encoding="utf-8")
        doctor = D.DesktopDoctor(str(config), startups=[], describe=lambda: {"usable": True, "platform": "windows"})
        doctor.examine()
        return next(f for f in doctor.findings if "clipboard" in f.summary)

    assert finding().status == D.INFO
    on = finding(clipboard={"read_image": True})
    assert on.status == D.WARN and "clipboard:read_image" in on.fix and "clipboard:observe" not in on.fix
    assert finding(clipboard={"read_image": True}, scopes=["clipboard:read_image"]).status == D.OK
