"""The clipboard: what kind of content it holds, images on it, and one look at its text (docs/clipboard-design.md).

Who may have the text is decided in :mod:`.clipboard_access`; nothing here returns it to a client.

Each call looks at the clipboard once, when it is asked. Nothing here watches the clipboard, reads its history
(Windows+V), or reports when it changed.

Programs such as password managers mark what they copy as not for clipboard monitors, history or sync. Marked
content is never read, and only which marks it carries is reported.

Windows only for now. The rules are plain Python, kept apart from the Windows calls so they are tested on every
platform.
"""

from __future__ import annotations

import base64
import io
import os
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from typing import Any, Protocol

from . import desktop
from .audit import mark_started
from .capture import encode
from .desktop import DesktopUnavailable
from .secret_shapes import secret_shape

CF_TEXT, CF_BITMAP, CF_DIB, CF_UNICODETEXT, CF_HDROP, CF_DIBV5 = 1, 2, 8, 13, 15, 17
IMAGE_FORMATS = frozenset({CF_BITMAP, CF_DIB, CF_DIBV5})
TEXT_FORMATS = frozenset({CF_TEXT, CF_UNICODETEXT})
PNG_FORMAT = "png"  # registered names are compared in lower case, as Windows does

# How programs mark content as private (names compared in lower case, as Windows does). Present at all:
SENSITIVE_MARKERS = {
    "excludeclipboardcontentfrommonitorprocessing": "ExcludeClipboardContentFromMonitorProcessing",
    "clipboard viewer ignore": "Clipboard Viewer Ignore",
}
# Numbers, where 0 means "not in the clipboard history" and "not to other devices":
HISTORY_MARKER, UPLOAD_MARKER = "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"

# Every mark as private_marks names it
KNOWN_MARKS = (*SENSITIVE_MARKERS.values(), *(name + how for name in (HISTORY_MARKER, UPLOAD_MARKER)
                                            for how in ("", " (unreadable)", " (invalid)")))

MAX_SOURCE_BYTES = 300 * 1024 * 1024
MAX_SOURCE_PIXELS = 2 * 7680 * 4320
MAX_TEXT = 100_000  # characters a client gets
TEXT_BYTES = 8 * MAX_TEXT  # the most text that is checked for secrets; longer text is refused, not checked in part
MAX_FORMATS = 1024
FIRST_REGISTERED = 0xC000  # formats from here on have a name
OPEN_TRIES = 20
OPEN_WAIT_SECONDS = 0.05


class ClipboardError(DesktopUnavailable):
    """The clipboard could not be read, or holds nothing this tool may return."""


def clipboard_supported() -> bool:
    """Whether the clipboard tools are offered here: Windows only for now."""
    return os.name == "nt"


class Reader(Protocol):
    """The clipboard while it is open."""

    def formats(self, strict: bool = False) -> list[tuple[int, str]]:
        """Every format on it, in order: its number and, for a registered format, its name. ``strict`` refuses a
        list that may be incomplete, on which a private mark could be missing."""

    def size(self, fmt: int) -> int | None: ...

    def data(self, fmt: int, limit: int | None = None) -> bytes | None:
        """The content in that format (its first ``limit`` bytes), or None when it is missing or, without a limit,
        larger than MAX_SOURCE_BYTES."""


@dataclass(frozen=True)
class Clipboard:
    """What the platform layer provides."""

    # Given a function, it calls that before each try to open the clipboard; what it raises ends the wait.
    open: Callable[..., AbstractContextManager[Reader]]
    session: Callable[[], dict[str, Any]]
    sequence: Callable[[], int] = lambda: 0  # Windows' change number; 0 when it can't be told


# --------------------------------------------------------------------------------------------------- rules

def private_marks(reader: Reader, formats: list[tuple[int, str]], strict: bool = False) -> list[str]:
    """The marks by which the program that copied this made it private; none means it may be read.

    A number that can't be read counts as 0, and is named as unreadable. Keeping a picture out of the history alone
    does not make it private when the same program says it may go to other devices: Snipping Tool marks its
    screenshots that way. With text (or anything else) on the clipboard it does, because that may be a password.
    ``strict``, for text, also takes a number other than 0 and 1 for a mark: Windows defines no others."""
    names = {name.lower(): number for number, name in formats}
    marks = [shown for name, shown in SENSITIVE_MARKERS.items() if name in names]
    values: dict[str, int | None] = {}
    for marker in (HISTORY_MARKER, UPLOAD_MARKER):
        if marker.lower() in names:
            data = reader.data(names[marker.lower()])
            values[marker] = int.from_bytes(data[:4], "little") if data and len(data) >= 4 else None
    if values.get(HISTORY_MARKER) == 0 and values.get(UPLOAD_MARKER) == 1 and content_types(formats) == ["image"]:
        del values[HISTORY_MARKER]
    marks += [marker if value == 0 else f"{marker} (unreadable)" for marker, value in values.items() if not value]
    return marks + [f"{marker} (invalid)" for marker, value in values.items() if strict and value and value != 1]


def content_types(formats: list[tuple[int, str]]) -> list[str]:
    """What the clipboard holds, in words. One copy often offers several (spreadsheet cells: image and text)."""
    numbers = {number for number, _ in formats}
    types = []
    if numbers & IMAGE_FORMATS or any(name.lower() == PNG_FORMAT for _, name in formats):
        types.append("image")
    if numbers & TEXT_FORMATS:
        types.append("text")
    if CF_HDROP in numbers:
        types.append("files")
    return types or (["other"] if formats else [])


def _image_sources(reader: Reader, formats: list[tuple[int, str]]) -> list[tuple[str, bytes]]:
    """The image as copied: PNG when a program offers it, and the bitmap Windows makes from any image."""
    out = []
    for number, name in formats:
        if name.lower() == PNG_FORMAT and (data := reader.data(number)):
            out.append(("png", data))
            break
    if {number for number, _ in formats} & IMAGE_FORMATS and (data := reader.data(CF_DIB)):
        out.append(("dib", data))
    return out


def _open_image(kind: str, data: bytes) -> Any:
    from PIL import BmpImagePlugin, Image

    stream = io.BytesIO(data)
    return Image.open(stream, formats=("PNG",)) if kind == "png" else BmpImagePlugin.DibImageFile(stream)


def _plain(image: Any) -> Any:
    """A new RGB image with only the pixels: no metadata, and transparency shown on white."""
    from PIL import Image

    if image.mode in ("RGBA", "LA", "PA") or "transparency" in image.info:
        image = image.convert("RGBA")
        alpha = image.getchannel("A")
        # Some programs leave alpha at zero everywhere in an opaque picture.
        mask = alpha if alpha.getextrema()[1] else None
    else:
        mask = None
    out = Image.new("RGB", image.size, (255, 255, 255))
    out.paste(image.convert("RGB"), (0, 0), mask)
    return out


def decode(sources: list[tuple[str, bytes]], *, pixels: bool = True) -> Any:
    """The first source that decodes, as a plain RGB image; only its (width, height) without ``pixels``."""
    from PIL import Image

    for kind, data in sources:
        try:
            image = _open_image(kind, data)
            width, height = image.size
            if width < 1 or height < 1:
                continue
            if width * height > MAX_SOURCE_PIXELS:
                raise ClipboardError("the image on the clipboard is too large to read")
            return _plain(image) if pixels else (width, height)
        except Image.DecompressionBombError:
            raise ClipboardError("the image on the clipboard is too large to read") from None
        except ClipboardError:
            raise
        except Exception:  # noqa: BLE001 -- whatever a program put there: try the next format
            continue
    raise ClipboardError("the image on the clipboard could not be decoded")


# --------------------------------------------------------------------------------------------------- calls

def _check_session(clipboard: Clipboard) -> None:
    session = clipboard.session()
    if not session.get("usable"):
        raise ClipboardError(f"clipboard_unavailable: {session.get('reason') or 'the desktop session cannot be used'}")


INCOMPLETE = "clipboard_unavailable: not everything on the clipboard could be identified, so its text is not read"


def length_word(count: int) -> str:
    """A text's length as it may be told or recorded. The exact one could be a password's."""
    return "short" if count <= 100 else "medium" if count <= 5_000 else "long"


@dataclass(frozen=True)
class TextLook:
    """What one opening of the clipboard found. ``text`` is None when ``refused`` says why it was not fetched."""

    refused: str | None = None
    marks: tuple[str, ...] = ()
    text: str | None = field(default=None, repr=False)  # never in a log or a traceback
    truncated: bool = False
    shape: str | None = None  # the kind of secret it looks like
    sequence: int = 0


def look_at_text(clipboard: Clipboard, ready: Callable[[], None] = lambda: None) -> TextLook:
    """Marks, text and change number from a single opening, so they belong together. The text of marked content is
    not fetched. ``ready`` raises when it may not be read: it is asked before each try to open the clipboard, which can
    mean waiting for another program, again once it is open, before anything on it is looked at, and right before the
    text is fetched."""
    with clipboard.open(ready) as reader:
        ready()
        formats = reader.formats(strict=True)
        if marks := private_marks(reader, formats, strict=True):
            return TextLook("clipboard_sensitive", tuple(marks))
        if CF_UNICODETEXT not in {number for number, _ in formats}:
            return TextLook("no_text")
        ready()  # once more: going through the formats took a moment, and the program that copied this may fetch it now
        size, raw = reader.size(CF_UNICODETEXT), reader.data(CF_UNICODETEXT, TEXT_BYTES)
        # After the fetch, which can itself make the program that copied this deliver it.
        sequence = clipboard.sequence()
    if raw is None or size is None or not sequence:
        raise ClipboardError("clipboard_unavailable: the clipboard could not be read reliably; try again")
    whole, end, _ = raw[: len(raw) // 2 * 2].decode("utf-16-le", "replace").partition("\0")
    whole = whole.replace("\r\n", "\n")
    if not end and size > len(raw):
        return TextLook("text_too_long")  # its rest wasn't checked for secrets
    if not whole.strip():
        return TextLook("no_text")
    return TextLook(text=whole[:MAX_TEXT], truncated=len(whole) > MAX_TEXT,
                    shape=secret_shape(whole), sequence=sequence)


def describe(clipboard: Clipboard) -> dict[str, Any]:
    _check_session(clipboard)
    with clipboard.open() as reader:
        formats = reader.formats()
        # Of marked content only the marks are told, not even its type: a size would give away a password's length.
        marks = private_marks(reader, formats)
        sensitive = bool(marks)
        types = [] if sensitive else content_types(formats)
        numbers = {number for number, _ in formats}
        text_bytes = None
        if "text" in types:
            text_bytes = reader.size(CF_UNICODETEXT if CF_UNICODETEXT in numbers else CF_TEXT)
        sources = _image_sources(reader, formats) if "image" in types else []
    mark_started(content_types=types, sensitive=sensitive, **({"private_marks": marks} if marks else {}))
    result: dict[str, Any] = {"empty": not formats, "sensitive": sensitive, "content_types": types}
    if marks:
        result["private_marks"] = marks
    if "image" in types:
        try:
            width, height = decode(sources, pixels=False)
            result["image"] = {"width": width, "height": height, "size_bytes": len(sources[0][1])}
        except ClipboardError as exc:
            result["image"] = {"problem": str(exc)}
    if text_bytes is not None:
        result["text"] = {"length": length_word(text_bytes // (2 if CF_UNICODETEXT in numbers else 1))}
    return result


def read_image(clipboard: Clipboard, *, max_pixels: int) -> dict[str, Any]:
    _check_session(clipboard)
    with clipboard.open() as reader:
        formats = reader.formats()
        if not formats:
            raise ClipboardError("no_image: the clipboard is empty")
        if marks := private_marks(reader, formats):
            raise ClipboardError("clipboard_sensitive: the program that copied this marked it as private "
                                 f"({', '.join(marks)}), so it is never read")
        types = content_types(formats)
        if "image" not in types:
            raise ClipboardError(f"no_image: the clipboard holds {' and '.join(types)}, not an image")
        sources = _image_sources(reader, formats)
    # Decoded after the clipboard is closed, so other programs don't wait for it.
    image = decode(sources)
    data, mime, scale = encode(image, max_pixels)
    width, height = image.size
    mark_started(content_types=types, width=width, height=height, returned_bytes=len(data))
    return {
        "image": {"mime_type": mime, "data": base64.b64encode(data).decode("ascii")},
        "width": max(1, int(width * scale)),
        "height": max(1, int(height * scale)),
        "original_width": width,
        "original_height": height,
        "scale": round(scale, 6),
        "content_types": types,
    }


# ------------------------------------------------------------------------------------------------- Windows

_OPEN = threading.Lock()  # OpenClipboard without a window does not keep this process's threads apart


def list_formats(following: Callable[[int], tuple[int, int]], name_of: Callable[[int], str],
                 strict: bool) -> list[tuple[int, str]]:
    """Every format, from Windows' "next format, and error" call. ``strict`` refuses a list that ends in an error, goes
    past MAX_FORMATS, or holds a registered format whose name can't be found: any of them could hide a private mark."""
    found: list[tuple[int, str]] = []
    number = 0
    while True:
        number, error = following(number)
        if not number:
            if strict and error:
                raise ClipboardError(INCOMPLETE)
            return found
        if len(found) >= MAX_FORMATS:
            if strict:
                raise ClipboardError(INCOMPLETE)
            return found
        name = name_of(number) if number >= FIRST_REGISTERED else ""  # predefined formats have none
        if strict and number >= FIRST_REGISTERED and not name:
            raise ClipboardError(INCOMPLETE)
        found.append((number, name))


def wait_to_open(try_open: Callable[[], bool], ready: Callable[[], None]) -> None:
    """Try until the clipboard opens, asking ``ready`` before each try: much can change while another program has it."""
    for _ in range(OPEN_TRIES):
        ready()
        if try_open():
            return
        time.sleep(OPEN_WAIT_SECONDS)
    raise ClipboardError("clipboard_unavailable: another program is using the clipboard; try again")


def _windows_clipboard() -> Clipboard:  # pragma: no cover - exercised on Windows
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.EnumClipboardFormats.argtypes = [wintypes.UINT]
    user32.EnumClipboardFormats.restype = wintypes.UINT
    user32.GetClipboardFormatNameW.argtypes = [wintypes.UINT, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.GetClipboardSequenceNumber.restype = wintypes.DWORD
    kernel32.GlobalSize.argtypes = [wintypes.HANDLE]
    kernel32.GlobalSize.restype = ctypes.c_size_t
    kernel32.GlobalLock.argtypes = [wintypes.HANDLE]
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = [wintypes.HANDLE]

    class WindowsReader:
        def formats(self, strict: bool = False) -> list[tuple[int, str]]:
            def following(number: int) -> tuple[int, int]:
                ctypes.set_last_error(0)
                return user32.EnumClipboardFormats(number), ctypes.get_last_error()

            def name_of(number: int) -> str:
                buffer = ctypes.create_unicode_buffer(256)
                return buffer.value if user32.GetClipboardFormatNameW(number, buffer, len(buffer)) else ""

            return list_formats(following, name_of, strict)

        def size(self, fmt: int) -> int | None:
            handle = user32.GetClipboardData(fmt)
            return int(kernel32.GlobalSize(handle)) if handle else None

        def data(self, fmt: int, limit: int | None = None) -> bytes | None:
            handle = user32.GetClipboardData(fmt)
            if not handle:
                return None
            size = kernel32.GlobalSize(handle)
            if limit is not None:
                size = min(size, limit)
            if not size or size > MAX_SOURCE_BYTES:
                return None
            pointer = kernel32.GlobalLock(handle)
            if not pointer:
                return None
            try:
                return ctypes.string_at(pointer, size)
            finally:
                kernel32.GlobalUnlock(handle)

    @contextmanager
    def opened(ready: Callable[[], None] = lambda: None) -> Iterator[Reader]:
        with _OPEN:
            wait_to_open(lambda: bool(user32.OpenClipboard(None)), ready)
            try:
                yield WindowsReader()
            finally:
                user32.CloseClipboard()

    return Clipboard(open=opened, session=desktop._windows_session,
                     sequence=lambda: int(user32.GetClipboardSequenceNumber()))


def platform_clipboard() -> Clipboard:
    if not clipboard_supported():
        raise ClipboardError("the clipboard tools are supported on Windows only")
    return _windows_clipboard()


def get_clipboard_info() -> dict[str, Any]:
    return describe(platform_clipboard())


def read_clipboard_image(*, max_pixels: int) -> dict[str, Any]:
    return read_image(platform_clipboard(), max_pixels=max_pixels)
