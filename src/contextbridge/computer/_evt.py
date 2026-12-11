"""Windows Event Log through ctypes (wevtapi): ``EvtQuery``, ``EvtNext``, ``EvtRender``, ``EvtFormatMessage``.

Imported only on Windows, and only run on a worker thread by :func:`.logs.read_windows`. The query
string is built by :func:`.logs.windows_query` from typed filters. Each event is rendered to XML,
from which only the fixed fields are taken (time, level, provider, event ID, process ID), plus the
event's formatted message. The worker checks ``stop`` between batches and closes every handle it
opened itself; no handle is closed from another thread while a call on it may be running.
"""

from __future__ import annotations

import ctypes
import threading
from ctypes import wintypes
from typing import Any

from .logs import LogError, _truncate, event_fields
from .services import OperatingSystemDenied

_wevtapi = ctypes.WinDLL("wevtapi", use_last_error=True)

EVT_HANDLE = wintypes.HANDLE
EvtQueryChannelPath = 0x1
EvtQueryReverseDirection = 0x200
EvtRenderEventXml = 1
EvtFormatMessageEvent = 1
BATCH = 16
NEXT_TIMEOUT_MS = 1000

ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
ERROR_EVT_UNRESOLVED_VALUE_INSERT = 15029
ERROR_EVT_UNRESOLVED_PARAMETER_INSERT = 15030
ERROR_EVT_MAX_INSERTS_REACHED = 15031

_EvtQuery = _wevtapi.EvtQuery
_EvtQuery.argtypes = [EVT_HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_EvtQuery.restype = EVT_HANDLE

_EvtNext = _wevtapi.EvtNext
_EvtNext.argtypes = [EVT_HANDLE, wintypes.DWORD, ctypes.POINTER(EVT_HANDLE), wintypes.DWORD, wintypes.DWORD,
                     ctypes.POINTER(wintypes.DWORD)]
_EvtNext.restype = wintypes.BOOL

_EvtRender = _wevtapi.EvtRender
_EvtRender.argtypes = [EVT_HANDLE, EVT_HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
_EvtRender.restype = wintypes.BOOL

_EvtOpenPublisherMetadata = _wevtapi.EvtOpenPublisherMetadata
_EvtOpenPublisherMetadata.argtypes = [EVT_HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_EvtOpenPublisherMetadata.restype = EVT_HANDLE

_EvtFormatMessage = _wevtapi.EvtFormatMessage
_EvtFormatMessage.argtypes = [EVT_HANDLE, EVT_HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                              wintypes.DWORD, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
_EvtFormatMessage.restype = wintypes.BOOL

_EvtClose = _wevtapi.EvtClose
_EvtClose.argtypes = [EVT_HANDLE]
_EvtClose.restype = wintypes.BOOL


def _fail(what: str) -> Exception:
    code = ctypes.get_last_error()
    text = f"{what} failed: {ctypes.FormatError(code).strip()} (Windows error {code})"
    if code == ERROR_ACCESS_DENIED:
        return OperatingSystemDenied(
            f"{text}. The agent does not elevate; the security log is readable by administrators and members "
            "of Event Log Readers."
        )
    return LogError(text)


def _render_xml(event: Any) -> str:
    used = wintypes.DWORD(0)
    count = wintypes.DWORD(0)
    if _EvtRender(None, event, EvtRenderEventXml, 0, None, ctypes.byref(used), ctypes.byref(count)):
        return ""
    if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
        raise _fail("EvtRender")
    buf = ctypes.create_string_buffer(used.value)
    if not _EvtRender(None, event, EvtRenderEventXml, used.value, buf, ctypes.byref(used), ctypes.byref(count)):
        raise _fail("EvtRender")
    return ctypes.wstring_at(buf)


class _Publishers:
    """Publisher metadata handles, opened once per provider and closed together."""

    def __init__(self) -> None:
        self.handles: dict[str, Any] = {}

    def get(self, provider: str) -> Any:
        if provider not in self.handles:
            self.handles[provider] = _EvtOpenPublisherMetadata(None, provider, None, 0, 0) or None
        return self.handles[provider]

    def close(self) -> None:
        for handle in self.handles.values():
            if handle:
                _EvtClose(handle)
        self.handles.clear()


def _message(publishers: _Publishers, provider: str | None, event: Any) -> str | None:
    meta = publishers.get(provider) if provider else None
    if not meta:
        return None
    used = wintypes.DWORD(0)
    _EvtFormatMessage(meta, event, 0, 0, None, EvtFormatMessageEvent, 0, None, ctypes.byref(used))
    if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER or not used.value:
        return None
    buf = ctypes.create_unicode_buffer(used.value)
    ok = _EvtFormatMessage(meta, event, 0, 0, None, EvtFormatMessageEvent, used.value, buf, ctypes.byref(used))
    if not ok and ctypes.get_last_error() not in (
        ERROR_EVT_UNRESOLVED_VALUE_INSERT, ERROR_EVT_UNRESOLVED_PARAMETER_INSERT, ERROR_EVT_MAX_INSERTS_REACHED,
    ):
        return None
    return buf.value


def query(channel: str, xpath: str, collector: Any, stop: threading.Event) -> None:
    """Newest-first events of ``channel`` matching ``xpath`` into ``collector``, until it is full or ``stop``."""
    results = _EvtQuery(None, channel, xpath, EvtQueryChannelPath | EvtQueryReverseDirection)
    if not results:
        code = ctypes.get_last_error()
        if code == ERROR_EVT_CHANNEL_NOT_FOUND:
            raise LogError(f"The {channel} log does not exist on this computer.")
        raise _fail("EvtQuery")
    publishers = _Publishers()
    events = (EVT_HANDLE * BATCH)()
    try:
        while not stop.is_set():
            returned = wintypes.DWORD(0)
            if not _EvtNext(results, BATCH, events, NEXT_TIMEOUT_MS, 0, ctypes.byref(returned)):
                code = ctypes.get_last_error()
                if code == ERROR_NO_MORE_ITEMS:
                    return
                if code == ERROR_TIMEOUT:
                    continue
                raise _fail("EvtNext")
            try:
                for i in range(returned.value):
                    if stop.is_set() or collector.full:
                        if collector.full:
                            collector.truncated = True
                        return
                    fields = event_fields(_render_xml(events[i]))
                    message = _message(publishers, fields.get("source"), events[i])
                    if message is not None:
                        message, cut = _truncate(message)
                        fields["message"] = message
                        if cut:
                            fields["message_truncated"] = True
                    else:
                        fields["message"] = None
                    if not collector.add(fields):
                        return
            finally:
                for i in range(returned.value):
                    _EvtClose(events[i])
    finally:
        publishers.close()
        _EvtClose(results)
