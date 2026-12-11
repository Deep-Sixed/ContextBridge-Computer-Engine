"""The Windows Event Log through ctypes (wevtapi). Imported only on Windows.

:func:`query` runs one structured query against one channel, newest first, and yields a fixed set of
fields per event: provider, event ID, level, time, process ID and the formatted message. Event data
(the insertion strings and binary data) is never returned on its own. Handles are closed whenever the
caller stops reading, finishes, or the deadline passes; ``EvtNext`` waits at most a fraction of a second
at a time, so a deadline is noticed promptly.
"""

from __future__ import annotations

import ctypes
from collections.abc import Iterator
from ctypes import wintypes
from typing import Any

from defusedxml import ElementTree

from .logs import Deadline, LogCancelled, LogError, LogOperatingSystemDenied, event_data

_wevtapi = ctypes.WinDLL("wevtapi", use_last_error=True)

EVT_HANDLE = ctypes.c_void_p
EvtQueryChannelPath = 0x1
EvtQueryReverseDirection = 0x200
EvtRenderEventXml = 1
EvtFormatMessageEvent = 1

ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_NO_MORE_ITEMS = 259
ERROR_TIMEOUT = 1460
ERROR_EVT_INVALID_QUERY = 15001
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
ERROR_EVT_UNRESOLVED_VALUE_INSERT = 15029
ERROR_EVT_UNRESOLVED_PARAMETER_INSERT = 15030
ERROR_EVT_MAX_INSERTS_REACHED = 15031

_BATCH = 16
_NEXT_TIMEOUT_MS = 250
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"

_wevtapi.EvtQuery.argtypes = [EVT_HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_wevtapi.EvtQuery.restype = EVT_HANDLE
_wevtapi.EvtNext.argtypes = [
    EVT_HANDLE, wintypes.DWORD, ctypes.POINTER(EVT_HANDLE), wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
]
_wevtapi.EvtNext.restype = wintypes.BOOL
_wevtapi.EvtRender.argtypes = [
    EVT_HANDLE, EVT_HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
]
_wevtapi.EvtRender.restype = wintypes.BOOL
_wevtapi.EvtClose.argtypes = [EVT_HANDLE]
_wevtapi.EvtClose.restype = wintypes.BOOL
_wevtapi.EvtOpenPublisherMetadata.argtypes = [EVT_HANDLE, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
_wevtapi.EvtOpenPublisherMetadata.restype = EVT_HANDLE
_wevtapi.EvtFormatMessage.argtypes = [
    EVT_HANDLE, EVT_HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    ctypes.c_wchar_p, ctypes.POINTER(wintypes.DWORD),
]
_wevtapi.EvtFormatMessage.restype = wintypes.BOOL


def _close(handle: Any) -> None:
    if handle:
        _wevtapi.EvtClose(handle)


def _render_xml(event: Any) -> str:
    used = wintypes.DWORD(0)
    count = wintypes.DWORD(0)
    ok = _wevtapi.EvtRender(None, event, EvtRenderEventXml, 0, None, ctypes.byref(used), ctypes.byref(count))
    if not ok and ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
        raise LogError(f"Could not read an event (error {ctypes.get_last_error()}).")
    buffer = ctypes.create_unicode_buffer(used.value // ctypes.sizeof(ctypes.c_wchar) + 1)
    if not _wevtapi.EvtRender(None, event, EvtRenderEventXml, ctypes.sizeof(buffer), buffer,
                              ctypes.byref(used), ctypes.byref(count)):
        raise LogError(f"Could not read an event (error {ctypes.get_last_error()}).")
    return buffer.value


def _message(metadata: Any, event: Any) -> str | None:
    """The event's formatted message, or None when the provider cannot format it."""
    if not metadata:
        return None
    used = wintypes.DWORD(0)
    ok = _wevtapi.EvtFormatMessage(metadata, event, 0, 0, None, EvtFormatMessageEvent, 0, None, ctypes.byref(used))
    if not ok and ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
        return None
    if used.value == 0:
        return None
    buffer = ctypes.create_unicode_buffer(used.value + 1)
    ok = _wevtapi.EvtFormatMessage(
        metadata, event, 0, 0, None, EvtFormatMessageEvent, len(buffer), buffer, ctypes.byref(used),
    )
    partial = (ERROR_EVT_UNRESOLVED_VALUE_INSERT, ERROR_EVT_UNRESOLVED_PARAMETER_INSERT, ERROR_EVT_MAX_INSERTS_REACHED)
    if not ok and ctypes.get_last_error() not in partial:
        return None
    return buffer.value


def _fields(xml: str) -> dict[str, Any]:
    """Only the System header's provider, event ID, level, time and process ID; never EventData."""
    root = ElementTree.fromstring(xml)
    system = root.find(f"{_NS}System")
    out: dict[str, Any] = {}
    if system is None:
        return out
    provider = system.find(f"{_NS}Provider")
    if provider is not None:
        out["provider"] = provider.get("Name")
    for tag, key in (("EventID", "event_id"), ("Level", "level"), ("EventRecordID", "record_id")):
        node = system.find(f"{_NS}{tag}")
        if node is not None and node.text and node.text.strip().isdigit():
            out[key] = int(node.text.strip())
    created = system.find(f"{_NS}TimeCreated")
    if created is not None and created.get("SystemTime"):
        out["time"] = created.get("SystemTime")
    execution = system.find(f"{_NS}Execution")
    if execution is not None and (execution.get("ProcessID") or "").isdigit():
        out["pid"] = int(execution.get("ProcessID"))
    return out


def query(
    channel: str, xpath: str, deadline: Deadline, *, data: tuple[str, ...] = ()
) -> Iterator[dict[str, Any]]:
    """Events of ``channel`` matching ``xpath``, newest first, until the caller stops or they run out.

    ``data`` names the ``EventData`` values the caller needs (a bug-check code, say); they are returned
    under ``data`` and every other insertion string stays out. Empty, as for ``read_logs``, adds nothing.
    """
    results = _wevtapi.EvtQuery(None, channel, xpath, EvtQueryChannelPath | EvtQueryReverseDirection)
    if not results:
        code = ctypes.get_last_error()
        if code == ERROR_ACCESS_DENIED:
            raise LogOperatingSystemDenied(
                f"the {channel} log is not readable by this account. The agent does not elevate; membership in "
                "Event Log Readers allows reading it."
            )
        if code == ERROR_EVT_CHANNEL_NOT_FOUND:
            raise LogError(f"The {channel} log does not exist on this computer.")
        if code == ERROR_EVT_INVALID_QUERY:
            raise LogError("The log query was not accepted.")
        raise LogError(f"Could not open the {channel} log (error {code}).")
    publishers: dict[str, Any] = {}
    events = (EVT_HANDLE * _BATCH)()
    try:
        while True:
            if deadline.expired():
                raise LogCancelled(
                    "cancelled: the log query did not finish before the deadline and was ended; nothing was returned."
                )
            returned = wintypes.DWORD(0)
            if not _wevtapi.EvtNext(results, _BATCH, events, _NEXT_TIMEOUT_MS, 0, ctypes.byref(returned)):
                code = ctypes.get_last_error()
                if code == ERROR_NO_MORE_ITEMS:
                    return
                if code == ERROR_TIMEOUT:
                    continue
                if code == ERROR_ACCESS_DENIED:
                    raise LogOperatingSystemDenied(f"reading the {channel} log was refused.")
                raise LogError(f"Could not read the {channel} log (error {code}).")
            handles = [events[i] for i in range(returned.value)]
            try:
                for index, event in enumerate(handles):
                    xml = _render_xml(event)
                    fields = _fields(xml)
                    if data:
                        fields["data"] = event_data(xml, data)
                    provider = fields.get("provider")
                    if provider and provider not in publishers:
                        publishers[provider] = _wevtapi.EvtOpenPublisherMetadata(None, provider, None, 0, 0)
                    fields["message"] = _message(publishers.get(provider), event)
                    _close(event)
                    handles[index] = None
                    yield fields
            finally:
                for event in handles:
                    _close(event)
    finally:
        for metadata in publishers.values():
            _close(metadata)
        _close(results)
