"""The real Windows registry for :mod:`.registry`, through ``winreg``. Imported only on Windows.

Every key is opened with ``REG_OPTION_OPEN_LINK`` (``winreg.OpenKeyEx``'s ``reserved`` argument is
passed to ``RegOpenKeyExW`` as its options), so a symbolic link is opened as itself and never followed,
and with ``KEY_WOW64_64KEY``: the walker names the physical key (``WOW6432Node`` included), so Windows
never redirects it. Intermediate keys are opened with ``KEY_QUERY_VALUE`` only, enough to see whether
they are links; the final key with read or with query-and-set access.
"""

from __future__ import annotations

import ctypes
import winreg
from collections.abc import Iterator
from ctypes import wintypes
from typing import Any

from .registry import (
    Backend,
    RegistryError,
    RegistryNotFound,
    RegistryOperatingSystemDenied,
)

REG_OPTION_OPEN_LINK = 0x00000008
ERROR_FILE_NOT_FOUND = 2
ERROR_ACCESS_DENIED = 5
ERROR_NO_MORE_ITEMS = 259
_ROOTS = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}


def _fail(exc: OSError, what: str) -> RegistryError:
    code = getattr(exc, "winerror", None)
    if code == ERROR_FILE_NOT_FOUND:
        return RegistryNotFound(f"No registry {what}.")
    if code == ERROR_ACCESS_DENIED:
        return RegistryOperatingSystemDenied(f"this account may not open the registry {what}. The agent does not elevate.")
    return RegistryError(f"Registry error on {what}: {exc}")


def current_user_sid() -> str:
    """The SID of the account this process runs as (S-1-5-21-...)."""
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
        raise RegistryError("Could not read this agent's account.")
    try:
        needed = wintypes.DWORD(0)
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))  # TokenUser
        buffer = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(token, 1, buffer, needed, ctypes.byref(needed)):
            raise RegistryError("Could not read this agent's account.")
        sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p))[0]  # TOKEN_USER.User.Sid
        text = wintypes.LPWSTR()
        if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(text)):
            raise RegistryError("Could not read this agent's account.")
        try:
            return text.value
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)


class WinregBackend(Backend):
    def __init__(self) -> None:
        self._sid = current_user_sid()

    def user_sid(self) -> str | None:
        return self._sid

    def root(self, name: str) -> Any:
        return _ROOTS[name]

    def open(self, parent: Any, name: str, *, write: bool, final: bool) -> Any:
        if not final:
            access = winreg.KEY_QUERY_VALUE
        elif write:
            access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
        else:
            access = winreg.KEY_READ
        try:
            return winreg.OpenKeyEx(parent, name, REG_OPTION_OPEN_LINK, access | winreg.KEY_WOW64_64KEY)
        except OSError as exc:
            raise _fail(exc, f"key {name!r}") from None

    def link_target(self, handle: Any) -> str | None:
        try:
            data, kind = winreg.QueryValueEx(handle, "SymbolicLinkValue")
        except OSError:
            return None
        if kind != winreg.REG_LINK:
            return None
        if isinstance(data, bytes):
            return data.decode("utf-16-le", "replace").rstrip("\x00")
        return str(data)

    def close(self, handle: Any) -> None:
        if handle not in _ROOTS.values():
            winreg.CloseKey(handle)

    def values(self, handle: Any) -> Iterator[tuple[str, int, Any]]:
        index = 0
        while True:
            try:
                name, data, kind = winreg.EnumValue(handle, index)
            except OSError as exc:
                if getattr(exc, "winerror", None) == ERROR_NO_MORE_ITEMS:
                    return
                raise _fail(exc, "values") from None
            yield name, kind, data
            index += 1

    def subkeys(self, handle: Any) -> Iterator[str]:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(handle, index)
            except OSError as exc:
                if getattr(exc, "winerror", None) == ERROR_NO_MORE_ITEMS:
                    return
                raise _fail(exc, "subkeys") from None
            yield name
            index += 1

    def query(self, handle: Any, name: str) -> tuple[int, Any]:
        try:
            data, kind = winreg.QueryValueEx(handle, name)
        except OSError as exc:
            raise _fail(exc, f"value {name!r}") from None
        return kind, data

    def set(self, handle: Any, name: str, kind: int, data: Any) -> None:
        try:
            winreg.SetValueEx(handle, name, 0, kind, data)
        except OSError as exc:
            raise _fail(exc, f"value {name!r}") from None

    def delete(self, handle: Any, name: str) -> None:
        try:
            winreg.DeleteValue(handle, name)
        except OSError as exc:
            raise _fail(exc, f"value {name!r}") from None
