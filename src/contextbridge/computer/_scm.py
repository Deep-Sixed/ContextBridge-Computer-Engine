"""The Windows Service Control Manager through ctypes (advapi32). Imported only on Windows.

Each operation opens the service with only the access rights it needs, so a narrow per-service
DACL granted with ``sc sdset`` is enough. Nothing here reads a service's environment, failure
actions or credentials; the binary path is handed to :mod:`.services` to split, and only its
executable part and argument count are ever returned.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from typing import Any

from .services import OperatingSystemDenied, ServiceError, ServiceNotFound

_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

SC_HANDLE = wintypes.HANDLE
SC_MANAGER_CONNECT = 0x0001
SC_MANAGER_ENUMERATE_SERVICE = 0x0004
SERVICE_QUERY_CONFIG = 0x0001
SERVICE_CHANGE_CONFIG = 0x0002
SERVICE_QUERY_STATUS = 0x0004
SERVICE_ENUMERATE_DEPENDENTS = 0x0008
SERVICE_START = 0x0010
SERVICE_STOP = 0x0020
SC_ENUM_PROCESS_INFO = 0
SC_STATUS_PROCESS_INFO = 0
SERVICE_WIN32 = 0x00000030
SERVICE_ACTIVE = 0x00000001
SERVICE_STATE_ALL = 0x00000003
SERVICE_CONTROL_STOP = 0x00000001
SERVICE_NO_CHANGE = 0xFFFFFFFF

ERROR_ACCESS_DENIED = 5
ERROR_INSUFFICIENT_BUFFER = 122
ERROR_MORE_DATA = 234
ERROR_DEPENDENT_SERVICES_RUNNING = 1051
ERROR_SERVICE_ALREADY_RUNNING = 1056
ERROR_SERVICE_DISABLED = 1058
ERROR_SERVICE_DOES_NOT_EXIST = 1060
ERROR_SERVICE_CANNOT_ACCEPT_CTRL = 1061
ERROR_SERVICE_NOT_ACTIVE = 1062
ERROR_SERVICE_MARKED_FOR_DELETE = 1072


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", SERVICE_STATUS_PROCESS),
    ]


class ENUM_SERVICE_STATUSW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatus", SERVICE_STATUS),
    ]


class QUERY_SERVICE_CONFIGW(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwStartType", wintypes.DWORD),
        ("dwErrorControl", wintypes.DWORD),
        ("lpBinaryPathName", wintypes.LPWSTR),
        ("lpLoadOrderGroup", wintypes.LPWSTR),
        ("dwTagId", wintypes.DWORD),
        ("lpDependencies", wintypes.LPWSTR),
        ("lpServiceStartName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
    ]


_LPDWORD = ctypes.POINTER(wintypes.DWORD)

_OpenSCManagerW = _advapi32.OpenSCManagerW
_OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_OpenSCManagerW.restype = SC_HANDLE

_OpenServiceW = _advapi32.OpenServiceW
_OpenServiceW.argtypes = [SC_HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
_OpenServiceW.restype = SC_HANDLE

_CloseServiceHandle = _advapi32.CloseServiceHandle
_CloseServiceHandle.argtypes = [SC_HANDLE]
_CloseServiceHandle.restype = wintypes.BOOL

_EnumServicesStatusExW = _advapi32.EnumServicesStatusExW
_EnumServicesStatusExW.argtypes = [
    SC_HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
    _LPDWORD, _LPDWORD, _LPDWORD, wintypes.LPCWSTR,
]
_EnumServicesStatusExW.restype = wintypes.BOOL

_QueryServiceConfigW = _advapi32.QueryServiceConfigW
_QueryServiceConfigW.argtypes = [SC_HANDLE, ctypes.c_void_p, wintypes.DWORD, _LPDWORD]
_QueryServiceConfigW.restype = wintypes.BOOL

_QueryServiceStatusEx = _advapi32.QueryServiceStatusEx
_QueryServiceStatusEx.argtypes = [SC_HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, _LPDWORD]
_QueryServiceStatusEx.restype = wintypes.BOOL

_GetServiceKeyNameW = _advapi32.GetServiceKeyNameW
_GetServiceKeyNameW.argtypes = [SC_HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, _LPDWORD]
_GetServiceKeyNameW.restype = wintypes.BOOL

_EnumDependentServicesW = _advapi32.EnumDependentServicesW
_EnumDependentServicesW.argtypes = [SC_HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, _LPDWORD, _LPDWORD]
_EnumDependentServicesW.restype = wintypes.BOOL

_StartServiceW = _advapi32.StartServiceW
_StartServiceW.argtypes = [SC_HANDLE, wintypes.DWORD, ctypes.c_void_p]
_StartServiceW.restype = wintypes.BOOL

_ControlService = _advapi32.ControlService
_ControlService.argtypes = [SC_HANDLE, wintypes.DWORD, ctypes.POINTER(SERVICE_STATUS)]
_ControlService.restype = wintypes.BOOL

_ChangeServiceConfigW = _advapi32.ChangeServiceConfigW
_ChangeServiceConfigW.argtypes = [
    SC_HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
    _LPDWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
]
_ChangeServiceConfigW.restype = wintypes.BOOL


def _fail(what: str, name: str | None = None) -> ServiceError:
    code = ctypes.get_last_error()
    text = f"{what} failed: {ctypes.FormatError(code).strip()} (Windows error {code})"
    if code == ERROR_ACCESS_DENIED:
        return OperatingSystemDenied(
            f"{text}. The agent does not elevate; a per-service right granted with `sc sdset` allows this."
        )
    if code == ERROR_SERVICE_DOES_NOT_EXIST:
        return ServiceNotFound(f"No service named {name!r}." if name else text)
    return ServiceError(text)


class _Handle:
    def __init__(self, handle: Any) -> None:
        self.handle = handle

    def __enter__(self) -> Any:
        return self.handle

    def __exit__(self, *exc: object) -> None:
        _CloseServiceHandle(self.handle)


class ScmApi:
    """The SCM calls :class:`.services.ScmBackend` makes; each one is blocking."""

    def _manager(self, access: int) -> _Handle:
        handle = _OpenSCManagerW(None, None, access)
        if not handle:
            raise _fail("OpenSCManager")
        return _Handle(handle)

    def _service(self, manager: Any, name: str, access: int) -> _Handle:
        handle = _OpenServiceW(manager, name, access)
        if not handle:
            raise _fail("OpenService", name)
        return _Handle(handle)

    # ---------------------------------------------------------- reads

    def enumerate(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        with self._manager(SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) as scm:
            resume = wintypes.DWORD(0)
            size = 0
            buf = None
            while True:
                needed = wintypes.DWORD(0)
                returned = wintypes.DWORD(0)
                ok = _EnumServicesStatusExW(
                    scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf, size,
                    ctypes.byref(needed), ctypes.byref(returned), ctypes.byref(resume), None,
                )
                more = not ok and ctypes.get_last_error() == ERROR_MORE_DATA
                if not ok and not more:
                    raise _fail("EnumServicesStatusEx")
                if returned.value:
                    entries = ctypes.cast(buf, ctypes.POINTER(ENUM_SERVICE_STATUS_PROCESSW))
                    for i in range(returned.value):
                        entry = entries[i]
                        out.append((entry.lpServiceName or "", entry.lpDisplayName or ""))
                if not more:
                    return out
                size = max(needed.value, 64 * 1024)
                buf = ctypes.create_string_buffer(size)

    def query(self, name: str) -> dict[str, Any] | None:
        with self._manager(SC_MANAGER_CONNECT) as scm:
            handle = _OpenServiceW(scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)
            if not handle:
                if ctypes.get_last_error() == ERROR_SERVICE_DOES_NOT_EXIST:
                    return None
                raise _fail("OpenService", name)
            with _Handle(handle) as svc:
                config = self._config(svc)
                status = self._status(svc)
                display = config["display_name"]
                key = self._key_name(scm, display) if display else None
                return {
                    "name": key or name,
                    **config,
                    "state": int(status.dwCurrentState),
                    "pid": int(status.dwProcessId),
                }

    def _config(self, svc: Any) -> dict[str, Any]:
        """The fields of QUERY_SERVICE_CONFIGW that are used, copied out while the buffer is alive."""
        needed = wintypes.DWORD(0)
        _QueryServiceConfigW(svc, None, 0, ctypes.byref(needed))
        if ctypes.get_last_error() != ERROR_INSUFFICIENT_BUFFER:
            raise _fail("QueryServiceConfig")
        buf = ctypes.create_string_buffer(needed.value)
        if not _QueryServiceConfigW(svc, buf, needed.value, ctypes.byref(needed)):
            raise _fail("QueryServiceConfig")
        config = ctypes.cast(buf, ctypes.POINTER(QUERY_SERVICE_CONFIGW)).contents
        return {
            "start_type": int(config.dwStartType),
            "binary_path": config.lpBinaryPathName,
            "account": config.lpServiceStartName,
            "display_name": config.lpDisplayName,
        }

    def _status(self, svc: Any) -> SERVICE_STATUS_PROCESS:
        status = SERVICE_STATUS_PROCESS()
        needed = wintypes.DWORD(0)
        if not _QueryServiceStatusEx(
            svc, SC_STATUS_PROCESS_INFO, ctypes.byref(status), ctypes.sizeof(status), ctypes.byref(needed)
        ):
            raise _fail("QueryServiceStatusEx")
        return status

    def _key_name(self, scm: Any, display: str) -> str | None:
        size = wintypes.DWORD(257)
        buf = ctypes.create_unicode_buffer(size.value + 1)
        if not _GetServiceKeyNameW(scm, display, buf, ctypes.byref(size)):
            return None
        return buf.value

    def status(self, name: str) -> int:
        with self._manager(SC_MANAGER_CONNECT) as scm, self._service(scm, name, SERVICE_QUERY_STATUS) as svc:
            return int(self._status(svc).dwCurrentState)

    def canonical_name(self, name: str) -> str | None:
        info = self.query(name)
        return None if info is None else info["name"]

    def active_dependents(self, name: str) -> list[str]:
        with self._manager(SC_MANAGER_CONNECT) as scm, self._service(scm, name, SERVICE_ENUMERATE_DEPENDENTS) as svc:
            needed = wintypes.DWORD(0)
            returned = wintypes.DWORD(0)
            if _EnumDependentServicesW(svc, SERVICE_ACTIVE, None, 0, ctypes.byref(needed), ctypes.byref(returned)):
                return []
            if ctypes.get_last_error() != ERROR_MORE_DATA:
                raise _fail("EnumDependentServices", name)
            buf = ctypes.create_string_buffer(needed.value)
            if not _EnumDependentServicesW(
                svc, SERVICE_ACTIVE, buf, needed.value, ctypes.byref(needed), ctypes.byref(returned)
            ):
                raise _fail("EnumDependentServices", name)
            entries = ctypes.cast(buf, ctypes.POINTER(ENUM_SERVICE_STATUSW))
            return [entries[i].lpServiceName or "" for i in range(returned.value)]

    # ---------------------------------------------------------- writes

    def control(self, name: str, operation: str) -> None:
        """Hand a start or stop to the SCM. Returning means the SCM accepted it."""
        access = SERVICE_START if operation == "start" else SERVICE_STOP
        with self._manager(SC_MANAGER_CONNECT) as scm, self._service(scm, name, access) as svc:
            if operation == "start":
                if not _StartServiceW(svc, 0, None):
                    if ctypes.get_last_error() == ERROR_SERVICE_ALREADY_RUNNING:
                        return
                    raise _fail("StartService", name)
                return
            status = SERVICE_STATUS()
            if not _ControlService(svc, SERVICE_CONTROL_STOP, ctypes.byref(status)):
                code = ctypes.get_last_error()
                if code == ERROR_SERVICE_NOT_ACTIVE:
                    return
                if code == ERROR_DEPENDENT_SERVICES_RUNNING:
                    raise ServiceError(
                        f"{name!r} has running dependent services; Windows does not stop it while they run."
                    )
                raise _fail("ControlService", name)

    def set_start_type(self, name: str, start_type: int) -> None:
        """Change only the start type: every other setting is passed as SERVICE_NO_CHANGE or NULL."""
        with self._manager(SC_MANAGER_CONNECT) as scm, self._service(scm, name, SERVICE_CHANGE_CONFIG) as svc:
            if not _ChangeServiceConfigW(
                svc, SERVICE_NO_CHANGE, start_type, SERVICE_NO_CHANGE,
                None, None, None, None, None, None, None,
            ):
                raise _fail("ChangeServiceConfig", name)
