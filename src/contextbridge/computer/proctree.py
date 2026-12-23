"""Start a child process so that it and everything it starts can be killed together.

POSIX: the child leads a new session (process group); killing sends SIGKILL to
the group and to any descendants psutil can still see. When the child has exited,
releasing the tree kills the group too, so background programs it started that
stayed in the group do not outlive it. A program that left the group (``setsid``,
a daemon that detaches into a session of its own) is out of reach on POSIX.

Windows: the child starts suspended, is placed in a Job Object, and only then
resumed, so it cannot start anything outside the job. Killing terminates the
job. The job is created with KILL_ON_JOB_CLOSE, so when the tree is released (or
the agent itself dies, even by TerminateProcess) nothing it started survives.
Child processes also get no console window.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from typing import IO, Any

import psutil

IS_WINDOWS = os.name == "nt"

if IS_WINDOWS:  # pragma: no cover - exercised on Windows CI
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll")

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _BasicAccounting(ctypes.Structure):
        _fields_ = [
            ("TotalUserTime", ctypes.c_int64),
            ("TotalKernelTime", ctypes.c_int64),
            ("ThisPeriodTotalUserTime", ctypes.c_int64),
            ("ThisPeriodTotalKernelTime", ctypes.c_int64),
            ("TotalPageFaultCount", wintypes.DWORD),
            ("TotalProcesses", wintypes.DWORD),
            ("ActiveProcesses", wintypes.DWORD),
            ("TotalTerminatedProcesses", wintypes.DWORD),
        ]

    class _ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimits),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p
    ]
    _kernel32.QueryInformationJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _kernel32.IsProcessInJob.restype = wintypes.BOOL
    _kernel32.WaitForMultipleObjects.argtypes = [
        wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD
    ]
    _kernel32.WaitForMultipleObjects.restype = wintypes.DWORD
    _ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    _ntdll.NtResumeProcess.restype = ctypes.c_long

    _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION = 1
    _JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _JOB_OBJECT_LIMIT_JOB_TIME = 0x00000004
    _JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NEW_PROCESS_GROUP = 0x00000200
    _CREATE_NO_WINDOW = 0x08000000
    _SYNCHRONIZE = 0x00100000
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000
    _ERROR_MORE_DATA = 234
    _MAXIMUM_WAIT_OBJECTS = 64

    def _win_error(what: str) -> OSError:
        code = ctypes.get_last_error()
        return OSError(code, f"{what} failed: {ctypes.FormatError(code).strip()}")

    def _create_job(resources: Limits | None = None) -> int:
        job = _kernel32.CreateJobObjectW(None, None)
        if not job:
            raise _win_error("CreateJobObject")
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if resources is not None:
            limits.BasicLimitInformation.LimitFlags |= _JOB_OBJECT_LIMIT_JOB_TIME | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
            limits.BasicLimitInformation.PerJobUserTimeLimit = int(resources.cpu_seconds * 10_000_000)  # 100 ns units
            limits.ProcessMemoryLimit = int(resources.memory_bytes)
        if not _kernel32.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            error = _win_error("SetInformationJobObject")
            _kernel32.CloseHandle(job)
            raise error
        return job

    def _active_processes(job: int) -> int | None:
        info = _BasicAccounting()
        if not _kernel32.QueryInformationJobObject(
            job, _JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION, ctypes.byref(info), ctypes.sizeof(info), None
        ):
            return None
        return int(info.ActiveProcesses)

    def _job_pids(job: int) -> list[int] | None:
        """The ids of the processes in the job, or None if the job cannot be queried."""
        capacity = 64
        while True:

            class _PidList(ctypes.Structure):
                _fields_ = [
                    ("NumberOfAssignedProcesses", wintypes.DWORD),
                    ("NumberOfProcessIdsInList", wintypes.DWORD),
                    ("ProcessIdList", ctypes.c_size_t * capacity),
                ]

            info = _PidList()
            if _kernel32.QueryInformationJobObject(
                job, _JOB_OBJECT_BASIC_PROCESS_ID_LIST, ctypes.byref(info), ctypes.sizeof(info), None
            ):
                return [int(pid) for pid in info.ProcessIdList[: info.NumberOfProcessIdsInList]]
            if ctypes.get_last_error() != _ERROR_MORE_DATA or capacity >= 1 << 16:
                return None
            capacity = max(capacity * 4, int(info.NumberOfAssignedProcesses) + 16)

    def _open_job_processes(job: int) -> list[int]:
        """Waitable handles to the processes in the job; the caller closes them.

        A process that is already gone cannot be opened and is skipped, as is a number that
        was given to a process outside the job after the list was read."""
        handles: list[int] = []
        for pid in _job_pids(job) or []:
            handle = _kernel32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                continue
            in_job = wintypes.BOOL(False)
            if _kernel32.IsProcessInJob(handle, job, ctypes.byref(in_job)) and in_job.value:
                handles.append(handle)
            else:
                _kernel32.CloseHandle(handle)
        return handles

    def _wait_for_handles(handles: list[int], deadline: float) -> bool:
        """Wait until every process has exited or the deadline passes; True if all have exited."""
        for start in range(0, len(handles), _MAXIMUM_WAIT_OBJECTS):
            chunk = handles[start : start + _MAXIMUM_WAIT_OBJECTS]
            array = (wintypes.HANDLE * len(chunk))(*chunk)
            millis = max(0, int((deadline - time.monotonic()) * 1000))
            if _kernel32.WaitForMultipleObjects(len(chunk), array, True, millis) >= len(chunk):
                return False  # WAIT_TIMEOUT or WAIT_FAILED
        return True


class Limits:
    """CPU-time and memory limits for a process tree: RLIMIT_CPU / RLIMIT_AS on POSIX, Job Object
    job-time and per-process memory limits on Windows. A tree that cannot be limited is not started."""

    def __init__(self, cpu_seconds: int, memory_bytes: int) -> None:
        self.cpu_seconds = int(cpu_seconds)
        self.memory_bytes = int(memory_bytes)

    def apply_posix(self) -> None:  # runs in the child, before exec
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (self.cpu_seconds, self.cpu_seconds))
        resource.setrlimit(resource.RLIMIT_AS, (self.memory_bytes, self.memory_bytes))


# How long release() waits on Windows for a terminated job's processes to be gone.
_JOB_EXIT_SECONDS = 5.0


class ProcessTree:
    """A child process plus everything it starts."""

    def __init__(
        self,
        argv: list[str] | str,
        *,
        cwd: Any,
        env: dict[str, str],
        stdin: int | IO[Any] | None,
        stdout: int | IO[Any] | None,
        stderr: int | IO[Any] | None,
        limits: Limits | None = None,
        require_containment: bool = False,
    ) -> None:
        self._job: int | None = None
        # Windows: handles to the job's processes, opened before the job was terminated.
        self._exiting: list[int] = []
        self._exiting_lock = threading.Lock()  # a session is killed on one thread and released on another
        self._group_ended = False
        self.contained = True
        must_contain = limits is not None or require_containment
        common = {"cwd": cwd, "env": env, "stdin": stdin, "stdout": stdout, "stderr": stderr}
        if not IS_WINDOWS:
            preexec = limits.apply_posix if limits is not None else None
            self.proc = subprocess.Popen(argv, start_new_session=True, preexec_fn=preexec, **common)  # noqa: PLW1509
            return
        flags = _CREATE_NEW_PROCESS_GROUP | _CREATE_NO_WINDOW  # pragma: no cover - Windows
        try:  # pragma: no cover - Windows
            job = _create_job(limits)
        except OSError as exc:
            if must_contain:
                raise OSError(f"the process could not be contained, so it was not started: {exc}") from exc
            # No job object (e.g. a restricted parent job): fall back to psutil tree kills.
            print(f"[computer] process containment unavailable: {exc}", file=sys.stderr, flush=True)
            self.contained = False
            self.proc = subprocess.Popen(argv, creationflags=flags, **common)
            return
        self.proc = subprocess.Popen(argv, creationflags=flags | _CREATE_SUSPENDED, **common)  # pragma: no cover
        handle = int(self.proc._handle)  # type: ignore[attr-defined]  # pragma: no cover
        try:  # pragma: no cover - Windows
            if not _kernel32.AssignProcessToJobObject(job, handle):
                raise _win_error("AssignProcessToJobObject")
            self._job = job
        except OSError as exc:
            _kernel32.CloseHandle(job)
            if must_contain:
                self.proc.kill()
                raise OSError(f"the process could not be contained, so it was not started: {exc}") from exc
            print(f"[computer] process containment unavailable: {exc}", file=sys.stderr, flush=True)
            self.contained = False
        status = _ntdll.NtResumeProcess(handle)  # pragma: no cover - Windows
        if status != 0:  # pragma: no cover - Windows
            self.proc.kill()
            self.release()
            raise OSError(f"could not resume the new process (NTSTATUS {status & 0xFFFFFFFF:#x})")

    @property
    def pid(self) -> int:
        return self.proc.pid

    def kill(self) -> None:
        """Kill the process and every descendant."""
        self._terminate_job()
        try:
            children = psutil.Process(self.proc.pid).children(recursive=True)
        except psutil.Error:
            children = []
        if not IS_WINDOWS:
            # The session leader can exit before its background children do.
            # Its process group remains live until every member exits, so
            # kill the group even if the leader has already terminated.
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for child in children:
            try:
                child.kill()
            except psutil.Error:
                pass
        try:
            self.proc.kill()
        except OSError:
            pass

    def release(self) -> None:
        """The command is done: end anything it left running, and drop the containment handle.

        Windows: closing the job ends everything in it. POSIX: once the process has exited,
        its process group is killed, once. Called while the process still runs, it only
        drops the handle; the caller kills the tree first when it means to end it.
        """
        self._end_job()
        if IS_WINDOWS or self._group_ended or self.proc.poll() is None:
            return
        self._group_ended = True
        try:
            # The group outlives its leader while members remain, and POSIX never reuses a
            # number still in use as a group ID. Callers release right after the exit, so
            # a number an empty group has freed has had no time to be given out again.
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def _terminate_job(self) -> None:
        """Windows: start ending everything in the job, keeping handles for _end_job to wait on.

        The handles are opened first because a process leaves the job's process list, and its
        ActiveProcesses count, before it has finished exiting: afterwards it can no longer be found.
        """
        with self._exiting_lock:
            job = self._job
            if job is not None:  # pragma: no cover - Windows
                self._exiting += _open_job_processes(job)
                _kernel32.TerminateJobObject(job, 1)

    def _end_job(self) -> None:
        """Windows: end everything in the job and wait until it has actually exited, then close it.

        Closing a kill-on-close job, like TerminateJobObject, only starts the termination: a
        process can still be running for a moment after the call returns. Callers release a
        tree to promise that nothing the command started is left, so wait for that to be true:
        for every process handle to be signalled, and for the job to count no active process.
        The count alone vouches only for a process that could not be listed or opened, such as
        one started in the instant between opening the handles and terminating the job.
        """
        self._terminate_job()
        job = self._job
        if job is not None:  # pragma: no cover - Windows
            deadline = time.monotonic() + _JOB_EXIT_SECONDS
            while True:
                with self._exiting_lock:
                    self._exiting += _open_job_processes(job)
                    handles, self._exiting = self._exiting, []
                exited = _wait_for_handles(handles, deadline)
                for handle in handles:
                    _kernel32.CloseHandle(handle)
                # None means the query failed, which says nothing about the job: ask again.
                if exited and _active_processes(job) == 0:
                    break
                if time.monotonic() >= deadline:
                    print(
                        f"[computer] could not confirm within {_JOB_EXIT_SECONDS:g} s that everything "
                        f"started by process {self.proc.pid} has exited",
                        file=sys.stderr,
                        flush=True,
                    )
                    break
                time.sleep(0.01)
        self._close_job()

    def _close_job(self) -> None:
        with self._exiting_lock:
            job, self._job = self._job, None
            handles, self._exiting = self._exiting, []
        for handle in handles:  # pragma: no cover - Windows
            _kernel32.CloseHandle(handle)
        if job is not None:  # pragma: no cover - Windows
            _kernel32.CloseHandle(job)

    def __del__(self) -> None:
        # Only the handles: killing a group here, at some later collection, could reach a
        # group that has since been given the same number.
        try:
            self._close_job()
        except Exception:  # interpreter shutdown; the OS closes the handle with the process
            pass
