"""Crash dump analysis (milestone 1.7b, docs/phase-1-crash-diagnostics-addendum.md, "analyze_crash_dump").

``analyze_crash_dump`` needs ``diagnostics:crash`` and ``logs:read``, and host policy
``diagnostics.crash.dump_analysis`` (plus ``allow_full_memory_dumps`` for anything but a small dump).
It runs a debugger locally on a dump and returns structured findings; it never returns or uploads the
dump or anything read from its memory.

- **Selection.** A dump is named by the id ``list_system_crashes`` gave; the agent maps it back to a
  file it listed itself. The file is opened once, without following links; the handle is checked to be
  that regular file (same device, file id, size and time; no reparse point, no second hard link).
- **Type from the header.** A Windows kernel dump's ``DumpType`` decides small (triage) versus full
  (kernel, complete, active); a user-mode minidump (``MDMP``) is refused. A Linux kdump (ELF or
  makedumpfile) is always full. Names and folders are not trusted for this.
- **A verified copy.** The dump is copied from the checked handle into an agent-private folder and the
  copy's SHA-256 checked against what was read; the debugger gets only the copy, and the folder is
  deleted afterwards.
- **The debugger.** ``cdb.exe`` (Debugging Tools for Windows) or ``crash`` (Linux) from a fixed install
  path, never ``PATH``, after a version self-check; with a fixed argument list and fixed commands (no
  caller text), a clean environment (no inherited symbol path, extension path or home), a private
  working folder (no ``ntsd.ini`` / ``.crashrc``), a deadline that ends the whole tree, real CPU and
  memory limits (:class:`.proctree.Limits`), and one analysis at a time.
- **Local symbols only** (the owner's decision for 1.7b): symbols come from local folders in
  ``symbol_sources`` (or none); network symbol loading is turned off in the debugger and no symbol
  server is ever configured. On Linux the ``vmlinux`` must match the kernel that crashed, read from the
  vmcore; without it the result is ``insufficient_evidence`` and no debugger runs.
- **Findings.** Only values the parser matches: bug-check code and parameters or panic reason, the
  faulting module, ``module!function+offset`` frames. Never strings, buffers, registers or free text.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any

from .audit import AuditError, bounded_target, current_call, mark_started
from .crash import BUGCHECK_NAMES, CrashDenied, CrashError, clean, findings, listed_dumps
from .policy import ComputerPolicy
from .proctree import Limits, ProcessTree

IS_WINDOWS = os.name == "nt"

DEADLINE_SECONDS = 300.0
CPU_SECONDS = 240
MEMORY_BYTES = 4 * 1024 ** 3
MAX_SMALL_DUMP = 64 * 1024 ** 2
MAX_FULL_DUMP = 8 * 1024 ** 3
MAX_OUTPUT = 4 * 1024 ** 2
MAX_FRAMES = 32
_CHUNK = 1024 * 1024
_LOCK = threading.Lock()

_PROGRAM_FILES = (os.environ.get("ProgramFiles(x86)") or r"C:\Program Files (x86)", os.environ.get("ProgramFiles") or r"C:\Program Files")
CDB_CANDIDATES: tuple[str, ...] = tuple(
    str(Path(root) / "Windows Kits" / "10" / "Debuggers" / "x64" / "cdb.exe") for root in _PROGRAM_FILES
)
CRASH_CANDIDATES: tuple[str, ...] = ("/usr/bin/crash", "/bin/crash")
VMLINUX_PATTERNS: tuple[str, ...] = ("/usr/lib/debug/boot/vmlinux-{release}", "/usr/lib/debug/lib/modules/{release}/vmlinux")
CDB_COMMANDS = ".netsyms 0; .symopt+ 0x100; !analyze -v; q"  # no network symbols; no deferred loads beyond the path
CRASH_COMMANDS = b"sys\nbt\nquit\n"

# Windows DUMP_HEADER DumpType values.
_SMALL_TYPES = {4}  # triage (small memory dump)
_FULL_TYPES = {1, 2, 5, 6, 7}  # full, kernel (summary), bitmap full, bitmap kernel, automatic/active


# ------------------------------------------------------------------ dump type and file access


def dump_kind(header: bytes) -> str:
    """``small``, ``full`` or ``user_mode`` from a dump's header; anything else is refused."""
    if header[:4] == b"MDMP":
        return "user_mode"
    if header[:8] in (b"PAGEDU64", b"PAGEDUMP"):
        offset = 0xF98 if header[:8] == b"PAGEDU64" else 0xF88
        if len(header) < offset + 4:
            raise CrashDenied("The dump header is incomplete.")
        kind = int.from_bytes(header[offset:offset + 4], "little")
        if kind in _SMALL_TYPES:
            return "small"
        if kind in _FULL_TYPES:
            return "full"
        raise CrashDenied(f"Unsupported Windows dump type {kind}.")
    if header[:4] == b"\x7fELF" or header[:8] == b"KDUMP   " or header[:12] == b"makedumpfile":
        return "full"
    raise CrashDenied("The file is not a supported crash dump.")


def _open_checked(path: Path) -> tuple[int, os.stat_result]:
    """Open ``path`` once, without following links, and check the handle is that regular file."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        before = os.lstat(path)
        if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
            raise CrashDenied("The dump is a link or not a regular file; it was not used.")
        fd = os.open(path, flags)
    except CrashDenied:
        raise
    except PermissionError:
        raise CrashError("Denied by the operating system: this account cannot read the dump. The agent does not elevate.") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # swapped for a link after the check
            raise CrashDenied("The dump is a link; it was not used.") from None
        raise CrashError(f"The dump could not be opened: {exc.strerror or exc}.") from None
    try:
        after = os.fstat(fd)
        same = (stat.S_ISREG(before.st_mode) and stat.S_ISREG(after.st_mode)
                and (before.st_dev, before.st_ino, before.st_size) == (after.st_dev, after.st_ino, after.st_size))
        reparse = getattr(before, "st_file_attributes", 0) & 0x400  # FILE_ATTRIBUTE_REPARSE_POINT
        if not same or reparse or stat.S_ISLNK(before.st_mode) or after.st_nlink != 1:
            raise CrashDenied("The dump is a link, or changed while it was being opened; it was not used.")
        return fd, after
    except BaseException:
        os.close(fd)
        raise


def stage(fd: int, folder: Path, size: int) -> tuple[Path, str]:
    """Copy the checked handle's file into ``folder`` and verify the copy; returns (copy, sha256)."""
    copy = folder / "dump.bin"
    digest = hashlib.sha256()
    copied = 0
    with os.fdopen(os.dup(fd), "rb", closefd=True) as source, open(copy, "xb") as target:
        source.seek(0)
        while chunk := source.read(_CHUNK):
            digest.update(chunk)
            target.write(chunk)
            copied += len(chunk)
            if copied > size:
                raise CrashDenied("The dump grew while it was being copied; it was not used.")
    if copied != size or os.fstat(fd).st_size != size:
        raise CrashDenied("The dump changed while it was being copied; it was not used.")
    check = hashlib.sha256()
    with open(copy, "rb") as fh:
        while chunk := fh.read(_CHUNK):
            check.update(chunk)
    if check.hexdigest() != digest.hexdigest():
        raise CrashError("The staged copy of the dump does not match what was read.")
    return copy, digest.hexdigest()


# ------------------------------------------------------------------ the debuggers


def _fixed(candidates: tuple[str, ...]) -> str | None:
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


_SELF_CHECK: dict[str, bool] = {}


def debugger(policy: ComputerPolicy) -> str | None:
    """The debugger at its fixed path, if it is there and passes a version self-check."""
    exe = _fixed(CDB_CANDIDATES if policy.windows else CRASH_CANDIDATES)
    if exe is None:
        return None
    if exe not in _SELF_CHECK:
        args = [exe, "-version"] if policy.windows else [exe, "--version"]
        try:
            code, out = _run(args, None, Path(tempfile.gettempdir()), _env(policy, Path(tempfile.gettempdir())), 20)
            _SELF_CHECK[exe] = code == 0 and bool(re.search(rb"(cdb version|crash \d)", out, re.IGNORECASE))
        except (OSError, CrashError):
            _SELF_CHECK[exe] = False
    return exe if _SELF_CHECK[exe] else None


def supported(policy: ComputerPolicy) -> bool:
    """Whether analyze_crash_dump can be offered: the platform matches and the debugger is usable."""
    if policy.windows != IS_WINDOWS:
        return False
    return debugger(policy) is not None


def local_symbol_path(policy: ComputerPolicy) -> str:
    """Only local folders from ``symbol_sources``; never a symbol server."""
    folders = [s for s in policy.crash.symbol_sources if os.path.isabs(s) and "://" not in s]
    return ";".join(folders)


def _env(policy: ComputerPolicy, home: Path) -> dict[str, str]:
    """A clean environment: no inherited symbol paths, extension paths, home or debugger settings."""
    if policy.windows:
        root = os.environ.get("SystemRoot") or r"C:\Windows"
        return {"SystemRoot": root, "TEMP": str(home), "TMP": str(home), "PATH": str(Path(root) / "System32")}
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "LC_ALL": "C", "LANG": "C", "TMPDIR": str(home)}


def _run(argv: list[str], stdin: bytes | None, cwd: Path, env: dict[str, str], seconds: float) -> tuple[int, bytes]:
    tree = ProcessTree(argv, cwd=str(cwd), env=env, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, limits=Limits(CPU_SECONDS, MEMORY_BYTES))
    try:
        try:
            out, _ = tree.proc.communicate(input=stdin, timeout=seconds)
        except subprocess.TimeoutExpired:
            tree.kill()
            tree.proc.communicate()
            raise TimeoutError from None
    finally:
        tree.release()
    return tree.proc.returncode, out[:MAX_OUTPUT]


def kernel_release(copy: Path) -> str | None:
    """The crashed kernel's release, from the vmcore's VMCOREINFO (never the running kernel)."""
    with open(copy, "rb") as fh:
        data = fh.read(64 * 1024 * 1024)
    match = re.search(rb"OSRELEASE=([0-9A-Za-z._+-]{1,64})\n", data)
    return match.group(1).decode("ascii") if match else None


# ------------------------------------------------------------------ parsing


_CDB_FRAME = re.compile(r"\b([A-Za-z0-9_.]{1,64})!([A-Za-z0-9_:<>~$@?]{1,128})\+(0x[0-9a-fA-F]{1,16})\b")
_CRASH_FRAME = re.compile(r"#\d+ \[[0-9a-f]+\] ([A-Za-z0-9_.]{1,128}) at [0-9a-f]+(?: \[([A-Za-z0-9_]{1,64})\])?")


def parse_cdb(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    code = re.search(r"^BUGCHECK_CODE:\s+([0-9a-fA-F]{1,8})\s*$", text, re.MULTILINE)
    if code:
        value = int(code.group(1), 16)
        out["code"] = {"value": f"0x{value:08X}", "name": BUGCHECK_NAMES.get(value)}
    params = [re.search(rf"^BUGCHECK_P{i}:\s+([0-9a-fA-F`]{{1,20}})\s*$", text, re.MULTILINE) for i in range(1, 5)]
    if all(params):
        out["parameters"] = ["0x" + p.group(1).replace("`", "").lower().lstrip("0").rjust(1, "0") for p in params]  # type: ignore[union-attr]
    module: dict[str, Any] = {}
    for key, field in (("MODULE_NAME", "name"), ("IMAGE_NAME", "image"), ("IMAGE_VERSION", "version")):
        match = re.search(rf"^{key}:\s+([A-Za-z0-9_.\-]{{1,128}})\s*$", text, re.MULTILINE)
        if match:
            module[field] = clean(match.group(1))
    out["module"] = module or None
    stack: list[str] = []
    section = re.search(r"^STACK_TEXT:\s*$(.*?)^\s*$", text, re.MULTILINE | re.DOTALL)
    for line in (section.group(1) if section else "").splitlines():
        frame = _CDB_FRAME.search(line)
        if frame and len(stack) < MAX_FRAMES:
            stack.append(f"{frame.group(1)}!{frame.group(2)}+{frame.group(3).lower()}")
    out["stack"] = stack
    return out


def parse_crash(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    panic = re.search(r'^\s*PANIC:\s+"(.{1,200})"\s*$', text, re.MULTILINE)
    if panic:
        out["code"] = {"value": None, "name": clean(panic.group(1).strip())}
    stack = []
    for match in _CRASH_FRAME.finditer(text):
        if len(stack) >= MAX_FRAMES:
            break
        stack.append(f"{match.group(2) or 'kernel'}!{match.group(1)}")
    out["stack"] = stack
    culprit = next((f.split("!")[0] for f in stack if not f.startswith("kernel!")), None)
    out["module"] = {"name": culprit} if culprit else None
    return out


# ------------------------------------------------------------------ the tool


def _audit(event: str, **fields: Any) -> None:
    call = current_call()
    if call is not None:
        try:
            call.emit(event, **fields)
        except AuditError:
            pass


def analyze_crash_dump(policy: ComputerPolicy, id: str) -> dict[str, Any]:
    settings = policy.crash
    if not (settings.enabled and settings.dump_analysis):
        raise CrashDenied("Dump analysis is not enabled on this computer (diagnostics.crash.dump_analysis).")
    if not isinstance(id, str) or not re.match(r"^d-[0-9a-f]{24}$", id):
        raise CrashDenied("id must be a dump id from list_system_crashes.")
    exe = debugger(policy)
    if exe is None:
        raise CrashError("No usable debugger is installed at its fixed location; dump analysis is not available.")
    found = next(((entry, path) for entry, path in listed_dumps(policy) if entry["id"] == id), None)
    if found is None:
        raise CrashDenied("No dump with that id; list_system_crashes gives the current ids.")
    entry, path = found
    if not _LOCK.acquire(blocking=False):
        raise CrashError("Another dump analysis is running on this computer; try again when it has finished.")
    folder = Path(tempfile.mkdtemp(prefix="cb-dump-"))
    try:
        os.chmod(folder, 0o700)
        fd, st = _open_checked(path)
        try:
            header = os.pread(fd, 0x1000, 0) if hasattr(os, "pread") else _read_header(fd)
            kind = dump_kind(header)
            if kind == "user_mode":
                raise CrashDenied("That is an application dump; only system crash dumps are analyzed.")
            if kind == "full" and not settings.allow_full_memory_dumps:
                raise CrashDenied("That is a full memory dump; analyzing it needs diagnostics.crash.allow_full_memory_dumps.")
            if st.st_size > (MAX_FULL_DUMP if kind == "full" else MAX_SMALL_DUMP):
                raise CrashDenied("The dump is larger than ContextBridge analyzes.")
            mark_started(target=bounded_target(id), dump_type=kind, size=st.st_size, full=kind == "full")
            copy, _ = stage(fd, folder, st.st_size)
        finally:
            os.close(fd)
        result = _analyze(policy, exe, copy, folder)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        _LOCK.release()
    details: dict[str, Any] = {
        "crash": {"id": id, "time": entry["time"], "type": "bugcheck" if policy.windows else "panic"},
        "dump": {"location": entry["location"], "type": kind, "size": st.st_size},
        **result,
    }
    if result.get("outcome") == "completed":
        details["findings"] = findings(details)
    _audit("dump_analysis", dump=id, dump_type=kind, size=st.st_size, full=kind == "full",
           outcome=result.get("outcome"), code=(result.get("code") or {}).get("value") or (result.get("code") or {}).get("name"))
    return details


def _read_header(fd: int) -> bytes:  # pragma: no cover - Windows has no os.pread
    os.lseek(fd, 0, os.SEEK_SET)
    return os.read(fd, 0x1000)


def _analyze(policy: ComputerPolicy, exe: str, copy: Path, folder: Path) -> dict[str, Any]:
    seconds = min(DEADLINE_SECONDS, policy.max_timeout_seconds)
    env = _env(policy, folder)
    if policy.windows:
        argv = [exe, "-z", str(copy), "-y", local_symbol_path(policy), "-c", CDB_COMMANDS]
        stdin = None
    else:
        release = kernel_release(copy)
        vmlinux = next((p for p in (pat.format(release=release) for pat in VMLINUX_PATTERNS) if release and os.path.isfile(p)), None)
        if vmlinux is None:  # never analyzed with symbols of another kernel
            return {"outcome": "completed", "code": None, "module": None, "stack": [],
                    "symbols": f"missing for the kernel that crashed ({clean(release or 'unknown', 64)})"}
        argv = [exe, "-s", "--no_crashrc", vmlinux, str(copy)]
        stdin = CRASH_COMMANDS
    try:
        code, out = _run(argv, stdin, folder, env, seconds)
    except TimeoutError:
        return {"outcome": "cancelled", "note": "The analysis did not finish before the deadline; the debugger was ended."}
    text = out.decode("utf-8", "replace")
    parsed = parse_cdb(text) if policy.windows else parse_crash(text)
    if code != 0 and not parsed.get("code") and not parsed.get("stack"):
        return {"outcome": "failed", "note": "The debugger could not analyze the dump."}
    return {"outcome": "completed", **parsed}
