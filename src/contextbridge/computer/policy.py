"""Local policy for the computer route — default-deny, enforced on the machine itself.

The policy decides which paths may be read or written, whether and how commands
may run, and whether processes may be signalled. The gateway only exposes tools
the policy enables, and every tool re-checks the policy before acting.
"""

from __future__ import annotations

import fnmatch
import os
import re
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from . import markers
from .oscompat import (
    IS_WINDOWS,
    SHELL_PRESETS,
    WINDOWS_EXECUTABLE_EXTENSIONS,
    has_path_part,
    is_shell_operator,
    program_name,
    resolve_program,
    shell_invocation,
    split_command,
    windows_path_problem,
)

COMMAND_MODES = ("disabled", "allowlist", "unrestricted")
DRIVE_MODES = ("off", "read", "write")
DELETE_MODES = ("trash", "permanent", "disabled")
# Deleted items move here, inside the writable root that held them. No file tool may
# read, list, write, or delete anything under it, so a client cannot purge the trash.
TRASH_DIRNAME = ".contextbridge-trash"

DEFAULT_DENY: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".password-store",
    ".netrc",
    ".pgpass",
    ".git-credentials",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "id_rsa*",
    "id_ecdsa*",
    "id_ed25519*",
    # Registry tokens, Firefox's password keys and cookies, PowerShell history, and
    # ContextBridge device keys, including other agents' on the same machine.
    ".npmrc",
    ".pypirc",
    "key3.db",
    "key4.db",
    "cookies.sqlite",
    "ConsoleHost_history.txt",
    "*identity.json",
)

# Added on Windows: registry hives, DPAPI keys and credential stores, browser
# secrets, PuTTY keys, cloud CLI credentials.
WINDOWS_DEFAULT_DENY: tuple[str, ...] = (
    "NTUSER.DAT*",
    "UsrClass.dat*",
    "Credentials",
    "Protect",
    "Vault",
    "Login Data",
    "Cookies",
    "Local State",
    "*.ppk",
    ".azure",
)

DEFAULT_ENV_STRIP: tuple[str, ...] = (
    "*TOKEN*",
    "*SECRET*",
    "*PASSWORD*",
    "*PASSWD*",
    "*API_KEY*",
    "*ACCESS_KEY*",
    "*PRIVATE_KEY*",
    "*CREDENTIAL*",
)

# Programs that print the environment of other processes ("ps e", "ps -E"). Child
# processes start without credentials, but every other process this user runs still
# has its own, so allowlisting one of these hands them out.
ENVIRONMENT_READERS: frozenset[str] = frozenset({"ps"})

# Allowlist mode limits which programs start, not what they do. Allowlisting one of these
# reaches past that, so the servers warn at startup. Names compare as program_name() gives
# them (on Windows without case or .exe).
PROGRAM_RUNNERS: frozenset[str] = frozenset({
    # shells
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "cmd", "powershell", "pwsh",
    # interpreters, each of which runs any code given to it (named here only to warn about;
    # ContextBridge itself never starts them)
    *"python python3 py node deno bun perl ruby php lua osascript".split(),
    # programs that start a program named in their arguments or settings
    "env", "xargs", "nohup", "timeout", "nice", "watch", "find", "awk", "gawk", "git", "make", "ssh",
})
# Coding agents: whoever writes their command line picks the tools and permission mode.
# Each maps to the command line its warning shows as an example.
CODING_AGENTS: dict[str, str] = {
    "claude": "claude --dangerously-skip-permissions",
    "codex": "codex --dangerously-bypass-approvals-and-sandbox",
}
OTHER_USER_RUNNERS: frozenset[str] = frozenset({"sudo", "su", "doas", "pkexec", "runas", "gsudo"})
MACHINE_CHANGERS: frozenset[str] = frozenset({
    # disks and filesystems
    "dd", "fdisk", "sfdisk", "parted", "wipefs", "mount", "umount", "diskpart", "format",
    # power and services
    "shutdown", "reboot", "halt", "poweroff", "systemctl", "sc",
    # users and passwords
    "useradd", "userdel", "usermod", "passwd", "chpasswd", "net",
    # firewall, boot, registry, kernel modules and scheduled tasks
    "iptables", "nft", "ufw", "netsh", "bcdedit", "reg", "modprobe", "insmod", "crontab", "schtasks",
})
_MACHINE_CHANGER_PREFIXES = ("mkfs",)  # mkfs, mkfs.ext4, mkfs.vfat, ...

# Route credentials are never passed to child processes, whatever env_strip says.
# MCP_AUTH_TOKEN belonged to the retired knowledge route; a host that still sets it
# keeps it out of commands too.
ALWAYS_STRIPPED_ENV: frozenset[str] = frozenset(
    {
        "MCP_AUTH_TOKEN", "CONTEXTBRIDGE_FS_AUTH_TOKEN", "CONTEXTBRIDGE_COMPUTER_TOKEN",
        "CONTEXTBRIDGE_GOOGLE_CLIENT_SECRET",
    }
)

_UNQUOTED_OPERATORS = frozenset("|&<>")

# A junction's reparse tag. stat.IO_REPARSE_TAG_MOUNT_POINT exists only on Windows builds.
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003


class PolicyError(ValueError):
    """Raised when a policy configuration is invalid."""


class PolicyViolation(PermissionError):
    """Raised when a request falls outside the configured policy."""


def _real(path: str | Path) -> Path:
    return Path(os.path.realpath(Path(path).expanduser()))


def _is_plain_entry(path: Path) -> bool:
    """True when ``path`` exists and is neither a symlink nor a Windows junction."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    if stat.S_ISLNK(st.st_mode):
        return False
    # os.path.islink misses junctions; lstat reports them by reparse tag.
    return getattr(st, "st_reparse_tag", 0) != _IO_REPARSE_TAG_MOUNT_POINT


def _fold(path: Path) -> str:
    """``path`` for comparison with a hidden or protected path, ignoring letter case.

    A case-insensitive filesystem (macOS by default, vfat, NTFS mounts) opens the same file
    under any spelling, and realpath keeps the spelling it was given.
    """
    return str(path).casefold()


def _listed(path: Path, paths: frozenset[Path]) -> bool:
    folded = _fold(path)
    return any(_fold(p) == folded for p in paths)


def _within(path: Path, roots: tuple[Path, ...]) -> Path | None:
    for root in roots:
        if path == root or path.is_relative_to(root):
            return root
    return None


_POSIX_OPERATORS = frozenset("();<>|&")


def _posix_unquoted_operator(command: str) -> bool:
    """POSIX: a shell operator character outside quotes, with or without spaces around it (a|b, a;b).

    Follows shell quoting: nothing is special inside single quotes, a backslash escapes the next
    character outside them, and a double-quoted part ends only at an unescaped double quote.
    """
    quote: str | None = None
    i = 0
    while i < len(command):
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
        elif quote == '"':
            if ch == "\\":
                i += 1
            elif ch == '"':
                quote = None
        elif ch == "\\":
            i += 1
        elif ch in "'\"":
            quote = ch
        elif ch in _POSIX_OPERATORS:
            return True
        i += 1
    return False


def _windows_unquoted_operator(command: str) -> bool:
    """Windows: | & < > outside double quotes, or a bare unquoted token of operator characters (; ( ) ^)."""
    if _has_unquoted_operator(command):
        return True
    tokens = re.findall(r'(?:[^\s"]|"[^"]*"?)+', command)
    return any(is_shell_operator(token) for token in tokens if '"' not in token)


def _has_unquoted_operator(command: str) -> bool:
    """Windows: a pipe, redirect, or & outside double quotes."""
    in_quotes = False
    backslashes = 0
    for ch in command:
        if ch == '"' and backslashes % 2 == 0:
            in_quotes = not in_quotes
        elif not in_quotes and ch in _UNQUOTED_OPERATORS:
            return True
        backslashes = backslashes + 1 if ch == "\\" else 0
    return False


# ------------------------------------------------------------------- services

# Services ContextBridge never stops, restarts, disables or reconfigures (docs/phase-1-system-admin-design.md,
# "Services"). Host policy can add to this list (admin.services.protected_additional), never remove from it.
# Any service whose name starts with PROTECTED_SERVICE_PREFIX (ContextBridge's own agent and gateway, on
# either platform, whatever the installer named them) is protected too.
BUILTIN_PROTECTED_SERVICES: tuple[str, ...] = (
    # Remote access
    "tailscaled", "Tailscale", "sshd", "ssh", "TermService",
    # Logging and audit, so activity cannot be hidden
    "EventLog", "systemd-journald", "auditd", "rsyslog",
    # Security
    "WinDefend", "mpssvc", "SamSs", "polkit",
    # Services the OS cannot run without
    "RpcSs", "LSM", "dbus", "systemd-logind",
)
PROTECTED_SERVICE_PREFIX = "contextbridge"
_LINUX_SERVICE_SUFFIX = ".service"
_OTHER_UNIT_TYPES = frozenset(
    {"target", "socket", "timer", "mount", "automount", "swap", "path", "slice", "scope", "device"}
)
_LINUX_UNIT = re.compile(r"^[A-Za-z0-9:_.\\-]{1,256}$")
_WINDOWS_SERVICE = re.compile(r"^[^\x00-\x1f/\\\\]{1,256}$")


def service_key(name: str, *, windows: bool) -> str:
    """The form a service name is compared in: case-folded, and on Linux with its ``.service`` suffix.

    Raises :class:`PolicyViolation` for a name that is not a controllable service name on the platform:
    on Linux anything but a plain ``.service`` unit (targets, sockets, timers, ``@`` templates, paths,
    names starting with ``-``).
    """
    if not isinstance(name, str):
        raise PolicyViolation("A service name is required.")
    name = name.strip()
    if windows:
        if not _WINDOWS_SERVICE.match(name):
            raise PolicyViolation(f"{name!r} is not a valid service name.")
        return name.casefold()
    if not _LINUX_UNIT.match(name) or name.startswith("-") or "@" in name:
        raise PolicyViolation(
            f"{name!r} is not a controllable unit: only plain .service units are (no @ templates)."
        )
    if name.rpartition(".")[2].casefold() in _OTHER_UNIT_TYPES:
        raise PolicyViolation(f"{name!r} is not a .service unit; only services can be inspected or controlled.")
    key = name.casefold()
    return key if key.endswith(_LINUX_SERVICE_SUFFIX) else key + _LINUX_SERVICE_SUFFIX


def _protected_keys(names: tuple[str, ...], windows: bool) -> frozenset[str]:
    keys = set()
    for n in names:
        try:
            keys.add(service_key(n, windows=windows))
        except PolicyViolation:
            keys.add(n.strip().casefold())
    return frozenset(keys)


@dataclass(frozen=True)
class ServicePolicy:
    """``admin.services``: which services may be read and controlled. Everything is off by default."""

    read: bool = False
    control: tuple[str, ...] = ()
    configure: bool = False
    protected_additional: tuple[str, ...] = ()

    def protected_keys(self, *, windows: bool) -> frozenset[str]:
        """Built-in plus added protected names, compared as :func:`service_key` forms."""
        return _protected_keys(BUILTIN_PROTECTED_SERVICES + self.protected_additional, windows)

    def is_protected(self, key: str, *, windows: bool) -> bool:
        """Whether the compared form ``key`` names a protected service."""
        return key.startswith(PROTECTED_SERVICE_PREFIX) or key in self.protected_keys(windows=windows)

    def control_keys(self, *, windows: bool) -> frozenset[str]:
        return frozenset(service_key(n, windows=windows) for n in self.control)


MAX_LOG_ENTRIES = 1000
_LOG_NAME_ITEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,127}$")


@dataclass(frozen=True)
class LogPolicy:
    """``admin.logs``: whether logs may be read, and the security log. Everything is off by default."""

    read: bool = False
    security: bool = False
    max_entries: int = 200
    # Add-only extensions of the built-in Linux security classification (logs.SECURITY_IDENTIFIERS/UNITS).
    security_identifiers_additional: tuple[str, ...] = ()
    security_units_additional: tuple[str, ...] = ()


@dataclass(frozen=True)
class RegistryPolicy:
    """``admin.registry``: whether the registry may be read and written, and where. Off by default."""

    read: bool = False
    write: bool = False
    read_paths: tuple[str, ...] = ()
    write_paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class BackupPolicy:
    """``backup`` (docs/disk-backup-design.md). No backup tool is offered unless a repository is listed."""

    sources: tuple[str, ...] = ()  # disk_id values from list_disks
    repositories: tuple[Path, ...] = ()  # real paths; hidden from every file tool, reads included
    min_free_bytes: int = 10 * 1024**3
    create: bool = False  # backup_create, backup_status and backup_cancel (backup_jobs.py; Windows)


@dataclass(frozen=True)
class CrashPolicy:
    """``diagnostics.crash`` (docs/phase-1-crash-diagnostics-addendum.md). Everything is off by default."""

    enabled: bool = False
    dump_analysis: bool = False  # analyze_crash_dump, milestone 1.7b
    allow_full_memory_dumps: bool = False
    symbol_sources: tuple[str, ...] = ()


@dataclass(frozen=True)
class DesktopConsentPolicy:
    """``desktop.consent``: how the person at the computer is asked. Nothing here can turn the prompt off."""

    allowed_modes: tuple[str, ...] = ("per_action", "per_session")
    prompt_timeout_seconds: int = 60
    max_minutes: int = 60
    prompt_cooldown_minutes: int = 10
    max_prompts_per_hour: int = 6
    prompts_fixed: bool = False  # the config names max_prompts_per_hour, so the gateway's dashboard can't change it


@dataclass(frozen=True)
class LivePolicy:
    """``desktop.live``: an AI may watch the whole screen live once the person at the computer allows it
    (docs/webrtc-desktop-design.md). Off by default."""

    enabled: bool = False
    control: bool = False  # and use the mouse and keyboard, when the person allows that too
    max_fps: int = 5
    max_bitrate_mbit: int = 4
    stun_servers: tuple[str, ...] = ()  # asked for this computer's public address; none unless the owner names one


@dataclass(frozen=True)
class DesktopPolicy:
    """``desktop`` beyond ``observe`` (docs/phase-2-desktop-design.md). Everything is off by default."""

    capture: str = "off"  # off | application (milestone 2.3); desktop arrives with milestone 2.6
    applications: tuple[str, ...] = ()  # the chosen programs: resolved absolute paths
    sensitive_processes: tuple[str, ...] = ()  # added to the built-in list; names without .exe, lower case
    sensitive_titles: tuple[str, ...] = ()  # added to the built-in list; lower case
    max_capture_pixels: int = 3_686_400
    consent: DesktopConsentPolicy = field(default_factory=DesktopConsentPolicy)
    live: LivePolicy = field(default_factory=LivePolicy)


@dataclass(frozen=True)
class RemoteDesktopPolicy:
    """``remote_desktop``: the owner's own live view of this device's screen, over Tailscale (docs/remote-desktop-design.md).
    Off by default. No tool or scope is involved, so no AI client can use it."""

    mode: str = "off"  # off | view | control (view, and the mouse and keyboard)
    port: int = 8796  # the local listener Tailscale Serve points to
    max_minutes: int = 240
    max_fps: int = 30
    max_bitrate_mbit: int = 12
    unattended: bool = False  # the owner may connect without anyone here choosing Allow


@dataclass(frozen=True)
class ClipboardPolicy:
    """``clipboard``: what clients may learn from this device's clipboard (docs/clipboard-design.md). Off by default."""

    observe: bool = False  # get_clipboard_info
    read_image: bool = False  # read_clipboard_image
    read_text: bool = False  # read_clipboard_text, which also needs the person at the computer to allow it
    suspected_secrets: str = "refuse"  # refuse | ask: text that looks like a password or key
    prompt_timeout_seconds: int = 45  # under the 60 seconds after which many clients stop waiting
    prompt_cooldown_minutes: int = 10
    max_prompts_per_hour: int = 30  # per client, counted apart from screen access
    max_image_pixels: int = 3_686_400


@dataclass(frozen=True)
class BrowserPolicy:
    """Native Python Playwright browser settings (off by default).

    Application-layer URL/host rules (``allowed_sites``, scheme checks, private-network blocking)
    govern navigation and in-browser routing for trusted, single-owner workflows; they are NOT
    an OS-level network containment boundary.
    """

    enabled: bool = False
    allowed_sites: tuple[str, ...] = ()
    allow_http: bool = False
    allow_private_networks: bool = False
    screenshots: bool = False
    max_instances: int = 4
    idle_seconds: float = 900.0
    timeout_seconds: float = 30.0
    max_snapshot_bytes: int = 512 * 1024
    # Hosts unconditionally refused even when allow_private_networks is True (e.g. ContextBridge UI).
    blocked_hosts: tuple[str, ...] = ()
    # Test-only isolated loopback exception; never loadable from YAML configuration.
    allow_loopback_for_testing: bool = False


@dataclass(frozen=True)
class ComputerPolicy:
    roots: tuple[Path, ...]
    writable_roots: tuple[Path, ...] = ()
    # filesystem.drives: off, read or write. Connected drives join the two lists above while they are plugged
    # in (drives.py), so anything asking "which roots?" uses all_roots()/all_writable_roots(), not the fields.
    drives: str = "off"
    deny: tuple[str, ...] = DEFAULT_DENY
    protected: frozenset[Path] = frozenset()
    hidden: frozenset[Path] = frozenset()
    max_read_bytes: int = 1024 * 1024
    max_write_bytes: int = 1024 * 1024
    max_results: int = 500
    max_search_seconds: float = 10.0
    command_mode: str = "disabled"
    command_allow: frozenset[str] = frozenset()
    shell: str | tuple[str, ...] = ""
    default_timeout_seconds: float = 30.0
    max_timeout_seconds: float = 600.0
    max_output_bytes: int = 64 * 1024
    max_sessions: int = 4
    max_session_seconds: float = 3600.0
    env_strip: tuple[str, ...] = DEFAULT_ENV_STRIP
    list_processes: bool = True
    # Command lines often carry secrets (tokens, enrollment codes, passwords given as arguments), and
    # list_processes needs only read access, so arguments are shown only when the config says so.
    process_command_lines: bool = False
    allow_kill: bool = False
    delete_mode: str = "trash"
    # filesystem.empty_trash: lets a client empty the trash (empty_trash), making deletions permanent.
    # Off by default, so a client cannot make its own deletions permanent unless the owner allows it.
    empty_trash: bool = False
    max_delete_entries: int = 10_000
    max_document_bytes: int = 20 * 1024 * 1024
    desktop_observe: bool = False
    # desktop.capture, applications, sensitive_windows (phase 2, milestone 2.3); off unless configured.
    desktop: DesktopPolicy = DesktopPolicy()
    remote_desktop: RemoteDesktopPolicy = RemoteDesktopPolicy()
    # clipboard: what kind of content it holds, and images on it; off unless configured.
    clipboard: ClipboardPolicy = ClipboardPolicy()
    # browser: native Python Playwright browser automation; off unless configured.
    browser: BrowserPolicy = BrowserPolicy()
    media_discover: bool = False
    # Listing hardware, disks and volumes reveals what a machine has, never file contents.
    hardware_discover: bool = True
    # Enabling and disabling devices (Windows); also needs the computer:execute scope.
    hardware_control: bool = False
    # admin.services: service inspection and control (milestone 1.2); everything off unless configured.
    services: ServicePolicy = ServicePolicy()
    # admin.logs: read_logs (milestone 1.3); off unless configured.
    logs: LogPolicy = LogPolicy()
    # admin.registry: read_registry, write_registry (milestone 1.4, Windows); off unless configured.
    registry: RegistryPolicy = RegistryPolicy()
    # admin.scheduled_tasks: off, read (list_scheduled_tasks) or manage (also create/delete, Windows; milestone 1.5).
    scheduled_tasks: str = "off"
    # diagnostics.crash: crash and reliability records (milestone 1.7a); off unless configured.
    crash: CrashPolicy = CrashPolicy()
    # backup: which disks may be backed up, and where backups are kept; off unless configured.
    backup: BackupPolicy = BackupPolicy()
    windows: bool = IS_WINDOWS
    # Direct device-to-device transfers (direct.py, docs/p2p-transfers.md): off unless the device opts in.
    direct_enabled: bool = False
    direct_networks: tuple[Any, ...] = ()
    direct_tailscale: bool = False
    # wake.relay: send Wake-on-LAN packets for the gateway's wake_device (wake.py); off unless the device opts in.
    wake_relay: bool = False
    private_roots: frozenset[Path] = frozenset()  # internal state trees, inaccessible through file tools

    # ------------------------------------------------------------------ paths

    def drive_roots(self) -> tuple[Path, ...]:
        """Plug-and-play drives connected right now that this policy opens (``filesystem.drives``)."""
        if self.drives == "off":
            return ()
        from .drives import drive_roots

        return drive_roots(
            (*self.roots, *self.writable_roots), self.protected | self.hidden | self.private_roots, windows=self.windows
        )

    def all_roots(self) -> tuple[Path, ...]:
        """Every readable root right now: the configured ones, then connected drives."""
        return (*self.roots, *self.drive_roots())

    def all_writable_roots(self) -> tuple[Path, ...]:
        return (*self.writable_roots, *(self.drive_roots() if self.drives == "write" else ()))

    @property
    def can_write(self) -> bool:
        # Not whether a drive is connected: the tools offered must not come and go with a USB stick.
        return bool(self.writable_roots) or self.drives == "write"

    @property
    def can_delete(self) -> bool:
        return self.can_write and self.delete_mode != "disabled"

    @property
    def can_empty_trash(self) -> bool:
        return self.can_delete and self.delete_mode == "trash" and self.empty_trash

    def writable_root_for(self, path: Path) -> Path | None:
        """The innermost writable root containing ``path`` (already resolved)."""
        containing = [r for r in self.all_writable_roots() if path == r or path.is_relative_to(r)]
        return max(containing, key=lambda r: len(r.parts)) if containing else None

    def _is_denied(self, path: Path, *, allow_transfer_staging: bool = False) -> bool:
        folded = Path(_fold(path))
        # A backup repository holds images of whole disks, with every file the rest of this policy hides.
        if any(folded.is_relative_to(Path(_fold(root))) for root in (*self.private_roots, *self.backup.repositories)):
            return True
        # Letter case is ignored on every OS: ".SSH" opens ".ssh" on a case-insensitive filesystem.
        for part in path.parts[1:]:
            name = part.casefold()
            if name in (TRASH_DIRNAME, markers.MARKER) or (name.endswith(".cbpart") and not allow_transfer_staging):
                return True
            for pattern in self.deny:
                if fnmatch.fnmatchcase(name, pattern.casefold()):
                    return True
        # Last, because it looks at the disk: a repository on a drive this config does not know by its path.
        return markers.hidden(path)

    def is_untouchable(self, path: Path) -> bool:
        """True for a path no file tool may read, write, or delete (denied, hidden, or protected).

        Also true for a folder that cannot be entered: moving or deleting it could take a marked repository along.
        """
        return self._is_denied(path) or _listed(path, self.protected) or markers.state(path) != markers.CLEAR

    def resolve(
        self, raw: str, *, write: bool = False, follow_symlinks: bool = True,
        allow_transfer_staging: bool = False,
    ) -> Path:
        """Resolve ``raw`` and verify it is inside the readable (or writable) roots.

        Relative paths are taken relative to the first readable root. Symlinks are
        followed before the check, so a link cannot escape the roots. With
        ``follow_symlinks=False`` a final component that is a symlink or junction is
        kept as named, so the link itself can be moved; any other existing final
        component is resolved to its real name, and ``..`` is refused.
        """
        if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
            raise PolicyViolation("A non-empty path is required.")
        if self.windows:
            problem = windows_path_problem(raw.strip())
            if problem:
                raise PolicyViolation(f"{raw}: {problem}.")
        try:
            candidate = Path(raw.strip()).expanduser()
        except RuntimeError:  # "~user" for a user this machine does not have
            raise PolicyViolation(f"{raw} names a home directory that does not exist.") from None
        if not candidate.is_absolute():
            candidate = self.roots[0] / candidate
        if follow_symlinks:
            resolved = _real(candidate)
        else:
            # An unresolved trailing ".." passes the lexical root, hidden, and
            # protected checks while naming the directory above. (pathlib drops
            # "." components; an empty name is a filesystem root.)
            if candidate.name in ("", ".."):
                raise PolicyViolation(f"{raw} must end in a file or directory name.")
            resolved = _real(candidate.parent) / candidate.name
            if _is_plain_entry(resolved):
                # Nothing to keep unresolved. On Windows the name may be an 8.3
                # alias (DEVICE~1.JSO for devices.json) that the checks would miss.
                resolved = _real(resolved)
        # Configured roots first, so a slow or sleeping external drive never delays work elsewhere.
        if _within(resolved, self.writable_roots if write else self.roots) is None:
            drives = self.drive_roots() if not write or self.drives == "write" else ()
            if _within(resolved, drives) is None:
                kind = "writable" if write else "readable"
                hint = " If it is on an external drive, check that the drive is connected." if self.drives != "off" else ""
                raise PolicyViolation(f"{raw} is outside the {kind} roots of this computer.{hint}")
        if self._is_denied(resolved, allow_transfer_staging=allow_transfer_staging) or _listed(resolved, self.hidden):
            raise PolicyViolation(f"{raw} matches a denied path pattern.")
        if write and _listed(resolved, self.protected):
            raise PolicyViolation(f"{raw} is protected and cannot be modified through ContextBridge.")
        return resolved

    def guard_move(self, source: Path) -> None:
        """Refuse to move a root, or a directory holding a root or protected path, out from under the policy."""
        roots = (*self.all_roots(), *self.writable_roots)
        if any(root != source and root.is_relative_to(source) for root in roots):
            raise PolicyViolation(f"{source} contains a configured root and cannot be moved.")
        if source in roots:
            raise PolicyViolation(f"{source} is a configured root and cannot be moved.")
        folded = Path(_fold(source))
        if any(Path(_fold(p)).is_relative_to(folded)
               for p in (*self.protected, *self.hidden, *self.private_roots, *self.backup.repositories)):
            raise PolicyViolation(f"{source} contains a protected path and cannot be moved.")
        if _is_plain_entry(source) and markers.state(source) != markers.CLEAR:
            raise PolicyViolation(f"{source} cannot be checked for a backup repository, so it cannot be moved.")

    def is_visible(self, path: Path) -> bool:
        """True when ``path`` (already absolute) may be shown in listings and searches."""
        try:
            self.resolve(str(path))
        except PolicyViolation:
            return False
        return True

    # --------------------------------------------------------------- commands

    @property
    def commands_enabled(self) -> bool:
        return self.command_mode != "disabled"

    def command_argv(self, command: str) -> list[str] | str:
        """Translate ``command`` into what to execute: an argv list, or for cmd.exe a raw command line."""
        if not isinstance(command, str) or not command.strip() or "\x00" in command:
            raise PolicyViolation("A non-empty command is required.")
        if self.command_mode == "disabled":
            raise PolicyViolation("Command execution is disabled on this computer.")
        if self.command_mode == "unrestricted":
            return shell_invocation(self.shell or None, command, windows=self.windows)
        return self._allowlisted_argv(command)

    def _allowlisted_argv(self, command: str) -> list[str]:
        operators = "Shell operators (pipes, redirects, ;, &&) are not available in allowlist mode. "
        try:
            argv = split_command(command, windows=self.windows)
            # Only operators a shell would act on count: allowlist mode runs no shell, so a quoted "|" or
            # ";" is a literal argument (rg "|" src), not a pipe.
            has_operator = (
                _windows_unquoted_operator(command) if self.windows else _posix_unquoted_operator(command)
            )
        except ValueError as exc:
            raise PolicyViolation(f"Could not parse command: {exc}") from None
        if has_operator:
            raise PolicyViolation(operators + "Run one program per call.")
        if not argv:
            raise PolicyViolation("A non-empty command is required.")
        program = argv[0]
        if has_path_part(program, windows=self.windows):
            # A path names one exact file, which must itself be on the allowlist.
            if program not in self.command_allow:
                raise PolicyViolation(f"Program {program!r} is not on this computer's command allowlist.")
            if self.windows and not program.lower().endswith(WINDOWS_EXECUTABLE_EXTENSIONS):
                raise PolicyViolation(f"Program {program!r} must be an .exe or .com file.")
            return argv
        name = program_name(program, windows=self.windows)
        allowed = {program_name(p, windows=self.windows) for p in self.command_allow}
        if name not in allowed:
            raise PolicyViolation(f"Program {name!r} is not on this computer's command allowlist.")
        executable = resolve_program(program, windows=self.windows)
        if executable is None:
            kind = " as an .exe or .com file" if self.windows else ""
            raise PolicyViolation(f"Program {program!r} was not found on PATH{kind}.")
        return [executable, *argv[1:]]

    def allowlist_warnings(self) -> list[str]:
        """Allowlisted programs that reach past what allowlist mode limits, worth telling the operator about."""
        if self.command_mode != "allowlist":
            return []
        names = {program_name(os.path.basename(p.replace("\\", "/")), windows=self.windows) for p in self.command_allow}
        warnings = []
        for name in sorted(names):
            if name in ENVIRONMENT_READERS:
                why = "can print the environment (tokens, API keys) of every process this user runs"
            elif name in CODING_AGENTS:
                why = (
                    "is a coding agent whose caller chooses its tools and permission mode on the command line"
                    f" (for example `{CODING_AGENTS[name]}`), so the allowlist no longer limits what runs"
                )
            elif name in PROGRAM_RUNNERS:
                why = "runs other programs, so the allowlist no longer limits what runs"
            elif name in OTHER_USER_RUNNERS:
                why = "runs programs as another user, such as an administrator"
            elif name in MACHINE_CHANGERS or name.startswith(_MACHINE_CHANGER_PREFIXES):
                why = "changes the machine itself (disks, power, services, users, firewall, boot or scheduled tasks)"
            else:
                continue
            warnings.append(f"commands.allow includes '{name}', which {why}; remove it unless you accept that.")
        return warnings

    def child_env(self) -> dict[str, str]:
        """Environment for child processes with credentials removed."""
        env: dict[str, str] = {}
        for key, value in os.environ.items():
            upper = key.upper()
            if upper in ALWAYS_STRIPPED_ENV:
                continue
            if any(fnmatch.fnmatchcase(upper, pattern.upper()) for pattern in self.env_strip):
                continue
            env[key] = value
        return env

    def clamp_timeout(self, requested: float | None) -> float:
        if requested is None or requested <= 0:
            return min(self.default_timeout_seconds, self.max_timeout_seconds)
        return min(float(requested), self.max_timeout_seconds)

    # ---------------------------------------------------------------- summary

    def summary(self) -> dict[str, Any]:
        drives = self.drive_roots()
        return {
            "readable_roots": [str(p) for p in (*self.roots, *drives)],
            "writable_roots": [str(p) for p in (*self.writable_roots, *(drives if self.drives == "write" else ()))],
            "drives": self.drives,
            "connected_drives": [str(p) for p in drives],
            "denied_patterns": list(self.deny),
            "max_read_bytes": self.max_read_bytes,
            "max_write_bytes": self.max_write_bytes,
            "command_mode": self.command_mode,
            "command_allowlist": sorted(self.command_allow) if self.command_mode == "allowlist" else None,
            "max_timeout_seconds": self.max_timeout_seconds,
            "max_sessions": self.max_sessions,
            "list_processes": self.list_processes,
            "process_command_lines": self.process_command_lines,
            "allow_kill": self.allow_kill,
            "delete": self.delete_mode if self.can_write else "disabled",
            "empty_trash": self.can_empty_trash,
            "max_document_bytes": self.max_document_bytes,
            "desktop_observe": self.desktop_observe,
            "desktop_capture": self.desktop.capture,
            "desktop_applications": list(self.desktop.applications),
            "desktop_live": self.desktop.live.enabled,
            "desktop_live_control": self.desktop.live.control,
            "desktop_prompts_per_hour": self.desktop.consent.max_prompts_per_hour,
            "desktop_prompts_fixed": self.desktop.consent.prompts_fixed,
            "remote_desktop": self.remote_desktop.mode,
            "remote_desktop_unattended": self.remote_desktop.unattended,
            "clipboard_observe": self.clipboard.observe,
            "clipboard_read_image": self.clipboard.read_image,
            "clipboard_read_text": self.clipboard.read_text,
            "clipboard_suspected_secrets": self.clipboard.suspected_secrets,
            "browser_enabled": self.browser.enabled,
            "browser_screenshots": self.browser.screenshots,
            "browser_allowed_sites": list(self.browser.allowed_sites),
            "media_discover": self.media_discover,
            "hardware_discover": self.hardware_discover,
            "hardware_control": self.hardware_control,
            "wake_relay": self.wake_relay,
            "backup": bool(self.backup.repositories),
            "services": {
                "read": self.services.read,
                "control": list(self.services.control),
                "configure": self.services.configure,
            },
        }


# ------------------------------------------------------------------- loading


def _positive(section: dict[str, Any], key: str, default: float, *, kind: type = int) -> Any:
    value = section.get(key, default)
    try:
        value = kind(value)
    except (TypeError, ValueError):
        raise PolicyError(f"{key} must be a positive number") from None
    if value <= 0:
        raise PolicyError(f"{key} must be a positive number")
    return value


def _str_list(section: dict[str, Any], key: str, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    value = section.get(key, list(default))
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        hint = ' (a bare ~ is null in YAML; write "~")' if isinstance(value, list) and None in value else ""
        raise PolicyError(f"{key} must be a list of strings{hint}")
    return tuple(value)


def _load_logs(admin: dict[str, Any]) -> LogPolicy:
    """``admin.logs``. The security classification can only be extended, never reduced."""
    section = admin.get("logs") or {}
    if not isinstance(section, dict):
        raise PolicyError("admin.logs must be a mapping")
    known = {"read", "security", "max_entries", "security_identifiers_additional", "security_units_additional"}
    unknown = sorted(set(section) - known)
    if unknown:
        raise PolicyError(f"admin.logs: unknown setting(s) {', '.join(unknown)}")
    for flag in ("read", "security"):
        if flag in section and not isinstance(section[flag], bool):
            raise PolicyError(f"admin.logs.{flag} must be true or false")
    max_entries = section.get("max_entries", LogPolicy.max_entries)
    if not isinstance(max_entries, int) or isinstance(max_entries, bool) or not 1 <= max_entries <= MAX_LOG_ENTRIES:
        raise PolicyError(f"admin.logs.max_entries must be a whole number from 1 to {MAX_LOG_ENTRIES}")
    logs = LogPolicy(
        read=section.get("read", False) is True,
        security=section.get("security", False) is True,
        max_entries=max_entries,
        security_identifiers_additional=_str_list(section, "security_identifiers_additional"),
        security_units_additional=_str_list(section, "security_units_additional"),
    )
    if logs.security and not logs.read:
        raise PolicyError("admin.logs.security needs admin.logs.read")
    for key in ("security_identifiers_additional", "security_units_additional"):
        for item in getattr(logs, key):
            if not _LOG_NAME_ITEM.match(item):
                raise PolicyError(f"admin.logs.{key}: {item!r} is not a plain identifier or unit name")
    return logs


def _load_registry(admin: dict[str, Any]) -> RegistryPolicy:
    """``admin.registry``. Every listed path must canonicalize, and none may be an always-denied key."""
    from .registry import RegistryDenied, canonical_paths, key_denied

    section = admin.get("registry") or {}
    if not isinstance(section, dict):
        raise PolicyError("admin.registry must be a mapping")
    unknown = sorted(set(section) - {"read", "write", "read_paths", "write_paths"})
    if unknown:
        raise PolicyError(f"admin.registry: unknown setting(s) {', '.join(unknown)}")
    for flag in ("read", "write"):
        if flag in section and not isinstance(section[flag], bool):
            raise PolicyError(f"admin.registry.{flag} must be true or false")
    registry = RegistryPolicy(
        read=section.get("read", False) is True,
        write=section.get("write", False) is True,
        read_paths=_str_list(section, "read_paths"),
        write_paths=_str_list(section, "write_paths"),
    )
    for key in ("read_paths", "write_paths"):
        for entry in getattr(registry, key):
            try:
                forms = canonical_paths(entry, user_sid=None)
            except RegistryDenied as exc:
                raise PolicyError(f"admin.registry.{key}: {entry!r}: {exc}") from None
            if any(not f.parts for f in forms):
                raise PolicyError(f"admin.registry.{key}: {entry!r} is a whole hive; list keys under it")
            if any(key_denied(f) for f in forms):
                raise PolicyError(f"admin.registry.{key}: {entry!r} is a key ContextBridge never opens")
    if registry.read and not registry.read_paths:
        raise PolicyError("admin.registry.read needs read_paths")
    if registry.write and not registry.write_paths:
        raise PolicyError("admin.registry.write needs write_paths")
    return registry


def _load_crash(cfg: dict[str, Any]) -> CrashPolicy:
    """``diagnostics.crash``. ``allow_external_upload`` is reserved and may only be false."""
    diagnostics = cfg.get("diagnostics") or {}
    if not isinstance(diagnostics, dict):
        raise PolicyError("diagnostics must be a mapping")
    unknown = sorted(set(diagnostics) - {"crash"})
    if unknown:
        raise PolicyError(f"diagnostics: unknown setting(s) {', '.join(unknown)}")
    section = diagnostics.get("crash") or {}
    if not isinstance(section, dict):
        raise PolicyError("diagnostics.crash must be a mapping")
    known = {"enabled", "dump_analysis", "allow_full_memory_dumps", "allow_external_upload", "symbol_sources"}
    unknown = sorted(set(section) - known)
    if unknown:
        raise PolicyError(f"diagnostics.crash: unknown setting(s) {', '.join(unknown)}")
    for flag in known - {"symbol_sources"}:
        if flag in section and not isinstance(section[flag], bool):
            raise PolicyError(f"diagnostics.crash.{flag} must be true or false")
    if section.get("allow_external_upload", False) is not False:
        raise PolicyError("diagnostics.crash.allow_external_upload is reserved and must be false: dumps are never uploaded")
    crash = CrashPolicy(
        enabled=section.get("enabled", False) is True,
        dump_analysis=section.get("dump_analysis", False) is True,
        allow_full_memory_dumps=section.get("allow_full_memory_dumps", False) is True,
        symbol_sources=_str_list(section, "symbol_sources"),
    )
    if crash.dump_analysis and not crash.enabled:
        raise PolicyError("diagnostics.crash.dump_analysis needs diagnostics.crash.enabled")
    if crash.allow_full_memory_dumps and not crash.dump_analysis:
        raise PolicyError("diagnostics.crash.allow_full_memory_dumps needs dump_analysis")
    for source in crash.symbol_sources:
        # Local symbols only (milestone 1.7b): a symbol server would give the debugger a network path.
        if not os.path.isabs(source) or "://" in source or source.startswith(("\\\\", "//")):
            raise PolicyError(f"diagnostics.crash.symbol_sources: {source!r} is not a local directory; only local "
                              "symbols are used (no symbol servers)")
    return crash


# Programs that can't be chosen for application-level access: choosing them would amount to whole-desktop
# control or a command line (docs/phase-2-desktop-design.md, "The application list"). Names without ".exe".
DESKTOP_REFUSED_WINDOWS = frozenset({
    "explorer", "cmd", "powershell", "powershell_ise", "pwsh", "windowsterminal", "wt", "openconsole", "conhost",
    "mmc", "regedit", "taskmgr", "control", "rundll32", "wscript", "cscript", "mshta",
})
DESKTOP_REFUSED_LINUX = frozenset({
    "gnome-shell", "plasmashell", "cinnamon", "xfce4-panel", "xfdesktop", "mate-panel", "budgie-panel",
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh",
    "gnome-terminal", "gnome-terminal-server", "konsole", "xterm", "uxterm", "alacritty", "kitty", "tilix",
    "terminator", "xfce4-terminal", "lxterminal", "mate-terminal", "wezterm", "wezterm-gui", "foot", "st",
    "urxvt", "rxvt", "ptyxis", "kgx", "terminology",
})
DESKTOP_LATER = {
    "act": "2.4", "approval": "2.5", "indicator": "2.4", "stop_hotkey": "2.4", "max_text_chars": "2.3b",
}
MAX_CAPTURE_PIXELS = 7680 * 4320


def _program_name(path: str) -> str:
    name = os.path.basename(path.replace("\\", "/")).lower()
    return name[:-4] if name.endswith(".exe") else name


# (default is the class's) lowest and highest value of each number under desktop.consent
MAX_PROMPTS_PER_HOUR = 60
_CONSENT_RANGES = {"prompt_timeout_seconds": (10, 300), "prompt_cooldown_minutes": (1, 1440),
                   "max_prompts_per_hour": (1, MAX_PROMPTS_PER_HOUR)}


def valid_prompt_limit(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= MAX_PROMPTS_PER_HOUR


def _load_desktop_consent(section: Any) -> DesktopConsentPolicy:
    if section is None:
        return DesktopConsentPolicy()
    if not isinstance(section, dict):
        raise PolicyError("desktop.consent must be a mapping")
    unknown = sorted(set(section) - {"allowed_modes", "max_minutes", "confirm_each_action", *_CONSENT_RANGES})
    if unknown:
        raise PolicyError(f"desktop.consent: unknown setting(s) {', '.join(unknown)}")
    if section.get("confirm_each_action") not in (None, False):
        raise PolicyError("desktop.consent.confirm_each_action is not available yet (phase 2 milestone 2.5); leave it out")
    values: dict[str, Any] = {}
    if "allowed_modes" in section:
        modes = section["allowed_modes"]
        if not isinstance(modes, list) or not all(isinstance(m, str) for m in modes):
            raise PolicyError("desktop.consent.allowed_modes must be a list")
        for mode in modes:
            if mode in ("persistent", "unrestricted"):
                raise PolicyError(f"desktop.consent.allowed_modes: {mode} is not available yet (phase 2 milestone 2.5)")
            if mode not in ("per_action", "per_session"):
                raise PolicyError(f"desktop.consent.allowed_modes: unknown mode {mode!r}")
        values["allowed_modes"] = tuple(dict.fromkeys(modes))
    if "max_minutes" in section:
        if isinstance(section["max_minutes"], bool) or section["max_minutes"] not in (15, 30, 60):
            raise PolicyError("desktop.consent.max_minutes must be 15, 30 or 60")
        values["max_minutes"] = section["max_minutes"]
    for name, (low, high) in _CONSENT_RANGES.items():
        if name in section:
            value = section[name]
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
                raise PolicyError(f"desktop.consent.{name} must be a whole number from {low} to {high}")
            values[name] = value
    return DesktopConsentPolicy(**values, prompts_fixed="max_prompts_per_hour" in section)


_STUN_SERVER = re.compile(r"stun:[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?")


def _load_live(section: Any) -> LivePolicy:
    if section is None:
        return LivePolicy()
    if not isinstance(section, dict):
        raise PolicyError("desktop.live must be a mapping")
    unknown = sorted(set(section) - {"enabled", "control", "max_fps", "max_bitrate_mbit", "stun_servers"})
    if unknown:
        raise PolicyError(f"desktop.live: unknown setting(s) {', '.join(unknown)}")
    values: dict[str, Any] = {}
    for name in ("enabled", "control"):
        if name in section:
            if not isinstance(section[name], bool):
                raise PolicyError(f"desktop.live.{name} must be true or false")
            values[name] = section[name]
    if values.get("control") and not values.get("enabled"):
        raise PolicyError("desktop.live.control needs desktop.live.enabled: an AI may not act on what it can't see")
    for name, high in (("max_fps", 15), ("max_bitrate_mbit", 20)):
        if name in section:
            value = section[name]
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= high:
                raise PolicyError(f"desktop.live.{name} must be a whole number from 1 to {high}")
            values[name] = value
    servers = section.get("stun_servers") or []
    if (not isinstance(servers, list) or len(servers) > 4
            or not all(isinstance(s, str) and _STUN_SERVER.fullmatch(s) for s in servers)):
        raise PolicyError("desktop.live.stun_servers must be a list of at most 4 servers such as stun:stun.example.com:3478")
    return LivePolicy(**values, stun_servers=tuple(servers))


def _load_desktop(section: dict[str, Any], windows: bool) -> DesktopPolicy:
    """``desktop`` settings beyond ``observe``; a refused program or one in a folder the agent can write to is a
    configuration error."""
    from .capture import writable_location

    known = {"observe", "capture", "applications", "sensitive_windows", "max_capture_pixels", "consent", "live",
             *DESKTOP_LATER}
    unknown = sorted(set(section) - known)
    if unknown:
        raise PolicyError(f"desktop: unknown setting(s) {', '.join(unknown)}")
    if "observe" in section and not isinstance(section["observe"], bool):
        raise PolicyError("desktop.observe must be true or false")
    for name, milestone in DESKTOP_LATER.items():
        value = section.get(name)
        if value in (None, False, "off") or (name == "act" and str(value).strip().lower() == "off"):
            continue
        raise PolicyError(f"desktop.{name} is not available yet (phase 2 milestone {milestone}); leave it out")
    capture = section.get("capture", "off")
    if capture is False:
        capture = "off"
    if not isinstance(capture, str) or capture.strip().lower() not in ("off", "application", "desktop"):
        raise PolicyError("desktop.capture must be off or application")
    capture = capture.strip().lower()
    if capture == "desktop":
        raise PolicyError("desktop.capture: desktop (screenshots of the whole screen) arrives with phase 2 milestone "
                          "2.6; use application, or desktop.live to let an AI watch the whole screen")

    raw_apps = section.get("applications") or []
    if not isinstance(raw_apps, list):
        raise PolicyError("desktop.applications must be a list of {path: ...} entries")
    refused = DESKTOP_REFUSED_WINDOWS if windows else DESKTOP_REFUSED_LINUX
    applications: list[str] = []
    for entry in raw_apps:
        if not isinstance(entry, dict) or set(entry) != {"path"} or not isinstance(entry["path"], str):
            raise PolicyError("desktop.applications: each entry must be {path: <full path of the program>}")
        given = entry["path"].strip()
        absolute = re.match(r"^[A-Za-z]:[\\/]", given) if windows else PurePosixPath(given).is_absolute()
        if not given or not absolute:
            raise PolicyError(f"desktop.applications: {given!r} is not a full path")
        native = windows == (os.name == "nt")  # a config for another OS (tests) is checked by name only
        resolved = os.path.realpath(given) if native else given
        if _program_name(given) in refused or _program_name(resolved) in refused:
            raise PolicyError(f"desktop.applications: {given} can't be chosen: it gives control of the whole "
                              "desktop or a command line, which needs the whole-desktop level")
        writable = writable_location(resolved) if native else None
        if writable is not None:
            raise PolicyError(f"desktop.applications: the agent's account can write to {writable}, so it could "
                              f"replace {given}; choose a program installed where it cannot write")
        normalized = resolved.lower() if windows else resolved
        if normalized not in applications:
            applications.append(normalized)

    raw_sensitive = section.get("sensitive_windows") or []
    if not isinstance(raw_sensitive, list):
        raise PolicyError("desktop.sensitive_windows must be a list")
    processes: list[str] = []
    titles: list[str] = []
    for entry in raw_sensitive:
        if (not isinstance(entry, dict) or len(entry) != 1 or not set(entry) <= {"process", "title_contains"}
                or not isinstance(next(iter(entry.values())), str)):
            raise PolicyError("desktop.sensitive_windows: each entry must be {process: <name>} or "
                              "{title_contains: <text>}")
        value = next(iter(entry.values())).strip()
        if not value or len(value) > 128:
            raise PolicyError("desktop.sensitive_windows: an entry is empty or longer than 128 characters")
        if "process" in entry:
            processes.append(_program_name(value))
        else:
            titles.append(value.lower())

    pixels = section.get("max_capture_pixels", DesktopPolicy.max_capture_pixels)
    if isinstance(pixels, bool) or not isinstance(pixels, int) or not 10_000 <= pixels <= MAX_CAPTURE_PIXELS:
        raise PolicyError(f"desktop.max_capture_pixels must be a whole number from 10000 to {MAX_CAPTURE_PIXELS}")
    return DesktopPolicy(capture=capture, applications=tuple(applications), sensitive_processes=tuple(processes),
                         sensitive_titles=tuple(titles), max_capture_pixels=pixels,
                         consent=_load_desktop_consent(section.get("consent")), live=_load_live(section.get("live")))


def _load_clipboard(section: Any) -> ClipboardPolicy:
    if section is None:
        return ClipboardPolicy()
    if not isinstance(section, dict):
        raise PolicyError("clipboard must be a mapping")
    for name in ("write_text", "write_image"):
        if name in section:
            raise PolicyError(f"clipboard.{name} is not available yet (docs/clipboard-design.md); leave it out")
    unknown = sorted(str(k) for k in set(section) - {"observe", "read_image", "read_text", "suspected_secrets", "max_image_pixels",
                                                     *_CONSENT_RANGES})
    if unknown:
        raise PolicyError(f"clipboard: unknown setting(s) {', '.join(unknown)}")
    for name in ("observe", "read_image", "read_text"):
        if not isinstance(section.get(name, False), bool):
            raise PolicyError(f"clipboard.{name} must be true or false")
    pixels = section.get("max_image_pixels", ClipboardPolicy.max_image_pixels)
    if isinstance(pixels, bool) or not isinstance(pixels, int) or not 10_000 <= pixels <= MAX_CAPTURE_PIXELS:
        raise PolicyError(f"clipboard.max_image_pixels must be a whole number from 10000 to {MAX_CAPTURE_PIXELS}")
    suspected = section.get("suspected_secrets", ClipboardPolicy.suspected_secrets)
    if suspected not in ("refuse", "ask"):
        raise PolicyError("clipboard.suspected_secrets must be refuse or ask")
    numbers = {}
    for name, (low, high) in _CONSENT_RANGES.items():
        value = section.get(name, getattr(ClipboardPolicy, name))
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise PolicyError(f"clipboard.{name} must be a whole number from {low} to {high}")
        numbers[name] = value
    return ClipboardPolicy(
        observe=section.get("observe", False), read_image=section.get("read_image", False),
        read_text=section.get("read_text", False), suspected_secrets=suspected, max_image_pixels=pixels, **numbers)


def _load_remote_desktop(section: Any) -> RemoteDesktopPolicy:
    if section is None:
        return RemoteDesktopPolicy()
    if not isinstance(section, dict):
        raise PolicyError("remote_desktop must be a mapping")
    unknown = sorted(str(k) for k in set(section) - {"mode", "port", "max_minutes", "max_fps", "max_bitrate_mbit", "unattended"})
    if unknown:
        raise PolicyError(f"remote_desktop: unknown setting(s) {', '.join(unknown)}")
    mode = section.get("mode", "off")
    if mode is False:  # a bare off is false in YAML
        mode = "off"
    if mode not in ("off", "view", "control"):
        raise PolicyError("remote_desktop.mode must be off, view or control")
    unattended = section.get("unattended", False)
    if not isinstance(unattended, bool):
        raise PolicyError("remote_desktop.unattended must be true or false")

    def whole(name: str, default: int, low: int, high: int) -> int:
        value = section.get(name, default)
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise PolicyError(f"remote_desktop.{name} must be a whole number from {low} to {high}")
        return value

    return RemoteDesktopPolicy(mode, whole("port", 8796, 1024, 65535), whole("max_minutes", 240, 1, 480),
                               whole("max_fps", 30, 5, 60), whole("max_bitrate_mbit", 12, 2, 50), unattended)


def _load_services(admin: dict[str, Any], windows: bool) -> ServicePolicy:
    """``admin.services``; a ``control`` entry that names a protected service is a configuration error."""
    section = admin.get("services") or {}
    if not isinstance(section, dict):
        raise PolicyError("admin.services must be a mapping")
    unknown = sorted(set(section) - {"read", "control", "configure", "protected_additional"})
    if unknown:
        raise PolicyError(f"admin.services: unknown setting(s) {', '.join(unknown)}")
    for flag in ("read", "configure"):
        if flag in section and not isinstance(section[flag], bool):
            raise PolicyError(f"admin.services.{flag} must be true or false")
    services = ServicePolicy(
        read=section.get("read", False) is True,
        control=_str_list(section, "control"),
        configure=section.get("configure", False) is True,
        protected_additional=_str_list(section, "protected_additional"),
    )
    for name in services.control:
        try:
            key = service_key(name, windows=windows)
        except PolicyViolation as exc:
            raise PolicyError(f"admin.services.control: {exc}") from None
        if services.is_protected(key, windows=windows):
            raise PolicyError(
                f"admin.services.control names {name!r}, a protected service that ContextBridge never controls; "
                "remove it from the list"
            )
    return services


def _load_browser(cfg: dict[str, Any]) -> BrowserPolicy:
    """``browser``: native Python Playwright settings (disabled by default)."""
    section = cfg.get("browser") or {}
    if not isinstance(section, dict):
        raise PolicyError("browser must be a mapping")
    allowed_keys = {
        "enabled",
        "allowed_sites",
        "allow_http",
        "allow_private_networks",
        "screenshots",
        "max_instances",
        "idle_seconds",
        "timeout_seconds",
        "max_snapshot_bytes",
        "blocked_hosts",
    }
    unknown = sorted(set(section) - allowed_keys)
    if unknown:
        raise PolicyError(f"browser: unknown setting(s) {', '.join(unknown)}")
    for flag in ("enabled", "allow_http", "allow_private_networks", "screenshots"):
        if flag in section and not isinstance(section[flag], bool):
            raise PolicyError(f"browser.{flag} must be true or false")
    max_instances = _positive(section, "max_instances", 4)
    if max_instances > 16:
        raise PolicyError("browser.max_instances must be at most 16")
    idle_seconds = _positive(section, "idle_seconds", 900.0, kind=float)
    if idle_seconds > 86_400.0:
        raise PolicyError("browser.idle_seconds must be at most 86400")
    timeout_seconds = _positive(section, "timeout_seconds", 30.0, kind=float)
    if timeout_seconds > 300.0:
        raise PolicyError("browser.timeout_seconds must be at most 300")
    max_snapshot_bytes = _positive(section, "max_snapshot_bytes", 512 * 1024)
    if not 4096 <= max_snapshot_bytes <= 4 * 1024 * 1024:
        raise PolicyError("browser.max_snapshot_bytes must be between 4096 and 4194304")
    return BrowserPolicy(
        enabled=section.get("enabled", False) is True,
        allowed_sites=_str_list(section, "allowed_sites"),
        allow_http=section.get("allow_http", False) is True,
        allow_private_networks=section.get("allow_private_networks", False) is True,
        screenshots=section.get("screenshots", False) is True,
        max_instances=max_instances,
        idle_seconds=idle_seconds,
        timeout_seconds=timeout_seconds,
        max_snapshot_bytes=max_snapshot_bytes,
        blocked_hosts=_str_list(section, "blocked_hosts"),
    )


_DISK_ID = re.compile(r"disk_[0-9a-f]{24}")


def _load_backup(cfg: dict[str, Any], roots: tuple[Path, ...], windows: bool) -> BackupPolicy:
    """``backup``. ``create`` lets assistants ask the privileged helper for a backup; Windows only."""
    section = cfg.get("backup") or {}
    if not isinstance(section, dict):
        raise PolicyError("backup must be a mapping")
    unknown = sorted(set(section) - {"create", "sources", "repositories", "min_free_bytes"})
    if unknown:
        raise PolicyError(f"backup: unknown setting(s) {', '.join(unknown)}")
    create = section.get("create", False)
    if not isinstance(create, bool):
        raise PolicyError("backup.create must be true or false")
    if create and not windows:
        raise PolicyError("backup.create works on Windows only: this version cannot back up a running Linux system")
    sources = _str_list(section, "sources")
    for source in sources:
        if not _DISK_ID.fullmatch(source):
            raise PolicyError(f"backup.sources: {source!r} is not a disk_id from list_disks")
    repositories: list[Path] = []
    for raw in _str_list(section, "repositories"):
        problem = windows_path_problem(raw) if windows else None
        path = Path(raw)
        if problem or not path.is_absolute() or str(path).startswith(("\\\\", "//")):
            raise PolicyError(f"backup.repositories: {raw} must be the full path of a folder on this computer")
        # Every file tool compares real paths with this one, so it must be one. The folder may be missing (its
        # drive unplugged, or no backup made yet), when a link or short name in it could not be noticed later.
        real = _real(path)
        if _fold(real) != _fold(path) or ".." in path.parts:
            raise PolicyError(f"backup.repositories: {raw} leads through a link or short name; use {real}")
        if windows and not real.exists() and any(re.search(r"~\d", part) for part in real.parts):
            raise PolicyError(f"backup.repositories: {raw} looks like a short name; use the folder's full name")
        if real == Path(real.anchor):
            raise PolicyError(f"backup.repositories: {raw} is a whole drive; name a folder on it")
        if any(Path(_fold(root)).is_relative_to(Path(_fold(real))) for root in roots):
            raise PolicyError(f"backup.repositories: {raw} contains a filesystem root, which it would hide")
        repositories.append(real)
    if sources and not repositories:
        raise PolicyError("backup.sources needs backup.repositories")
    if create and not sources:
        raise PolicyError("backup.create needs backup.sources and backup.repositories")
    return BackupPolicy(
        sources=sources, repositories=tuple(dict.fromkeys(repositories)),
        min_free_bytes=_positive(section, "min_free_bytes", BackupPolicy.min_free_bytes),
        create=create,
    )


def backup_helper_path() -> Path:
    """Where ``scripts/install-backup-helper.ps1`` puts the privileged backup helper."""
    return Path(os.environ.get("ProgramW6432") or r"C:\Program Files") / "ContextBridge Backup Helper"


def _backup_helper_folder() -> frozenset[Path]:
    """The privileged backup helper's folder (docs/disk-backup-design.md, D8), hidden from every file tool.

    Only administrators can change what is in it, but an agent may run as one, and then a file tool could
    widen what the helper is allowed to back up.
    """
    if not IS_WINDOWS:
        return frozenset()
    return frozenset({_real(backup_helper_path())})


def _deny_patterns(fs: dict[str, Any], windows: bool) -> tuple[str, ...]:
    """``filesystem.deny`` replaces the built-in list; ``filesystem.deny_extra`` adds to whichever applies."""
    extra = _str_list(fs, "deny_extra")
    for pattern in extra:
        if not pattern.strip() or "/" in pattern or "\\" in pattern:
            raise PolicyError(f"filesystem.deny_extra: {pattern!r} must be a file or folder name (or glob), not a path")
    deny = _str_list(fs, "deny", DEFAULT_DENY + (WINDOWS_DEFAULT_DENY if windows else ()))
    return tuple(dict.fromkeys((*deny, *extra)))


def load_policy(
    cfg: dict[str, Any],
    *,
    protected: tuple[str | Path, ...] = (),
    hidden: tuple[str | Path, ...] = (),
    windows: bool = IS_WINDOWS,
) -> ComputerPolicy:
    """Build a :class:`ComputerPolicy` from the ``filesystem``/``commands``/``processes`` sections.

    ``protected`` paths can be read but never written or moved (config, audit log).
    ``hidden`` paths can never be read, listed, written, or moved (private keys, device registry).
    """
    fs = cfg.get("filesystem") or {}
    cmds = cfg.get("commands") or {}
    procs = cfg.get("processes") or {}
    desktop_cfg = cfg.get("desktop") or {}
    media_cfg = cfg.get("media") or {}
    hardware_cfg = cfg.get("hardware") or {}
    admin_cfg = cfg.get("admin") or {}
    direct_cfg = cfg.get("direct_transfers") or {}
    wake_cfg = cfg.get("wake") or {}
    if not all(isinstance(s, dict) for s in (fs, cmds, procs, desktop_cfg, media_cfg, hardware_cfg, admin_cfg, direct_cfg, wake_cfg)):
        raise PolicyError("filesystem, commands, processes, admin, direct_transfers, and wake must be mappings")
    services = _load_services(admin_cfg, windows)
    desktop_policy = _load_desktop(desktop_cfg, windows)
    browser_policy = _load_browser(cfg)
    remote_desktop = _load_remote_desktop(cfg.get("remote_desktop"))
    clipboard = _load_clipboard(cfg.get("clipboard"))
    logs = _load_logs(admin_cfg)
    registry = _load_registry(admin_cfg)
    crash = _load_crash(cfg)
    scheduled_tasks = admin_cfg.get("scheduled_tasks", "off")
    if scheduled_tasks is False:
        scheduled_tasks = "off"
    if scheduled_tasks not in ("off", "read", "manage"):
        raise PolicyError("admin.scheduled_tasks must be off, read or manage")
    if scheduled_tasks == "manage" and not windows:
        raise PolicyError("admin.scheduled_tasks: manage is available only on Windows; use read")

    drives = fs.get("drives", "off")
    if drives is False:  # a bare off is false in YAML
        drives = "off"
    if drives not in DRIVE_MODES:
        raise PolicyError(f"filesystem.drives must be one of {', '.join(DRIVE_MODES)}")

    absent = " (for a drive that is not always connected, use filesystem.drives instead of listing it)"
    roots: list[Path] = []
    for raw in _str_list(fs, "roots"):
        root = _real(raw)
        if not root.is_dir():
            raise PolicyError(f"filesystem.roots: {raw} is not an existing directory{absent}")
        roots.append(root)
    if not roots:
        raise PolicyError("filesystem.roots must list at least one directory")

    writable: list[Path] = []
    for raw in _str_list(fs, "writable_roots"):
        root = _real(raw)
        if not root.is_dir():
            raise PolicyError(f"filesystem.writable_roots: {raw} is not an existing directory{absent}")
        if _within(root, tuple(roots)) is None:
            raise PolicyError(f"filesystem.writable_roots: {raw} must be inside a readable root")
        writable.append(root)

    backup = _load_backup(cfg, (*roots, *writable), windows)
    if backup.repositories and hardware_cfg.get("discover", True) is False:
        raise PolicyError("backup needs hardware.discover, to tell disks apart")

    delete_mode = fs.get("delete", "trash")
    if delete_mode not in DELETE_MODES:
        raise PolicyError(f"filesystem.delete must be one of {', '.join(DELETE_MODES)}")
    empty_trash = fs.get("empty_trash", False)
    if not isinstance(empty_trash, bool):
        raise PolicyError("filesystem.empty_trash must be true or false")

    mode = cmds.get("mode", "disabled")
    if mode not in COMMAND_MODES:
        raise PolicyError(f"commands.mode must be one of {', '.join(COMMAND_MODES)}")
    allow = _str_list(cmds, "allow")
    if mode == "allowlist" and not allow:
        raise PolicyError("commands.allow must list at least one program in allowlist mode")
    for entry in allow:
        # A relative path would name whatever file sits there under the caller's working directory.
        absolute = PureWindowsPath(entry).is_absolute() if windows else PurePosixPath(entry).is_absolute()
        if has_path_part(entry, windows=windows) and not absolute:
            raise PolicyError(
                f"commands.allow: {entry!r} is a relative path; use a program name or an absolute path"
            )
    shell_cfg = cmds.get("shell", "")
    if isinstance(shell_cfg, str):
        if shell_cfg and shell_cfg not in SHELL_PRESETS:
            raise PolicyError(f"commands.shell must be one of {', '.join(SHELL_PRESETS)} or an argv list")
        shell: str | tuple[str, ...] = shell_cfg
    else:
        shell = _str_list(cmds, "shell")
    max_timeout = _positive(cmds, "max_timeout_seconds", 600.0, kind=float)
    if "default_timeout_seconds" in cmds:
        default_timeout = _positive(cmds, "default_timeout_seconds", 30.0, kind=float)
        if default_timeout > max_timeout:
            raise PolicyError("commands.default_timeout_seconds cannot exceed max_timeout_seconds")
    else:
        default_timeout = min(30.0, max_timeout)

    direct_tailscale = direct_cfg.get("tailscale", False) is True
    try:
        from .direct import parse_networks

        direct_networks = parse_networks(direct_cfg.get("networks"), tailscale=direct_tailscale)
    except PolicyViolation as exc:
        raise PolicyError(str(exc)) from None
    direct_enabled = direct_cfg.get("enabled", False) is True
    if direct_enabled and not direct_networks and not direct_tailscale:
        raise PolicyError("direct_transfers.enabled needs at least one private network (or tailscale: true)")

    policy = ComputerPolicy(
        roots=tuple(roots),
        writable_roots=tuple(writable),
        drives=drives,
        deny=_deny_patterns(fs, windows),
        protected=frozenset(_real(p) for p in (*protected, *hidden) if p),
        hidden=frozenset(_real(p) for p in hidden if p),
        max_read_bytes=_positive(fs, "max_read_bytes", 1024 * 1024),
        max_write_bytes=_positive(fs, "max_write_bytes", 1024 * 1024),
        max_results=_positive(fs, "max_results", 500),
        max_search_seconds=_positive(fs, "max_search_seconds", 10.0, kind=float),
        command_mode=mode,
        command_allow=frozenset(allow),
        shell=shell,
        default_timeout_seconds=default_timeout,
        max_timeout_seconds=max_timeout,
        max_output_bytes=_positive(cmds, "max_output_bytes", 64 * 1024),
        max_sessions=_positive(cmds, "max_sessions", 4),
        max_session_seconds=_positive(cmds, "max_session_seconds", 3600.0, kind=float),
        env_strip=_str_list(cmds, "env_strip", DEFAULT_ENV_STRIP),
        list_processes=bool(procs.get("list", True)),
        process_command_lines=procs.get("command_lines", False) is True,
        allow_kill=bool(procs.get("allow_kill", False)),
        delete_mode=delete_mode,
        empty_trash=empty_trash,
        max_delete_entries=_positive(fs, "max_delete_entries", 10_000),
        max_document_bytes=_positive(fs, "max_document_bytes", 20 * 1024 * 1024),
        desktop_observe=desktop_cfg.get("observe", False) is True,
        desktop=desktop_policy,
        remote_desktop=remote_desktop,
        clipboard=clipboard,
        browser=browser_policy,
        media_discover=media_cfg.get("discover", False) is True,
        hardware_discover=hardware_cfg.get("discover", True) is not False,
        hardware_control=hardware_cfg.get("control", False) is True,
        services=services,
        logs=logs,
        registry=registry,
        scheduled_tasks=scheduled_tasks,
        crash=crash,
        backup=backup,
        windows=windows,
        direct_enabled=direct_enabled,
        direct_networks=direct_networks,
        direct_tailscale=direct_tailscale,
        wake_relay=wake_cfg.get("relay", False) is True,
        private_roots=_backup_helper_folder(),
    )
    return policy
