"""Which scopes a tool call needs, and the device's own check of them.

Shared by the gateway (``server.py``) and the device agent (``remote/agent.py``), so both resolve a
call's requirements with the same function. This module has no FastMCP dependency, so an agent can
import it.

Two independent checks use it:

* The gateway authorizes a call against the caller's token, OAuth grant, the remote-scope cap and
  the device's registry record, then sends the scopes it authorized along with the call.
* The device (:func:`host_authorize`) resolves the call's requirements again from the tool and its
  arguments, and refuses it unless every required scope is both within the device's own scope
  ceiling (``scopes`` in ``agent.yaml``, owner-controlled and never set by the gateway) and among the
  scopes the gateway authorized. A gateway that skips a check, disagrees about a requirement, or is
  compromised can therefore never get more on a device than that device's owner allows.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .dispatch import (
    ACCESS_END_TOOL,
    ACCESS_REQUEST_TOOL,
    BACKUP_CREATE_TOOLS,
    BACKUP_READ_TOOLS,
    BACKUP_STATUS_TOOLS,
    BROWSER_ACT_TOOLS,
    BROWSER_OBSERVE_TOOLS,
    BROWSER_TABS_TOOL,
    COMMAND_TOOLS,
    DIRECT_READ_TOOLS,
    DIRECT_WRITE_TOOLS,
    DELETE_TOOL,
    CAPTURE_TOOL,
    LIVE_ACT_TOOL,
    LIVE_TOOL,
    CLIPBOARD_IMAGE_TOOL,
    CLIPBOARD_INFO_TOOL,
    CLIPBOARD_TEXT_TOOL,
    DESKTOP_LOCK_TOOL,
    DESKTOP_TOOLS,
    DOCUMENT_READ_TOOLS,
    DOCUMENT_WRITE_TOOLS,
    HARDWARE_CONTROL_TOOLS,
    HARDWARE_READ_TOOLS,
    LOG_TOOL,
    MEDIA_TOOLS,
    REGISTRY_READ_TOOL,
    REGISTRY_WRITE_TOOL,
    TASK_READ_TOOL,
    TASK_WRITE_TOOLS,
    CRASH_READ_TOOL,
    CRASH_LOG_TOOLS,
    DUMP_TOOL,
    DUPLICATE_SAVE_TOOL,
    DUPLICATE_READ_TOOLS,
    DUPLICATE_SCAN_TOOLS,
    PROCESS_KILL_TOOL,
    PROCESS_LIST_TOOL,
    READ_TOOLS,
    SERVICE_CONFIGURE_TOOL,
    SERVICE_READ_TOOLS,
    SERVICE_START_TOOLS,
    SERVICE_STOP_TOOL,
    TRASH_READ_TOOL,
    TRASH_EMPTY_TOOL,
    TRASH_RESTORE_TOOL,
    WAKE_RELAY_TOOL,
    WRITE_TOOLS,
)
from .browser import normalize_tab_action
from .consent import normalize_level, normalize_mode
from .logs import normalize_log
from .policy import PolicyError, PolicyViolation
from .scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_ADMIN_WRITE,
    SCOPE_BACKUP_CREATE,
    SCOPE_BACKUP_READ,
    SCOPE_BROWSER_ACT,
    SCOPE_BROWSER_OBSERVE,
    SCOPE_CLIPBOARD_OBSERVE,
    SCOPE_CLIPBOARD_READ_IMAGE,
    SCOPE_CLIPBOARD_READ_TEXT,
    SCOPE_DESKTOP_ACT,
    SCOPE_DESKTOP_APP_ACT,
    SCOPE_DESKTOP_APP_CAPTURE,
    SCOPE_DESKTOP_CAPTURE,
    SCOPE_DESKTOP_LIVE,
    SCOPE_DESKTOP_CONSENT_REQUEST,
    SCOPE_DESKTOP_LOCK,
    SCOPE_DESKTOP_OBSERVE,
    SCOPE_LOGS_READ,
    SCOPE_LOGS_SECURITY,
    SCOPE_EXECUTE,
    SCOPE_MEDIA_DISCOVER,
    SCOPE_PROCESS,
    SCOPE_READ,
    SCOPE_REGISTRY_READ,
    SCOPE_DIAGNOSTICS_CRASH,
    SCOPE_DUPLICATE_SCAN,
    SCOPE_WRITE,
)

LIST_DEVICES_TOOL = "list_devices"
# Gateway tools that copy files between devices (computer/copyjobs.py). They name no single device:
# each device call they make is authorized on its own, read on the source and write on the destination.
COPY_TOOL_SCOPES: dict[str, tuple[str, ...]] = {
    "copy_file": ("computer:read", "computer:write"),
    "sync_folders": ("computer:read", "computer:write"),
    "copy_status": ("computer:read",),
    "copy_cancel": ("computer:write",),
    "copy_resume": ("computer:read", "computer:write"),
}
# The gateway tool that wakes an offline computer through a relay on its LAN (computer/wake.py). Like the copy
# tools it names no device it runs on: the caller needs computer:execute on the computer being woken.
WAKE_TOOL = "wake_device"
GATEWAY_TOOLS = frozenset({LIST_DEVICES_TOOL, WAKE_TOOL, *COPY_TOOL_SCOPES})

_BASE_SCOPE: dict[str, str] = {
    **{name: SCOPE_READ for name in READ_TOOLS | DOCUMENT_READ_TOOLS},
    PROCESS_LIST_TOOL: SCOPE_READ,
    **{name: SCOPE_DESKTOP_OBSERVE for name in DESKTOP_TOOLS},
    # Screen content needs its own scope, which no existing grant has (phase 2, milestone 2.3).
    CAPTURE_TOOL: SCOPE_DESKTOP_APP_CAPTURE,
    # Whoever may ask for access may always give it back, so this needs nothing that asking doesn't.
    ACCESS_END_TOOL: SCOPE_DESKTOP_CONSENT_REQUEST,
    # Locking changes the person's session, so it needs its own scope, which no existing grant has.
    DESKTOP_LOCK_TOOL: SCOPE_DESKTOP_LOCK,
    # Native Python Playwright browser scopes (independent of computer:execute; never in LEGACY_SCOPES).
    **{name: SCOPE_BROWSER_OBSERVE for name in BROWSER_OBSERVE_TOOLS | {BROWSER_TABS_TOOL}},
    **{name: SCOPE_BROWSER_ACT for name in BROWSER_ACT_TOOLS},
    **{name: SCOPE_MEDIA_DISCOVER for name in MEDIA_TOOLS},
    **{name: SCOPE_READ for name in HARDWARE_READ_TOOLS},
    # Enabling or disabling a device is what a command could already do, so it takes the same scope.
    **{name: SCOPE_EXECUTE for name in HARDWARE_CONTROL_TOOLS},
    # Waking a computer needs what shutting it down or restarting it already needs. The relay's packet is
    # sent on the gateway's authority, but only to a device whose registry record and ceiling allow execute.
    WAKE_TOOL: SCOPE_EXECUTE,
    WAKE_RELAY_TOOL: SCOPE_EXECUTE,
    LIST_DEVICES_TOOL: SCOPE_READ,
    TRASH_READ_TOOL: SCOPE_READ,
    **{name: SCOPE_WRITE for name in WRITE_TOOLS | DOCUMENT_WRITE_TOOLS},
    DELETE_TOOL: SCOPE_WRITE,
    TRASH_RESTORE_TOOL: SCOPE_WRITE,
    # Permanent, but only where the device's owner set filesystem.empty_trash: true.
    TRASH_EMPTY_TOOL: SCOPE_WRITE,
    **{name: SCOPE_EXECUTE for name in COMMAND_TOOLS},
    PROCESS_KILL_TOOL: SCOPE_PROCESS,
    **{name: SCOPE_READ for name in SERVICE_READ_TOOLS},
    # Stopping an approved service needs admin:write alone (docs/phase-1-system-admin-design.md,
    # "Authorization matrix"); starting one or changing its configuration also needs computer:execute.
    SERVICE_STOP_TOOL: SCOPE_ADMIN_WRITE,
    # read_logs needs logs:read; the security log also needs logs:security (ARGUMENT_SCOPES below).
    LOG_TOOL: SCOPE_LOGS_READ,
    REGISTRY_READ_TOOL: SCOPE_REGISTRY_READ,
    TASK_READ_TOOL: SCOPE_READ,
    # Crash records (milestone 1.7a): boot history under computer:read, crash records under logs:read.
    CRASH_READ_TOOL: SCOPE_READ,
    **{name: SCOPE_LOGS_READ for name in CRASH_LOG_TOOLS},
    # Disk backups (docs/disk-backup-design.md): scopes no existing grant has.
    **{name: SCOPE_BACKUP_READ for name in BACKUP_READ_TOOLS | BACKUP_STATUS_TOOLS},
    **{name: SCOPE_BACKUP_CREATE for name in BACKUP_CREATE_TOOLS},
    # A duplicate report names files its reader could list and compare anyway.
    **{name: SCOPE_READ for name in DUPLICATE_READ_TOOLS},
    # The clipboard (docs/clipboard-design.md): scopes no existing grant has.
    CLIPBOARD_INFO_TOOL: SCOPE_CLIPBOARD_OBSERVE,
    CLIPBOARD_IMAGE_TOOL: SCOPE_CLIPBOARD_READ_IMAGE,
    CLIPBOARD_TEXT_TOOL: SCOPE_CLIPBOARD_READ_TEXT,
    **{name: SCOPE_READ for name in DIRECT_READ_TOOLS},
    **{name: SCOPE_WRITE for name in DIRECT_WRITE_TOOLS},
}

ScopeSpec = str | tuple[str, ...] | None
"""A required scope as an authorizer receives it: one scope, several (all required), or None."""

_MULTI_SCOPE: dict[str, tuple[str, ...]] = {
    **{name: (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE) for name in SERVICE_START_TOOLS},
    SERVICE_CONFIGURE_TOOL: (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE),
    # Writing the registry can start programs (Run keys, Image File Execution Options, service ImagePath).
    REGISTRY_WRITE_TOOL: (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE),
    # A scheduled task runs a program.
    **{name: (SCOPE_ADMIN_WRITE, SCOPE_EXECUTE) for name in TASK_WRITE_TOOLS},
    # Putting a prompt on someone's screen, plus what it asks for: viewing only, until milestone 2.4.
    ACCESS_REQUEST_TOOL: (SCOPE_DESKTOP_CONSENT_REQUEST, SCOPE_DESKTOP_APP_CAPTURE),
    # The whole desktop adds to application access (docs/phase-2-desktop-design.md); watching it live adds to that.
    LIVE_TOOL: (SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CAPTURE, SCOPE_DESKTOP_LIVE),
    # Acting on the desktop is executing: keyboard input can start any program. And nobody acts on what they can't see.
    LIVE_ACT_TOOL: (SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CAPTURE, SCOPE_DESKTOP_LIVE, SCOPE_DESKTOP_APP_ACT,
                    SCOPE_DESKTOP_ACT, SCOPE_EXECUTE),
    # A scan reads for the caller, and can keep a disk busy for hours, so the owner chooses who may start one.
    **{name: (SCOPE_READ, SCOPE_DUPLICATE_SCAN) for name in DUPLICATE_SCAN_TOOLS},
    # The report names files the caller must be allowed to read, and is written as a new file.
    DUPLICATE_SAVE_TOOL: (SCOPE_READ, SCOPE_WRITE),
    # Dump analysis reads memory, and its findings include what the crash records show (addendum).
    DUMP_TOOL: (SCOPE_DIAGNOSTICS_CRASH, SCOPE_LOGS_READ),
}

TOOL_SCOPES: dict[str, tuple[str, ...]] = {
    **{name: (scope,) for name, scope in _BASE_SCOPE.items()},
    **_MULTI_SCOPE,
    **COPY_TOOL_SCOPES,
}
"""Each built-in tool's *base* scopes: every call needs all of them, on the device it targets.

Look tools up with :func:`tool_scopes`, never by indexing: a name this side does not know (one a
newer agent reports, say) must be denied, not raise.
"""


@dataclass(frozen=True)
class ArgumentRule:
    """Extra scopes a tool needs for some values of one argument (``logs:security`` for ``log="security"``).

    The value is authorized as ``normalize(value)``, and that exact value is written back into the
    call before it runs, on the gateway and again on the device, so authorization and execution always
    see the same argument. ``normalize`` must return the canonical value of the tool's declared type,
    must be idempotent, and must raise (ValueError, TypeError) for anything it does not accept; the call
    is then denied. When the argument is absent, ``default`` (the tool's own default) is normalized,
    authorized and written in explicitly.
    """

    field: str
    normalize: Callable[[Any], Any]
    scopes: Callable[[Any], tuple[str, ...]]
    default: Any = None


def _log_scopes(log: str) -> tuple[str, ...]:
    return (SCOPE_LOGS_SECURITY,) if log == "security" else ()


def _tab_scopes(action: str) -> tuple[str, ...]:
    return (SCOPE_BROWSER_ACT,) if action != "list" else ()


def _level_scopes(level: str) -> tuple[str, ...]:
    return (SCOPE_DESKTOP_CAPTURE, SCOPE_DESKTOP_LIVE) if level == "desktop" else ()


def _mode_scopes(mode: str) -> tuple[str, ...]:
    return (SCOPE_DESKTOP_APP_ACT, SCOPE_DESKTOP_ACT, SCOPE_EXECUTE) if mode == "control" else ()


ARGUMENT_SCOPES: dict[str, ArgumentRule | tuple[ArgumentRule, ...]] = {
    # Asking to watch the whole desktop needs the scopes for watching it, and asking for control those for control.
    ACCESS_REQUEST_TOOL: (
        ArgumentRule(field="level", normalize=normalize_level, scopes=_level_scopes, default="application"),
        ArgumentRule(field="mode", normalize=normalize_mode, scopes=_mode_scopes, default="view"),
    ),
    # Every spelling of "security" normalizes to it, so none reads the security log on logs:read alone.
    LOG_TOOL: ArgumentRule(field="log", normalize=normalize_log, scopes=_log_scopes, default="system"),
    # browser_tabs list needs browser:observe; new/select/close also require browser:act.
    BROWSER_TABS_TOOL: ArgumentRule(
        field="action", normalize=normalize_tab_action, scopes=_tab_scopes, default="list"
    ),
}
"""Argument rules by tool. A tool is listed by its base scopes alone; a call that needs an argument
scope the caller lacks is denied at the gateway before it reaches a device, and again by the device
(docs/phase-1-system-admin-design.md, "Catalogue visibility")."""

HOST_SCOPE_ENFORCEMENT = True
"""Device engines independently enforce every call's scopes, including multi-scope and argument-scope
requirements (:func:`host_authorize`, milestone 1.1b). This is what allows a tool to need more than one
base scope or to have an entry in ARGUMENT_SCOPES."""


def tool_scopes(tool: str) -> tuple[str, ...]:
    """The base scopes of built-in ``tool``; empty (never authorized) when it is not known here."""
    return TOOL_SCOPES.get(tool, ())


def resolve_call(
    tool: str, arguments: Mapping[str, Any] | None = None
) -> tuple[tuple[str, ...], dict[str, Any]]:
    """The scopes a call of ``tool`` with ``arguments`` needs, and the normalized arguments to run it with.

    Returns ``(scopes, updates)``: the base scopes plus any argument scopes, and the argument values
    the call must be given (the normalized value of a rule's field). Empty scopes mean the call
    cannot be authorized: an unknown tool, a value the rule rejects, a rule that fails, or a rule
    naming an unknown scope. A broken rule never widens access.
    """
    base = tool_scopes(tool)
    rule = ARGUMENT_SCOPES.get(tool)
    if not base or rule is None:
        return base, {}
    extra: tuple[str, ...] = ()
    updates: dict[str, Any] = {}
    try:
        for each in rule if isinstance(rule, tuple) else (rule,):
            raw = arguments.get(each.field, each.default) if arguments else each.default
            updates[each.field] = each.normalize(raw)
            extra += tuple(each.scopes(updates[each.field]))
    except Exception:  # noqa: BLE001 -- a rejected value or broken rule denies
        return (), {}
    if any(s not in ALL_SCOPES for s in extra):
        return (), {}
    return tuple(dict.fromkeys((*base, *extra))), updates


def required_scopes(tool: str, arguments: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """Every scope a call of ``tool`` with ``arguments`` needs (see :func:`resolve_call`)."""
    return resolve_call(tool, arguments)[0]


def as_scopes(scope: ScopeSpec) -> tuple[str, ...]:
    """``scope`` as a tuple: one scope becomes a 1-tuple, None an empty tuple."""
    if scope is None:
        return ()
    return (scope,) if isinstance(scope, str) else tuple(scope)


# ------------------------------------------------------------------ the device's own check


class HostScopeDenied(PolicyViolation):
    """The device refused a call on its own scope check, whatever the gateway decided."""


def load_host_scopes(value: Any) -> frozenset[str]:
    """The device's scope ceiling from its config (``scopes`` in ``agent.yaml``).

    Absent means :data:`LEGACY_SCOPES`, so an upgraded agent keeps exactly the scopes it had and a
    scope added later must be listed by the device's owner. An unknown name is a configuration error,
    never ignored, so a typo cannot silently narrow or widen what the device allows.
    """
    if value is None:
        return frozenset(LEGACY_SCOPES)
    if not isinstance(value, list) or not all(isinstance(s, str) for s in value):
        raise PolicyError("scopes must be a list of scope names")
    unknown = sorted(set(value) - set(ALL_SCOPES))
    if unknown:
        raise PolicyError(f"scopes: unknown scope(s) {', '.join(unknown)}; known: {', '.join(ALL_SCOPES)}")
    return frozenset(value)


def host_allows(scopes: Iterable[str], ceiling: Collection[str]) -> bool:
    """Whether every one of ``scopes`` is within the device's ceiling (an empty requirement never is)."""
    needs = tuple(scopes)
    return bool(needs) and all(s in ceiling for s in needs)


# Tools added after devices began checking scopes themselves that need only a legacy scope: no gateway that
# sends no authorized scopes ever offered them, so a device never runs them for one.
EXPLICIT_LEGACY_SCOPE_TOOLS = frozenset({"get_desktop_session"}) | DUPLICATE_READ_TOOLS


def needs_explicit_authorization(tool: str, needs: tuple[str, ...] | None = None) -> bool:
    """Whether a call of ``tool`` (requiring ``needs``; a built-in's base scopes by default) may only run
    with the gateway's explicit authorization.

    Only a tool needing exactly one scope, from :data:`LEGACY_SCOPES`, with no argument rule, is exempt:
    the tools that existed before devices checked scopes themselves. Anything needing more than one
    scope, a scope added since, or governed by an argument rule is never sent to an agent that does not
    check scopes itself, and an agent never runs it for a gateway that sends no authorized scopes.
    """
    needs = tool_scopes(tool) if needs is None else needs
    return (len(needs) != 1 or needs[0] not in LEGACY_SCOPES or tool in ARGUMENT_SCOPES
            or tool in EXPLICIT_LEGACY_SCOPE_TOOLS)


def check_authorization(needs: tuple[str, ...], authorized: Any) -> None:
    """Raise ValueError unless ``authorized`` is a well-formed list of scopes holding every one of ``needs``.

    Missing, malformed, empty or insufficient authorization metadata all fail, as does an empty
    requirement (a tool whose requirements cannot be resolved).
    """
    if not needs:
        raise ValueError("its requirements cannot be resolved")
    if not isinstance(authorized, (tuple, list, frozenset, set)) or not all(isinstance(s, str) for s in authorized):
        raise ValueError("it carries no valid authorization")
    missing = [s for s in needs if s not in authorized]
    if missing:
        raise ValueError(f"its authorization does not include {', '.join(missing)}")


def host_authorize(
    tool: str,
    arguments: Mapping[str, Any],
    *,
    ceiling: Collection[str],
    authorized: Collection[str] | None,
    federated_scope: str | None = None,
) -> dict[str, Any]:
    """The device's own authorization of a call; returns the normalized arguments to run it with.

    ``federated_scope`` is the scope this device's config gives a federated tool (None for a built-in
    tool, whose requirements are resolved here from ``tool`` and ``arguments``). ``ceiling`` is the
    device's scope ceiling. ``authorized`` is the set of scopes the gateway says it authorized for this
    call, or None when the gateway predates sending them. Then only a tool needing a single scope with
    no argument rule may run, within the ceiling (compatibility with existing tools only).

    Raises :class:`HostScopeDenied` unless every required scope is in ``ceiling`` and in
    ``authorized``. Nothing here trusts the gateway's view of what the call *needs*; what the *caller*
    holds is the gateway's assertion (see the trust boundary in docs/phase-1-system-admin-design.md).
    """
    if federated_scope is not None:
        needs, updates = (federated_scope,), {}
    else:
        needs, updates = resolve_call(tool, arguments)
    if not needs:
        raise HostScopeDenied(f"Tool '{tool}' is not available on this device.")
    outside = [s for s in needs if s not in ceiling]
    if outside:
        raise HostScopeDenied(
            f"This device's own scope policy does not allow '{tool}' (needs {', '.join(outside)})."
        )
    if authorized is None:
        if needs_explicit_authorization(tool, needs):
            raise HostScopeDenied(
                f"'{tool}' needs explicit authorization from the gateway, which this gateway does not send."
            )
    else:
        unauthorized = [s for s in needs if s not in authorized]
        if unauthorized:
            raise HostScopeDenied(
                f"The gateway did not authorize '{tool}' for every scope it needs on this device "
                f"(missing {', '.join(unauthorized)})."
            )
    return updates


def wire_scopes(value: Any) -> tuple[str, ...] | None:
    """The authorized scopes a call message carries, or None when it carries none or they are malformed."""
    if not isinstance(value, list) or len(value) > len(ALL_SCOPES) or not all(isinstance(s, str) for s in value):
        return None
    return tuple(value)
