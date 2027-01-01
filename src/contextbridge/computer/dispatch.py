"""The computer engine: one tool-call entry point shared by every device.

The gateway's ``local`` device and each remote agent build an :class:`Engine`
from their own :class:`ComputerPolicy` and run tool calls through
:meth:`Engine.execute`. Arguments are validated against the handler signatures,
so an agent never trusts the shape of what the gateway sends.
"""

from __future__ import annotations

import importlib.util
import threading
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

from pydantic import ValidationError, validate_call

from . import (
    backup,
    backup_jobs,
    browser,
    capture,
    clipboard,
    clipboard_access,
    commands,
    consent,
    crash,
    dumps,
    desktop,
    documents,
    duplicates,
    files,
    hardware,
    live,
    logs,
    media,
    registry,
    services,
    tasks,
    transfer,
    trash,
    wake,
)
from .audit import digest_args, mark_started
from .commands import ExitCallback, SessionManager
from .federation import MAX_ARGUMENT_BYTES, FederatedTool, Federation, McpServerConfig
from .policy import ComputerPolicy, PolicyError, PolicyViolation
from .scopes import (
    SCOPE_CLIPBOARD_READ_TEXT,
    SCOPE_DESKTOP_ACT,
    SCOPE_DESKTOP_APP_ACT,
    SCOPE_DESKTOP_APP_CAPTURE,
    SCOPE_DESKTOP_CAPTURE,
    SCOPE_DESKTOP_CONSENT_REQUEST,
    SCOPE_DESKTOP_LIVE,
)
from .system import system_info

# Binary transfer (see transfer.py): downloads need read, uploads write. An agent that predates them does
# not list them, which is how a gateway or dashboard tells whether a device can transfer files.
TRANSFER_READ_TOOLS = frozenset({"file_checksum", "read_file_bytes"})
TRANSFER_WRITE_TOOLS = frozenset({"upload_begin", "upload_chunk", "upload_status", "upload_commit", "upload_cancel"})
# Direct device-to-device transfers (direct.py): offered only where the device's policy enables them, and
# reached only from gateway copy jobs. direct_listen writes into an upload session, so it carries the
# upload's owner like the upload tools do.
DIRECT_READ_TOOLS = frozenset({"direct_prepare", "direct_send", "direct_status", "direct_abort", "direct_renew_source"})
DIRECT_WRITE_TOOLS = frozenset({"direct_listen", "direct_renew_receiver"})
DIRECT_TOOLS = DIRECT_READ_TOOLS | DIRECT_WRITE_TOOLS
# Native Python Playwright browser tools (browser.py): disabled by default; per-(principal, grant) isolated.
BROWSER_TABS_TOOL = "browser_tabs"
BROWSER_SCREENSHOT_TOOL = "browser_take_screenshot"
BROWSER_OBSERVE_TOOLS = frozenset({"browser_snapshot", BROWSER_SCREENSHOT_TOOL})
BROWSER_ACT_TOOLS = frozenset({"browser_navigate", "browser_click", "browser_type", "browser_press_key", "browser_close"})
BROWSER_TOOLS = BROWSER_OBSERVE_TOOLS | BROWSER_ACT_TOOLS | {BROWSER_TABS_TOOL}
CAPTURE_TOOL = "capture_screen"
# Watching the whole screen live over WebRTC (live.py). On a device the call sets the connection up.
LIVE_TOOL = "live_view"
# The mouse and keyboard in a live view (live_input.py). Actions travel over that connection, never as a call to a device.
LIVE_ACT_TOOL = "live_act"
# Consent from the person at the computer (consent.py): asking for an access session, and giving it back.
ACCESS_REQUEST_TOOL = "request_desktop_access"
ACCESS_END_TOOL = "end_desktop_access"
# Tools tied to one client's access session, offered together.
ACCESS_TOOLS = frozenset({CAPTURE_TOOL, LIVE_TOOL, LIVE_ACT_TOOL, ACCESS_REQUEST_TOOL, ACCESS_END_TOOL})
# Copied text, handed over once the person at the computer allows it (clipboard_access.py).
CLIPBOARD_TEXT_TOOL = "read_clipboard_text"
# Tools that put a prompt on the computer's screen: their calls name the client, and its grant owns what is allowed.
PROMPTING_TOOLS = ACCESS_TOOLS | {CLIPBOARD_TEXT_TOOL}
# Scopes no federated tool may use where capture is on: their use depends on that session.
CONSENT_SCOPES = frozenset({SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST, SCOPE_DESKTOP_CAPTURE,
                            SCOPE_DESKTOP_LIVE, SCOPE_DESKTOP_APP_ACT, SCOPE_DESKTOP_ACT})
# Sends a Wake-on-LAN packet for the gateway's wake_device (wake.py): offered only where the device's policy
# opts in (wake.relay), and called only by the gateway, with a configured target's values.
WAKE_RELAY_TOOL = wake.RELAY_TOOL
# Device tools only the gateway calls; never offered to, or callable by, MCP clients.
INTERNAL_TOOLS = DIRECT_TOOLS | {WAKE_RELAY_TOOL}
OWNED_TOOLS = TRANSFER_WRITE_TOOLS | DIRECT_WRITE_TOOLS | BROWSER_TOOLS | PROMPTING_TOOLS
READ_TOOLS = frozenset(
    {"list_directory", "read_file", "get_file_info", "search_files", "search_code", "get_system_info"}
) | TRANSFER_READ_TOOLS
WRITE_TOOLS = frozenset({"write_file", "edit_block", "create_directory", "move_file"}) | TRANSFER_WRITE_TOOLS
COMMAND_TOOLS = frozenset(
    {"run_command", "start_process", "read_process_output", "interact_with_process", "force_terminate", "list_sessions"}
)
DESKTOP_READ_TOOLS = frozenset({"list_windows", "get_desktop_session"})
DESKTOP_LOCK_TOOL = "lock_screen"
DESKTOP_TOOLS = DESKTOP_READ_TOOLS | {DESKTOP_LOCK_TOOL}
MEDIA_TOOLS = frozenset({"media_inventory"})
HARDWARE_READ_TOOLS = frozenset({"list_hardware", "list_disks", "list_volumes", "list_drivers", "list_memory", "list_gpus",
                                 "get_disk_health"})
HARDWARE_CONTROL_TOOLS = frozenset({"enable_device", "disable_device"})
PROCESS_LIST_TOOL = "list_processes"
PROCESS_KILL_TOOL = "kill_process"
DOCUMENT_READ_TOOLS = frozenset({"read_document"})
DOCUMENT_WRITE_TOOLS = frozenset({"write_document", "edit_document", "write_spreadsheet", "edit_pdf"})
DELETE_TOOL = "delete_file"
TRASH_READ_TOOL = "list_deleted"
TRASH_RESTORE_TOOL = "restore_deleted"
TRASH_EMPTY_TOOL = "empty_trash"
SERVICE_READ_TOOLS = frozenset({"list_services", "get_service"})
SERVICE_STOP_TOOL = "stop_service"
SERVICE_START_TOOLS = frozenset({"start_service", "restart_service"})
SERVICE_CONFIGURE_TOOL = "set_service_start_type"
SERVICE_CONTROL_TOOLS = SERVICE_START_TOOLS | {SERVICE_STOP_TOOL}
SERVICE_TOOLS = SERVICE_READ_TOOLS | SERVICE_CONTROL_TOOLS | {SERVICE_CONFIGURE_TOOL}
LOG_TOOL = "read_logs"
REGISTRY_READ_TOOL = "read_registry"
REGISTRY_WRITE_TOOL = "write_registry"
REGISTRY_TOOLS = frozenset({REGISTRY_READ_TOOL, REGISTRY_WRITE_TOOL})
TASK_READ_TOOL = "list_scheduled_tasks"
TASK_WRITE_TOOLS = frozenset({"create_scheduled_task", "delete_scheduled_task"})
TASK_TOOLS = TASK_WRITE_TOOLS | {TASK_READ_TOOL}
CRASH_READ_TOOL = "get_reboot_history"
CRASH_LOG_TOOLS = frozenset({"list_system_crashes", "get_crash_details", "get_system_reliability"})
DUMP_TOOL = "analyze_crash_dump"
CRASH_TOOLS = CRASH_LOG_TOOLS | {CRASH_READ_TOOL, DUMP_TOOL}
# Disk backups (backup.py): offered only where the device's policy names a repository.
BACKUP_READ_TOOLS = frozenset({"backup_plan", "backup_list", "backup_get"})
# Starting and following one (backup_jobs.py): only where the policy also sets backup.create.
BACKUP_STATUS_TOOLS = frozenset({"backup_status", "backup_verify"})
BACKUP_CREATE_TOOL = "backup_create"
BACKUP_CREATE_TOOLS = frozenset({BACKUP_CREATE_TOOL, "backup_cancel"})
# Duplicate files (duplicates.py): background scans that only read. Saving a report writes one new file.
DUPLICATE_READ_TOOLS = frozenset({"get_duplicate_scan_status", "get_duplicate_report"})
DUPLICATE_SCAN_TOOLS = frozenset({"start_duplicate_scan", "resume_duplicate_scan", "stop_duplicate_scan"})
DUPLICATE_TOOLS = DUPLICATE_READ_TOOLS | DUPLICATE_SCAN_TOOLS
DUPLICATE_SAVE_TOOL = "save_duplicate_report"
# The clipboard (clipboard.py): offered only where the device's policy turns each on.
CLIPBOARD_INFO_TOOL = "get_clipboard_info"
CLIPBOARD_IMAGE_TOOL = "read_clipboard_image"
CLIPBOARD_TOOLS = frozenset({CLIPBOARD_INFO_TOOL, CLIPBOARD_IMAGE_TOOL, CLIPBOARD_TEXT_TOOL})
ENGINE_TOOLS = (
    READ_TOOLS | WRITE_TOOLS | COMMAND_TOOLS | DESKTOP_TOOLS | ACCESS_TOOLS | MEDIA_TOOLS
    | HARDWARE_READ_TOOLS | HARDWARE_CONTROL_TOOLS | DOCUMENT_READ_TOOLS | DOCUMENT_WRITE_TOOLS
    | SERVICE_TOOLS | {LOG_TOOL} | REGISTRY_TOOLS | TASK_TOOLS | CRASH_TOOLS | BROWSER_TOOLS
    | BACKUP_READ_TOOLS | BACKUP_CREATE_TOOLS | BACKUP_STATUS_TOOLS | DUPLICATE_TOOLS | {DUPLICATE_SAVE_TOOL}
    | CLIPBOARD_TOOLS
    | {PROCESS_LIST_TOOL, PROCESS_KILL_TOOL, DELETE_TOOL, TRASH_READ_TOOL, TRASH_RESTORE_TOOL, TRASH_EMPTY_TOOL}
    | INTERNAL_TOOLS
)
# Names a federated tool may never take: every built-in tool, including the gateway's own.
RESERVED_TOOL_NAMES = ENGINE_TOOLS | {"list_devices"}
_DOCUMENT_LIBRARIES = ("pypdf", "docx", "openpyxl", "reportlab")

def documents_available() -> bool:
    return all(importlib.util.find_spec(name) is not None for name in _DOCUMENT_LIBRARIES)


def browser_available() -> bool:
    return importlib.util.find_spec("playwright") is not None


def check_federation(servers: tuple[McpServerConfig, ...], policy: ComputerPolicy) -> None:
    """Refuse a federated tool that would show the screen, or copied text, without the consent the built-in tools need."""
    if policy.clipboard.read_text:
        for server in servers:
            if SCOPE_CLIPBOARD_READ_TEXT in {server.scope, *server.tool_scopes.values()}:
                raise PolicyError(f"mcp_servers.{server.name}: {SCOPE_CLIPBOARD_READ_TEXT} needs the consent of the person "
                                  "at the computer, which a federated tool can't ask for; use another scope or turn "
                                  "clipboard.read_text off")
    if policy.desktop.capture == "off" and not policy.desktop.live.enabled:
        return
    for server in servers:
        guarded = sorted({server.scope, *server.tool_scopes.values()} & CONSENT_SCOPES)
        if guarded:
            raise PolicyError(f"mcp_servers.{server.name}: {', '.join(guarded)} needs the consent of the person at the "
                              "computer, which a federated tool can't ask for; use another scope or turn "
                              "desktop.capture and desktop.live off")


def build_federation(servers: tuple[McpServerConfig, ...], policy: ComputerPolicy) -> Federation | None:
    """A :class:`Federation` for this machine's ``mcp_servers`` (not yet started), or None."""
    if not servers:
        return None
    check_federation(servers, policy)
    return Federation(servers, env=policy.child_env(), reserved=RESERVED_TOOL_NAMES)


class InvalidArguments(ValueError):
    """Raised when a tool call's arguments do not match the tool's signature."""


def call_succeeded(tool: str, result: Any) -> bool:
    """Whether a call that returned normally achieved its goal (commands: exit 0, no timeout;
    federated tools: no error result)."""
    if tool == "run_command" and isinstance(result, dict):
        return result.get("exit_code") == 0 and not result.get("timed_out")
    if tool == ACCESS_REQUEST_TOOL and isinstance(result, dict):
        return result.get("decision") == "granted"
    if tool == CLIPBOARD_TEXT_TOOL and isinstance(result, dict):
        return result.get("decision") == "released"
    if tool in TASK_WRITE_TOOLS | {REGISTRY_WRITE_TOOL} and isinstance(result, dict):
        return result.get("outcome") == "completed"
    if tool in SERVICE_CONTROL_TOOLS | {SERVICE_CONFIGURE_TOOL} and isinstance(result, dict):
        return result.get("outcome") == "completed" and result.get("succeeded") is True
    if tool not in ENGINE_TOOLS and isinstance(result, dict):
        return result.get("is_error") is not True
    return True


def available_tools(policy: ComputerPolicy) -> frozenset[str]:
    """The exact tool surface ``policy`` permits."""
    names = set(READ_TOOLS | DUPLICATE_TOOLS)
    docs = documents_available()
    if docs:
        names |= DOCUMENT_READ_TOOLS
    if policy.can_write:
        names |= WRITE_TOOLS | {DUPLICATE_SAVE_TOOL}
        if docs:
            names |= DOCUMENT_WRITE_TOOLS
    if policy.can_delete:
        names.add(DELETE_TOOL)
        if policy.delete_mode == "trash":
            names |= {TRASH_READ_TOOL, TRASH_RESTORE_TOOL}
        if policy.can_empty_trash:
            names.add(TRASH_EMPTY_TOOL)
    if policy.commands_enabled:
        names |= COMMAND_TOOLS
    if policy.media_discover:
        names |= MEDIA_TOOLS
    if policy.desktop_observe:
        names |= DESKTOP_READ_TOOLS
        if policy.windows and desktop.lock_supported():
            names.add(DESKTOP_LOCK_TOOL)
    if policy.desktop.capture == "application" and policy.windows and capture.capture_supported():
        names |= ACCESS_TOOLS - {LIVE_TOOL, LIVE_ACT_TOOL}
    if policy.desktop.live.enabled and policy.windows and live.live_supported():
        names |= ACCESS_TOOLS - {CAPTURE_TOOL} - (frozenset() if policy.desktop.live.control else {LIVE_ACT_TOOL})
    if policy.browser.enabled and browser_available():
        names |= BROWSER_TOOLS - ({BROWSER_SCREENSHOT_TOOL} if not policy.browser.screenshots else set())
    if policy.hardware_discover:
        names |= HARDWARE_READ_TOOLS
    if policy.hardware_control and hardware.device_control_supported(policy):
        names |= HARDWARE_CONTROL_TOOLS
    if policy.list_processes:
        names.add(PROCESS_LIST_TOOL)
    if policy.allow_kill:
        names.add(PROCESS_KILL_TOOL)
    if policy.direct_enabled:
        names |= DIRECT_READ_TOOLS
        if policy.can_write:
            names |= DIRECT_WRITE_TOOLS
    if policy.wake_relay:
        names.add(WAKE_RELAY_TOOL)
    names |= service_tools(policy)
    if policy.logs.read and logs.supported(policy):
        names.add(LOG_TOOL)
    if registry.supported(policy):
        if policy.registry.read:
            names.add(REGISTRY_READ_TOOL)
        if policy.registry.write:
            names.add(REGISTRY_WRITE_TOOL)
    if policy.scheduled_tasks in ("read", "manage") and tasks.supported(policy):
        names.add(TASK_READ_TOOL)
    if policy.scheduled_tasks == "manage" and tasks.manage_supported(policy):
        names |= TASK_WRITE_TOOLS
    if policy.crash.enabled and crash.supported(policy):
        names |= CRASH_TOOLS - {DUMP_TOOL}
        if policy.crash.dump_analysis and dumps.supported(policy):
            names.add(DUMP_TOOL)
    if policy.backup.repositories:
        names |= BACKUP_READ_TOOLS
        if policy.backup.create:
            names |= BACKUP_CREATE_TOOLS | BACKUP_STATUS_TOOLS
    if policy.windows and clipboard.clipboard_supported():
        if policy.clipboard.observe:
            names.add(CLIPBOARD_INFO_TOOL)
        if policy.clipboard.read_image:
            names.add(CLIPBOARD_IMAGE_TOOL)
        if policy.clipboard.read_text:
            names.add(CLIPBOARD_TEXT_TOOL)
    return frozenset(names)


def service_tools(policy: ComputerPolicy) -> frozenset[str]:
    """The service tools ``admin.services`` enables, on a platform whose agent implements them."""
    svc = policy.services
    if not services.supported(policy):
        return frozenset()
    names: set[str] = set()
    if svc.read:
        names |= SERVICE_READ_TOOLS
    if svc.control:
        names |= SERVICE_CONTROL_TOOLS
        if svc.configure:
            names.add(SERVICE_CONFIGURE_TOOL)
    return frozenset(names)


class Engine:
    """Executes tool calls on this machine under ``policy``.

    ``federation`` adds the tools of MCP servers this machine's config runs (see
    :mod:`.federation`); they are listed in :attr:`federated`, not :attr:`tools`.
    """

    def __init__(
        self,
        policy: ComputerPolicy,
        *,
        on_exit: ExitCallback | None = None,
        federation: Federation | None = None,
        transfer_dir: Any = None,
        browser_worker_cmd: tuple[str, ...] | list[str] | None = None,
        consent_ui: consent.ConsentUI | None = None,
    ) -> None:
        state = Path(transfer_dir if transfer_dir is not None else transfer.default_state_dir()).resolve()
        self.policy = replace(policy, private_roots=policy.private_roots | {state})
        self.uploads = transfer.Uploads(self.policy, state)
        self.backups = backup_jobs.BackupJobs(self.policy)
        self.duplicates = duplicates.DuplicateScans(self.policy, state)
        self.direct: Any = None  # a DirectService, attached by an agent whose policy enables direct transfers
        self.browser = (
            browser.BrowserManager(self.policy.browser, state / "browser", worker_cmd=browser_worker_cmd)
            if self.policy.browser.enabled
            else None
        )
        tools = available_tools(policy)
        if self.policy.browser.enabled and browser_worker_cmd is not None:
            tools = tools | (BROWSER_TOOLS - ({BROWSER_SCREENSHOT_TOOL} if not self.policy.browser.screenshots else set()))
        self.tools = tools
        self.access: consent.DesktopAccess | None = None
        self.live: live.LiveSender | None = None
        self.clipboard: clipboard_access.ClipboardAccess | None = None
        if consent_ui is None and tools & {ACCESS_REQUEST_TOOL, CLIPBOARD_TEXT_TOOL}:
            from .consent_windows import WindowsConsentUI

            consent_ui = WindowsConsentUI()
        gate = threading.Lock()  # screen access and copied text never show two prompts at once
        if CLIPBOARD_TEXT_TOOL in tools:
            assert consent_ui is not None
            self.clipboard = clipboard_access.ClipboardAccess(
                self.policy.clipboard, clipboard.platform_clipboard, consent_ui, state=state, gate=gate)
        if ACCESS_REQUEST_TOOL in tools:
            assert consent_ui is not None
            self.access = consent.DesktopAccess(
                self.policy.desktop.consent, self.policy.desktop.applications, consent_ui, state=state,
                application=CAPTURE_TOOL in tools, live=LIVE_TOOL in tools, control=LIVE_ACT_TOOL in tools, gate=gate)
            if LIVE_TOOL in tools:
                shown = chooser(self.policy)
                self.live = live.LiveSender(self.policy.desktop, shown)
        self.sessions = SessionManager(policy, on_exit=on_exit) if policy.commands_enabled else None
        self.federation = federation

    @property
    def federated(self) -> dict[str, FederatedTool]:
        return self.federation.tools if self.federation is not None else {}

    def execute(self, tool: str, args: dict[str, Any] | None) -> dict[str, Any]:
        if tool not in self.tools:
            if self.federation is not None and tool in self.federation.tools:
                return self._execute_federated(tool, args)
            raise PolicyViolation(f"Tool '{tool}' is not enabled on this computer.")
        handler = _HANDLERS[tool]
        try:
            return handler(self, **(args or {}))
        except ValidationError as exc:
            if tool in BROWSER_TOOLS:
                # Never echo browser argument values (typed text, URL tokens) in validation errors.
                problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['type']}" for e in exc.errors())
            else:
                problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
            raise InvalidArguments(f"Invalid arguments for '{tool}': {problems}") from None

    def _execute_federated(self, tool: str, args: dict[str, Any] | None) -> dict[str, Any]:
        assert self.federation is not None
        arguments = args or {}
        if not isinstance(arguments, dict):
            raise InvalidArguments(f"Invalid arguments for '{tool}': expected an object")
        digest = digest_args(arguments)
        if digest["args_bytes"] > MAX_ARGUMENT_BYTES:
            raise InvalidArguments(f"Arguments for '{tool}' are larger than {MAX_ARGUMENT_BYTES // 1024} KB.")
        mark_started(mcp_server=self.federation.server_for(tool), **digest)
        return self.federation.call(tool, arguments)

    @property
    def _approvals(self) -> list[consent.DesktopAccess | clipboard_access.ClipboardAccess]:
        """What the person at the computer can have allowed: seeing the screen, reading copied text."""
        return [a for a in (self.access, self.clipboard) if a is not None]

    @property
    def prompt_open(self) -> bool:
        """Whether an AI's request is on the screen now; input from elsewhere is held back meanwhile."""
        return any(a.prompt_open for a in self._approvals)

    def fence_owner(self, owner_key: str) -> None:
        """Non-blocking fence preventing new or in-flight browser workers for ``owner_key``."""
        if self.browser is not None:
            self.browser.fence_owner(owner_key)
        for approvals in self._approvals:
            approvals.fence(owner_key)

    def revoke_owner(self, owner_key: str) -> bool:
        """Immediately fence and terminate browser state and desktop access owned by ``owner_key``."""
        for approvals in self._approvals:
            approvals.fence(owner_key)
        if self.browser is not None:
            return self.browser.revoke_owner(owner_key)
        return False

    def on_gateway_disconnected(self) -> int:
        """Stop managed browser workers and end desktop access when the gateway disconnects; returns how many
        browser workers were stopped."""
        for approvals in self._approvals:
            approvals.end_all("gateway_disconnected")
        if self.clipboard is not None:
            self.clipboard.advance(None)
        if self.browser is not None:
            return self.browser.on_gateway_disconnected()
        return 0

    def shutdown(self) -> None:
        self.duplicates.shutdown()
        for approvals in self._approvals:
            approvals.shutdown()
        if self.live is not None:
            self.live.shutdown()
        if self.browser is not None:
            self.browser.shutdown()
        if self.direct is not None:
            self.direct.shutdown()
        if self.sessions is not None:
            self.sessions.shutdown()
        if self.federation is not None:
            self.federation.close()


_HANDLERS: dict[str, Callable[..., dict[str, Any]]] = {}


def _handler(name: str):
    def register(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
        _HANDLERS[name] = validate_call(fn)
        return fn

    return register


@_handler("list_directory")
def _list_directory(engine: Any, path: str, depth: int = 1) -> dict[str, Any]:
    return files.list_directory(engine.policy, path, depth=depth)


@_handler("read_file")
def _read_file(engine: Any, path: str, offset: int = 0, length: int | None = None) -> dict[str, Any]:
    return files.read_file(engine.policy, path, offset=offset, length=length)


@_handler("file_checksum")
def _file_checksum(engine: Any, path: str, expect_modified_ns: int | None = None) -> dict[str, Any]:
    return transfer.file_checksum(engine.policy, path, expect_modified_ns=expect_modified_ns)


@_handler("read_file_bytes")
def _read_file_bytes(
    engine: Any, path: str, offset: int = 0, length: int | None = None, expect_modified_ns: int | None = None
) -> dict[str, Any]:
    return transfer.read_file_bytes(
        engine.policy, path, offset=offset, length=length, expect_modified_ns=expect_modified_ns
    )


@_handler("upload_begin")
def _upload_begin(
    engine: Any, path: str, size: int, overwrite: bool = False, sha256: str | None = None
) -> dict[str, Any]:
    return engine.uploads.begin(path, size, overwrite=overwrite, sha256=sha256)


@_handler("upload_chunk")
def _upload_chunk(engine: Any, transfer_id: str, offset: int, data: str, sha256: str | None = None) -> dict[str, Any]:
    _fence(engine, transfer_id)
    return engine.uploads.chunk(transfer_id, offset, data, sha256=sha256)


@_handler("upload_status")
def _upload_status(engine: Any, transfer_id: str) -> dict[str, Any]:
    return engine.uploads.status(transfer_id)


@_handler("upload_commit")
def _upload_commit(engine: Any, transfer_id: str, sha256: str | None = None) -> dict[str, Any]:
    _fence(engine, transfer_id)
    return engine.uploads.commit(transfer_id, sha256=sha256)


@_handler("upload_cancel")
def _upload_cancel(engine: Any, transfer_id: str) -> dict[str, Any]:
    _fence(engine, transfer_id)
    return engine.uploads.cancel(transfer_id)


def _fence(engine: Any, transfer_id: Any) -> None:
    """Receiver-side fencing: no relay write, commit or cancel while a direct transfer holds the upload."""
    if getattr(engine, "direct", None) is not None:
        engine.direct.fence(transfer_id)


def _direct(engine: Any) -> Any:
    if getattr(engine, "direct", None) is None:
        raise PolicyViolation("Direct transfers are not available on this device.")
    return engine.direct


@_handler("direct_prepare")
def _direct_prepare(engine: Any, ticket: dict[str, Any]) -> dict[str, Any]:
    return _direct(engine).prepare(ticket)


@_handler("direct_listen")
def _direct_listen(engine: Any, ticket: dict[str, Any], source_certificate: str) -> dict[str, Any]:
    return _direct(engine).listen(ticket, source_certificate)


@_handler("direct_send")
def _direct_send(engine: Any, ticket_id: str, endpoints: list[dict[str, Any]], receiver_certificate: str) -> dict[str, Any]:
    return _direct(engine).send(ticket_id, endpoints, receiver_certificate)


@_handler("direct_status")
def _direct_status(engine: Any, ticket_id: str) -> dict[str, Any]:
    return _direct(engine).status(ticket_id)


@_handler("direct_renew_source")
def _direct_renew_source(engine: Any, ticket_id: str) -> dict[str, Any]:
    return _direct(engine).renew(ticket_id, "source")


@_handler("direct_renew_receiver")
def _direct_renew_receiver(engine: Any, ticket_id: str) -> dict[str, Any]:
    return _direct(engine).renew(ticket_id, "receiver")


@_handler("direct_abort")
def _direct_abort(engine: Any, ticket_id: str) -> dict[str, Any]:
    return _direct(engine).abort(ticket_id)


@_handler(WAKE_RELAY_TOOL)
def _send_wake_packet(
    engine: Any,
    mac: str,
    broadcast: str = wake.LIMITED_BROADCAST,
    port: int = wake.DEFAULT_PORT,
    count: int = wake.PACKETS_PER_RELAY,
) -> dict[str, Any]:
    return wake.send_wake_packet(engine.policy, mac, broadcast=broadcast, port=port, count=count)


@_handler("get_file_info")
def _get_file_info(engine: Any, path: str) -> dict[str, Any]:
    return files.get_file_info(engine.policy, path)


@_handler("search_files")
def _search_files(engine: Any, path: str, pattern: str, max_results: int | None = None) -> dict[str, Any]:
    return files.search_files(engine.policy, path, pattern, max_results=max_results)


@_handler("search_code")
def _search_code(
    engine: Any,
    path: str,
    pattern: str,
    file_pattern: str | None = None,
    regex: bool = False,
    case_sensitive: bool = False,
    context_lines: int = 0,
    max_results: int | None = None,
) -> dict[str, Any]:
    return files.search_code(
        engine.policy,
        path,
        pattern,
        file_pattern=file_pattern,
        regex=regex,
        case_sensitive=case_sensitive,
        context_lines=context_lines,
        max_results=max_results,
    )


@_handler("get_system_info")
def _get_system_info(engine: Any) -> dict[str, Any]:
    return system_info(engine.policy)


@_handler("write_file")
def _write_file(engine: Any, path: str, content: str, mode: str = "rewrite") -> dict[str, Any]:
    return files.write_file(engine.policy, path, content, mode=mode)


@_handler("edit_block")
def _edit_block(
    engine: Any, path: str, old_string: str, new_string: str, expected_replacements: int = 1
) -> dict[str, Any]:
    return files.edit_block(engine.policy, path, old_string, new_string, expected_replacements=expected_replacements)


@_handler("create_directory")
def _create_directory(engine: Any, path: str) -> dict[str, Any]:
    return files.create_directory(engine.policy, path)


@_handler("move_file")
def _move_file(engine: Any, source: str, destination: str) -> dict[str, Any]:
    return files.move_file(engine.policy, source, destination)


@_handler("delete_file")
def _delete_file(engine: Any, path: str, recursive: bool = False) -> dict[str, Any]:
    return trash.delete_file(engine.policy, path, recursive=recursive)


@_handler("list_deleted")
def _list_deleted(engine: Any, limit: int = 50) -> dict[str, Any]:
    return trash.list_deleted(engine.policy, limit=limit)


@_handler("restore_deleted")
def _restore_deleted(engine: Any, trash_id: str) -> dict[str, Any]:
    return trash.restore_deleted(engine.policy, trash_id)


@_handler("empty_trash")
def _empty_trash(engine: Any, trash_id: str | None = None, all_items: bool = False) -> dict[str, Any]:
    return trash.empty_trash(engine.policy, trash_id=trash_id, all_items=all_items)


@_handler("read_document")
def _read_document(
    engine: Any,
    path: str,
    pages: str | None = None,
    sheet: str | None = None,
    cell_range: str | None = None,
    find: str | None = None,
    formulas: bool = False,
    max_chars: int | None = None,
) -> dict[str, Any]:
    return documents.read_document(
        engine.policy,
        path,
        pages=pages,
        sheet=sheet,
        cell_range=cell_range,
        find=find,
        formulas=formulas,
        max_chars=max_chars,
    )


@_handler("write_document")
def _write_document(engine: Any, path: str, content: str, title: str | None = None) -> dict[str, Any]:
    return documents.write_document(engine.policy, path, content, title=title)


@_handler("edit_document")
def _edit_document(
    engine: Any, path: str, old_text: str, new_text: str, expected_replacements: int = 1
) -> dict[str, Any]:
    return documents.edit_document(
        engine.policy, path, old_text, new_text, expected_replacements=expected_replacements
    )


@_handler("write_spreadsheet")
def _write_spreadsheet(
    engine: Any,
    path: str,
    rows: list[list[str | int | float | bool | None]],
    sheet: str | None = None,
    start_cell: str = "A1",
) -> dict[str, Any]:
    return documents.write_spreadsheet(engine.policy, path, rows, sheet=sheet, start_cell=start_cell)


@_handler("edit_pdf")
def _edit_pdf(
    engine: Any,
    path: str,
    delete_pages: str | None = None,
    rotate_pages: str | None = None,
    rotate_degrees: int = 90,
    insert_pdf: str | None = None,
    insert_at: int | None = None,
    output_path: str | None = None,
) -> dict[str, Any]:
    return documents.edit_pdf(
        engine.policy,
        path,
        delete_pages=delete_pages,
        rotate_pages=rotate_pages,
        rotate_degrees=rotate_degrees,
        insert_pdf=insert_pdf,
        insert_at=insert_at,
        output_path=output_path,
    )


@_handler("run_command")
def _run_command(
    engine: Any, command: str, cwd: str | None = None, timeout_seconds: float | None = None
) -> dict[str, Any]:
    return commands.run_command(engine.policy, command, cwd=cwd, timeout_seconds=timeout_seconds)


@_handler("start_process")
def _start_process(
    engine: Any,
    command: str,
    cwd: str | None = None,
    timeout_seconds: float | None = None,
    wait_seconds: float = 1.0,
) -> dict[str, Any]:
    return engine.sessions.start(command, cwd=cwd, timeout_seconds=timeout_seconds, wait_seconds=wait_seconds)


@_handler("read_process_output")
def _read_process_output(engine: Any, session_id: str, wait_seconds: float = 0.0) -> dict[str, Any]:
    return engine.sessions.read(session_id, wait_seconds=wait_seconds)


@_handler("interact_with_process")
def _interact_with_process(
    engine: Any, session_id: str, input: str, append_newline: bool = True, wait_seconds: float = 1.0
) -> dict[str, Any]:
    return engine.sessions.send(session_id, input, newline=append_newline, wait_seconds=wait_seconds)


@_handler("force_terminate")
def _force_terminate(engine: Any, session_id: str) -> dict[str, Any]:
    return engine.sessions.terminate(session_id)


@_handler("list_sessions")
def _list_sessions(engine: Any) -> dict[str, Any]:
    return {"sessions": engine.sessions.list()}


@_handler("media_inventory")
def _media_inventory(engine: Any) -> dict[str, Any]:
    return media.media_inventory(authorized=engine.policy.media_discover)


@_handler("list_windows")
def _list_windows(engine: Any) -> dict[str, Any]:
    return desktop.list_windows(authorized=engine.policy.desktop_observe)


@_handler("get_desktop_session")
def _get_desktop_session(engine: Any) -> dict[str, Any]:
    result = desktop.get_desktop_session(authorized=engine.policy.desktop_observe)
    backend = (result.get("backends") or {}).get("capture")
    if isinstance(backend, dict):
        backend["enabled"] = CAPTURE_TOOL in engine.tools
        if backend["enabled"]:
            backend["level"] = engine.policy.desktop.capture
    return result


def chooser(policy: ComputerPolicy) -> capture.Chooser:
    """What application-level capture may show on this device: its chosen programs, minus sensitive windows."""
    return capture.Chooser(
        applications=frozenset(policy.desktop.applications),
        sensitive_processes=capture.BUILTIN_SENSITIVE_PROCESSES | frozenset(policy.desktop.sensitive_processes),
        sensitive_titles=capture.BUILTIN_SENSITIVE_TITLES + policy.desktop.sensitive_titles,
        case_insensitive=policy.windows,
    )


@_handler(CAPTURE_TOOL)
def _capture_screen(engine: Any, monitor: int | None = None, window: str | None = None) -> dict[str, Any]:
    if engine.policy.desktop.capture != "application":
        raise PolicyViolation("screen capture is disabled on this computer")
    access = _access(engine)
    session = access.require()
    result = capture.capture_screen(chooser(engine.policy), max_pixels=engine.policy.desktop.max_capture_pixels,
                                    monitor=monitor, window=window)
    access.still_live(session)  # stopped while the capture was being made: it doesn't leave the device
    return result


@_handler(LIVE_TOOL)
def _live_view(engine: Any, offer: str, monitor: int = 0) -> dict[str, Any]:
    if not engine.policy.desktop.live.enabled or engine.live is None:
        raise PolicyViolation("the live view is disabled on this computer")
    access = _access(engine)
    try:
        return engine.live.open(access, access.require("desktop"), offer, monitor)
    except consent.Paused:
        mark_started(level="desktop", monitor=monitor, paused=True)
        return {"paused": True}  # an answer, not a refusal: the client is to wait


@_handler(LIVE_ACT_TOOL)
def _live_act(engine: Any, **_ignored: Any) -> dict[str, Any]:
    raise PolicyViolation("live_act works only over a live view's own connection")


def _access(engine: Any) -> consent.DesktopAccess:
    if (engine.policy.desktop.capture != "application" and not engine.policy.desktop.live.enabled) or engine.access is None:
        raise PolicyViolation("screen capture is disabled on this computer")
    return engine.access


@_handler(ACCESS_REQUEST_TOOL)
def _request_desktop_access(
    engine: Any, mode: str = "view", level: str = "application", minutes: int = 15, reason: str = ""
) -> dict[str, Any]:
    return _access(engine).request(mode=mode, level=level, minutes=minutes, reason=reason)


@_handler(ACCESS_END_TOOL)
def _end_desktop_access(engine: Any, reason: str | None = None) -> dict[str, Any]:
    return _access(engine).end_own(reason)


@_handler(DESKTOP_LOCK_TOOL)
def _lock_screen(engine: Any) -> dict[str, Any]:
    return desktop.lock_screen(authorized=engine.policy.desktop_observe)


@_handler(CLIPBOARD_INFO_TOOL)
def _get_clipboard_info(engine: Any) -> dict[str, Any]:
    if not engine.policy.clipboard.observe:
        raise PolicyViolation("clipboard inspection is disabled on this computer")
    return clipboard.get_clipboard_info()


@_handler(CLIPBOARD_IMAGE_TOOL)
def _read_clipboard_image(engine: Any) -> dict[str, Any]:
    if not engine.policy.clipboard.read_image:
        raise PolicyViolation("reading images from the clipboard is disabled on this computer")
    return clipboard.read_clipboard_image(max_pixels=engine.policy.clipboard.max_image_pixels)


@_handler(CLIPBOARD_TEXT_TOOL)
def _read_clipboard_text(engine: Any, reason: str = "") -> dict[str, Any]:
    if not engine.policy.clipboard.read_text or engine.clipboard is None:
        raise PolicyViolation("reading copied text is disabled on this computer")
    return engine.clipboard.read(reason)


@_handler("list_hardware")
def _list_hardware(
    engine: Any, category: str | None = None, problems_only: bool = False, include_absent: bool = False
) -> dict[str, Any]:
    return hardware.list_hardware(
        engine.policy, category=category, problems_only=problems_only, include_absent=include_absent
    )


@_handler("list_disks")
def _list_disks(engine: Any) -> dict[str, Any]:
    return hardware.list_disks(engine.policy)


@_handler("list_drivers")
def _list_drivers(engine: Any, problems_only: bool = False, filter: str | None = None) -> dict[str, Any]:
    return hardware.list_drivers(engine.policy, problems_only=problems_only, filter=filter)


@_handler("list_memory")
def _list_memory(engine: Any) -> dict[str, Any]:
    return hardware.list_memory(engine.policy)


@_handler("list_gpus")
def _list_gpus(engine: Any) -> dict[str, Any]:
    return hardware.list_gpus(engine.policy)


@_handler("get_disk_health")
def _get_disk_health(engine: Any, disk: str | None = None) -> dict[str, Any]:
    return hardware.get_disk_health(engine.policy, disk)


@_handler("list_volumes")
def _list_volumes(engine: Any) -> dict[str, Any]:
    return hardware.list_volumes(engine.policy)


@_handler("enable_device")
def _enable_device(engine: Any, instance_id: str) -> dict[str, Any]:
    return hardware.set_device_enabled(engine.policy, instance_id, True)


@_handler("disable_device")
def _disable_device(engine: Any, instance_id: str) -> dict[str, Any]:
    return hardware.set_device_enabled(engine.policy, instance_id, False)


@_handler("list_processes")
def _list_processes(engine: Any, name_filter: str | None = None, limit: int = 200) -> dict[str, Any]:
    return commands.list_processes(
        name_filter=name_filter, limit=max(1, min(limit, 1000)), command_lines=engine.policy.process_command_lines
    )


@_handler("kill_process")
def _kill_process(engine: Any, pid: int, force: bool = False) -> dict[str, Any]:
    return commands.kill_process(pid, force=force)


@_handler("list_services")
def _list_services(
    engine: Any, filter: str | None = None, offset: int = 0, limit: int = services.DEFAULT_LIST_LIMIT
) -> dict[str, Any]:
    return services.list_services(engine.policy, filter=filter, offset=offset, limit=limit)


@_handler("get_service")
def _get_service(engine: Any, name: str) -> dict[str, Any]:
    return services.get_service(engine.policy, name)


@_handler("start_service")
def _start_service(engine: Any, name: str) -> dict[str, Any]:
    return services.control_service(engine.policy, name, "start")


@_handler("stop_service")
def _stop_service(engine: Any, name: str) -> dict[str, Any]:
    return services.control_service(engine.policy, name, "stop")


@_handler("restart_service")
def _restart_service(engine: Any, name: str) -> dict[str, Any]:
    return services.control_service(engine.policy, name, "restart")


@_handler("set_service_start_type")
def _set_service_start_type(engine: Any, name: str, start_type: str) -> dict[str, Any]:
    return services.set_start_type(engine.policy, name, start_type)


@_handler("read_logs")
def _read_logs(
    engine: Any,
    log: str = "system",
    since: str | None = None,
    until: str | None = None,
    min_level: str | None = None,
    source: str | None = None,
    limit: int = logs.DEFAULT_LIMIT,
) -> dict[str, Any]:
    return logs.read_logs(
        engine.policy, log, since=since, until=until, min_level=min_level, source=source, limit=limit,
    )


@_handler("backup_plan")
def _backup_plan(engine: Any, source: str, repository: str) -> dict[str, Any]:
    return engine.backups.plan(source, repository)


@_handler("backup_create")
def _backup_create(engine: Any, plan_id: str) -> dict[str, Any]:
    return engine.backups.create(plan_id)


@_handler("backup_status")
def _backup_status(engine: Any, job_id: str | None = None) -> dict[str, Any]:
    return engine.backups.status(job_id)


@_handler("backup_verify")
def _backup_verify(engine: Any, repository: str) -> dict[str, Any]:
    return engine.backups.verify(repository)


@_handler("backup_cancel")
def _backup_cancel(engine: Any, job_id: str) -> dict[str, Any]:
    return engine.backups.cancel(job_id)


@_handler("backup_list")
def _backup_list(engine: Any) -> dict[str, Any]:
    return backup.backup_list(engine.policy)


@_handler("backup_get")
def _backup_get(engine: Any, backup_id: str) -> dict[str, Any]:
    return backup.backup_get(engine.policy, backup_id)


@_handler("start_duplicate_scan")
def _start_duplicate_scan(
    engine: Any, path: str, min_size: int = 1, exclude: list[str] | None = None, max_mb_per_second: float | None = None
) -> dict[str, Any]:
    return engine.duplicates.start(path, min_size=min_size, exclude=exclude, max_mb_per_second=max_mb_per_second)


@_handler("get_duplicate_scan_status")
def _get_duplicate_scan_status(engine: Any, scan_id: str | None = None) -> dict[str, Any]:
    return engine.duplicates.status(scan_id)


@_handler("stop_duplicate_scan")
def _stop_duplicate_scan(engine: Any, scan_id: str) -> dict[str, Any]:
    return engine.duplicates.stop(scan_id)


@_handler("resume_duplicate_scan")
def _resume_duplicate_scan(engine: Any, scan_id: str, max_mb_per_second: float | None = None) -> dict[str, Any]:
    return engine.duplicates.resume(scan_id, max_mb_per_second=max_mb_per_second)


@_handler("get_duplicate_report")
def _get_duplicate_report(engine: Any, scan_id: str, offset: int = 0, limit: int = 20) -> dict[str, Any]:
    return engine.duplicates.report(scan_id, offset=offset, limit=limit)


@_handler(DUPLICATE_SAVE_TOOL)
def _save_duplicate_report(engine: Any, scan_id: str, path: str, format: str = "csv") -> dict[str, Any]:
    return engine.duplicates.save(scan_id, path, format=format)


@_handler("read_registry")
def _read_registry(engine: Any, key: str, value: str | None = None, view: str = "64") -> dict[str, Any]:
    return registry.read_registry(engine.policy, key, value, view)


@_handler("write_registry")
def _write_registry(
    engine: Any, key: str, value: str, data: Any = None, type: str | None = None, delete: bool = False,
    view: str = "64",
) -> dict[str, Any]:
    return registry.write_registry(engine.policy, key, value, data=data, type=type, delete=delete, view=view)


@_handler("list_scheduled_tasks")
def _list_scheduled_tasks(
    engine: Any, filter: str | None = None, offset: int = 0, limit: int = tasks.DEFAULT_LIMIT
) -> dict[str, Any]:
    return tasks.list_scheduled_tasks(engine.policy, filter=filter, offset=offset, limit=limit)


@_handler("create_scheduled_task")
def _create_scheduled_task(
    engine: Any,
    name: str,
    executable: str,
    trigger: dict[str, Any],
    arguments: list[str] | None = None,
    working_directory: str | None = None,
    time_limit_hours: int = tasks.MAX_HOURS,
    replace: bool = False,
) -> dict[str, Any]:
    return tasks.create_scheduled_task(
        engine.policy, name, executable, trigger, arguments=arguments, working_directory=working_directory,
        time_limit_hours=time_limit_hours, replace=replace,
    )


@_handler("delete_scheduled_task")
def _delete_scheduled_task(engine: Any, name: str) -> dict[str, Any]:
    return tasks.delete_scheduled_task(engine.policy, name)


@_handler("get_reboot_history")
def _get_reboot_history(engine: Any, limit: int = 10) -> dict[str, Any]:
    return crash.get_reboot_history(engine.policy, limit=limit)


@_handler("list_system_crashes")
def _list_system_crashes(engine: Any, limit: int = 50) -> dict[str, Any]:
    return crash.list_system_crashes(engine.policy, limit=limit)


@_handler("get_crash_details")
def _get_crash_details(engine: Any, id: str) -> dict[str, Any]:
    return crash.get_crash_details(engine.policy, id)


@_handler("analyze_crash_dump")
def _analyze_crash_dump(engine: Any, id: str) -> dict[str, Any]:
    return dumps.analyze_crash_dump(engine.policy, id)


@_handler("get_system_reliability")
def _get_system_reliability(engine: Any, days: int = 30) -> dict[str, Any]:
    return crash.get_system_reliability(engine.policy, days=days)


def _browser(engine: Any) -> browser.BrowserManager:
    if engine.browser is None:
        raise PolicyViolation("Managed browser is disabled on this computer.")
    return engine.browser


@_handler("browser_navigate")
def _browser_navigate(engine: Any, url: str) -> dict[str, Any]:
    return _browser(engine).navigate(url)


@_handler("browser_snapshot")
def _browser_snapshot(engine: Any, max_depth: int | None = None) -> dict[str, Any]:
    return _browser(engine).snapshot(max_depth=max_depth)


@_handler("browser_click")
def _browser_click(engine: Any, ref: str) -> dict[str, Any]:
    return _browser(engine).click(ref)


@_handler("browser_type")
def _browser_type(engine: Any, ref: str, text: str, clear: bool = False) -> dict[str, Any]:
    return _browser(engine).type_text(ref, text, clear=clear)


@_handler("browser_press_key")
def _browser_press_key(engine: Any, key: str) -> dict[str, Any]:
    return _browser(engine).press_key(key)


@_handler("browser_tabs")
def _browser_tabs(
    engine: Any, action: str = "list", url: str | None = None, tab_id: str | None = None
) -> dict[str, Any]:
    return _browser(engine).tabs(action=action, url=url, tab_id=tab_id)


@_handler("browser_take_screenshot")
def _browser_take_screenshot(engine: Any, full_page: bool = False) -> dict[str, Any]:
    return _browser(engine).take_screenshot(full_page=full_page)


@_handler("browser_close")
def _browser_close(engine: Any) -> dict[str, Any]:
    return _browser(engine).close()


if set(_HANDLERS) != ENGINE_TOOLS:
    raise RuntimeError("every engine tool needs exactly one handler")
