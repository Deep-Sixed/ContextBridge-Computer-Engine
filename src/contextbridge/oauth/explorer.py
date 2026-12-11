"""The dashboard's Files page: browse folders and read text files on a device, read-only.

Nothing here touches a file directly. Every listing and read is the device's own ``list_directory``
or ``read_file`` tool, sent through the gateway's :class:`DeviceRouter` exactly as an assistant's call
would be, so the same limits apply in the same order:

* ``remote.allow_scopes`` must include ``computer:read`` and ``remote.allow_devices`` the device;
* the device's registry grant must include read, it must be online, and offer the tool;
* the device's own policy then resolves the path (symlinks included), refuses anything outside its
  readable roots, and hides denied entries such as ``.env`` files and ``.ssh`` folders.

Each call is written to the audit log as ``requested`` then ``completed``, ``denied`` or ``failed``,
with ``client=owner_dashboard`` and ``listener=dashboard``, and counts towards Usage.

The page offers no writes, uploads, deletes or commands. Those stay with the assistants, under their
grants, until the dashboard can confirm and audit them with the same care.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from fastmcp.exceptions import ToolError

from ..computer.audit import (
    AuditError,
    CallAudit,
    ComputerAuditLog,
    bind_call,
    outcome_fields,
    summarize_args,
    unbind_call,
)
from ..computer.authz import required_scopes
from ..computer.policy import PolicyViolation
from ..computer.scopes import SCOPE_READ
from .dashboard_view import esc, icon

LISTENER = "dashboard"
CLIENT = "owner_dashboard"
READ_TOOLS = frozenset({"list_directory", "read_file"})
PAGE_LINES = 200
MAX_PATH = 4096


class ExplorerError(Exception):
    """A listing or read that could not be done; the message is shown to the owner."""


def _elapsed_ms(started: float) -> int:
    return max(0, round((time.monotonic() - started) * 1000))


class DeviceFiles:
    """Read-only calls from the dashboard to a device's file tools, authorized and audited."""

    def __init__(
        self,
        router: Any,
        audit: ComputerAuditLog,
        *,
        allow_scopes: tuple[str, ...],
        device_allowed: Any = lambda device: True,
    ) -> None:
        self.router = router
        self.audit = audit
        self.allow_scopes = tuple(allow_scopes)
        self.device_allowed = device_allowed

    def readable(self, device: str) -> bool:
        """Whether the dashboard may read on ``device`` at all (config and the device's own grant)."""
        return (
            SCOPE_READ in self.allow_scopes
            and bool(device)
            and self.device_allowed(device)
            and self.router.device_allows(device, SCOPE_READ)
        )

    async def call(self, device: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        from ..computer.server import AuthorizationError, _device_errors, _invoke

        if tool not in READ_TOOLS:
            raise ExplorerError(f"The Files page does not use '{tool}'.")
        started = time.monotonic()
        request_id = uuid.uuid4().hex[:16]
        try:
            self.audit.record(
                "requested", request_id=request_id, tool=tool, device=device, listener=LISTENER, client=CLIENT,
                **summarize_args(args),
            )
        except AuditError as exc:
            raise ExplorerError("The audit log is unavailable, so nothing was read.") from exc
        needs = required_scopes(tool, args)
        try:
            if any(s != SCOPE_READ for s in needs):
                raise AuthorizationError(f"'{tool}' with these arguments needs more than read access.")
            if not self.readable(device):
                raise AuthorizationError(f"Reading files on '{device}' is not allowed from the dashboard.")
            self.router.check(device, tool, needs)
        except AuthorizationError as exc:
            self._quiet("denied", request_id=request_id, tool=tool, device=device, client=CLIENT, reason=str(exc))
            raise ExplorerError(str(exc)) from exc
        except _device_errors() as exc:
            self._quiet("failed", request_id=request_id, tool=tool, device=device, client=CLIENT, reason=str(exc))
            raise ExplorerError(str(exc)) from exc
        call = CallAudit(self.audit, request_id, tool, CLIENT, device=device, scopes=(SCOPE_READ,))
        binding = bind_call(call)
        try:
            result = await _invoke(self.router, device, tool, args)
        except ToolError as exc:
            cause = exc.__cause__ or exc
            event = "completed" if call.started else ("denied" if isinstance(cause, PolicyViolation) else "failed")
            self._quiet_call(
                call, event, success=False if event == "completed" else None, detail=type(cause).__name__,
                reason=str(exc)[:500], elapsed_ms=_elapsed_ms(started),
            )
            raise ExplorerError(str(exc)) from exc
        finally:
            unbind_call(binding)
        self._quiet_call(call, "completed", success=True, elapsed_ms=_elapsed_ms(started), **outcome_fields(result))
        return result

    def _quiet(self, event: str, **fields: Any) -> None:
        try:
            self.audit.record(event, **fields)
        except AuditError:
            pass

    @staticmethod
    def _quiet_call(call: CallAudit, event: str, **fields: Any) -> None:
        try:
            call.emit(event, **fields)
        except AuditError:
            pass


# ------------------------------------------------------------------ paths


def separator(path: str) -> str:
    """The separator a device path uses: a backslash for Windows paths, else a slash."""
    return "\\" if "\\" in path or (len(path) >= 2 and path[1] == ":" and "/" not in path) else "/"


def join(parent: str, child: str) -> str:
    sep = separator(parent)
    child = child.replace("/", sep) if sep == "\\" else child
    return parent if not child else (parent + child if parent.endswith(sep) else parent + sep + child)


def crumbs(path: str) -> list[tuple[str, str]]:
    """(label, full path) for each folder from the top of ``path`` down to ``path`` itself."""
    sep = separator(path)
    parts = [p for p in path.split(sep) if p]
    out: list[tuple[str, str]] = []
    if path.startswith(sep):  # a POSIX path, or a Windows UNC path
        prefix = sep * 2 if path.startswith(sep * 2) else sep
        current = prefix
        out.append((prefix, prefix))
    else:
        current = ""
    for part in parts:
        if not current or current.endswith(sep):
            current = current + part
        else:
            current = current + sep + part
        shown = current + sep if sep == "\\" and current.endswith(":") else current
        out.append((part, shown))
    return out


def within(path: str, roots: list[str]) -> bool:
    """Whether ``path`` is one of ``roots`` or below one (case-insensitive for Windows paths)."""
    for root in roots:
        sep = separator(root)
        a, b = (path.casefold(), root.casefold()) if sep == "\\" else (path, root)
        b = b.rstrip(sep) or b
        if a == b or a.rstrip(sep) == b or a.startswith(b if b.endswith(sep) else b + sep):
            return True
    return False


def human_size(size: Any) -> str:
    if not isinstance(size, int):
        return ""
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return ""


def short_time(value: Any) -> str:
    if not isinstance(value, str) or not value:
        return ""
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    return f"{when:%Y-%m-%d %H:%M}"


def link(view: str, device: str, path: str = "", **extra: Any) -> str:
    query = {"device": device, **({"path": path} if path else {}), **{k: v for k, v in extra.items() if v}}
    return f"/devices/files{'/view' if view == 'file' else ''}?{urlencode(query)}"


# ------------------------------------------------------------------ views

STYLE = """
.fx-bar{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2)}
.fx-crumbs{display:flex;flex-wrap:wrap;align-items:center;gap:4px;font-size:13px}
.fx-crumbs .sep{color:var(--color-neutral-500)}
.fx-crumbs a,.fx-crumbs span.here{font-family:var(--font-mono,monospace)}
.fx-row{display:grid;grid-template-columns:minmax(0,1fr) 90px 140px;gap:var(--space-3);align-items:center;
 padding:8px var(--space-6);border-top:1px solid var(--color-neutral-900);font-size:13px}
.fx-row .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--font-mono,monospace)}
.fx-row .s,.fx-row .m{color:var(--color-neutral-500);text-align:right;font-size:12px}
.fx-head{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--color-neutral-500);border-top:0}
.fx-pre{margin:0;padding:var(--space-4) var(--space-6);overflow:auto;max-height:70vh;font-size:12.5px;line-height:1.5;
 white-space:pre;tab-size:4}
.fx-ln{color:var(--color-neutral-500);user-select:none;display:inline-block;min-width:4ch;margin-right:var(--space-4);text-align:right}
.fx-devs{display:flex;flex-wrap:wrap;gap:var(--space-2)}
.fx-devs .fx-off{color:var(--color-neutral-500);cursor:default;pointer-events:none}
@media (max-width:640px){.fx-row{grid-template-columns:minmax(0,1fr) 70px}.fx-row .m{display:none}}
"""


def device_tabs(devices: list[dict[str, Any]], current: str) -> str:
    if not devices:
        return '<div class="panel pad sm muted">No device lets the dashboard read files. A device needs the read permission, and remote.allow_scopes must include computer:read.</div>'
    tabs = []
    for d in devices:
        name, online = d["device"], d["online"]
        label = f'<span class="dot{" on" if online else ""}" aria-hidden="true"></span>{esc(name)}'
        if online:
            tabs.append(
                f'<a class="btn btn-{"primary" if name == current else "secondary"} btn-sm" href="{esc(link("dir", name))}"'
                f'{" aria-current=page" if name == current else ""}>{label}</a>'
            )
        else:
            tabs.append(f'<span class="btn btn-ghost btn-sm fx-off" title="{esc(name)} is offline" aria-disabled="true">{label}</span>')
    return f'<nav class="fx-devs" aria-label="Device">{"".join(tabs)}</nav>'


def breadcrumb(device: str, path: str, roots: list[str], *, last_is_file: bool = False) -> str:
    items = [f'<a href="{esc(link("dir", device))}">{esc(device)}</a>']
    trail = crumbs(path)
    for i, (label, full) in enumerate(trail):
        last = i == len(trail) - 1
        if last:
            items.append(f'<span class="here" aria-current="{"page" if not last_is_file else "location"}">{esc(label)}</span>')
        elif not roots or within(full, roots):
            items.append(f'<a href="{esc(link("dir", device, full))}">{esc(label)}</a>')
        else:
            items.append(f'<span class="faint">{esc(label)}</span>')
    return f'<nav class="fx-crumbs" aria-label="Path">{"<span class=sep aria-hidden=true>›</span>".join(items)}</nav>'


def roots_listing(device: str, roots: list[str]) -> str:
    rows = "".join(
        f'<div class="fx-row"><a class="n" href="{esc(link("dir", device, r))}">{icon("folder")} {esc(r)}</a>'
        '<span class="s">root</span><span class="m"></span></div>'
        for r in roots
    )
    return f"""<section class="panel"><div class="list-head"><span class="panel-title">Readable folders</span></div>
{rows}<div class="foot">These are the folders {esc(device)}'s policy lets assistants read. Everything else is out of reach.</div></section>"""


def directory_listing(device: str, result: dict[str, Any]) -> str:
    base = str(result.get("path", ""))
    entries = [e for e in result.get("entries", []) if isinstance(e, dict)]
    entries.sort(key=lambda e: (e.get("type") != "directory", str(e.get("path", "")).casefold()))
    rows = []
    for e in entries:
        rel = str(e.get("path", ""))
        full = join(base, rel)
        kind = e.get("type")
        if kind == "directory":
            name = f'<a class="n" href="{esc(link("dir", device, full))}">{esc(rel)}{esc(separator(base))}</a>'
        elif kind == "file":
            name = f'<a class="n" href="{esc(link("file", device, full))}">{esc(rel)}</a>'
        else:
            name = f'<span class="n faint" title="{esc(kind)}">{esc(rel)}</span>'
        rows.append(
            f'<div class="fx-row">{name}<span class="s">{esc(human_size(e.get("size")))}</span>'
            f'<span class="m">{esc(short_time(e.get("modified")))}</span></div>'
        )
    body = "".join(rows) or '<div class="item sm muted">This folder is empty, or everything in it is hidden by the device\'s policy.</div>'
    more = (
        '<div class="note note-warn" role="status" style="margin:var(--space-3) var(--space-6)">The listing reached the '
        "device's entry limit; some entries are not shown.</div>" if result.get("truncated") else ""
    )
    count = len(entries)
    return f"""<section class="panel">
<div class="list-head"><span class="panel-title">{count} item{"s" if count != 1 else ""}</span></div>
<div class="fx-row fx-head"><span>Name</span><span class="s">Size</span><span class="m">Modified</span></div>
{body}{more}
<div class="foot">Entries the device's policy hides, such as .env files and .ssh folders, are left out.</div></section>"""


def file_view(device: str, path: str, result: dict[str, Any]) -> str:
    start = int(result.get("start_line") or 0)
    count = int(result.get("lines_returned") or 0)
    total = result.get("total_lines")
    content = str(result.get("content", ""))
    lines = content.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    numbered = "\n".join(f'<span class="fx-ln">{start + i + 1}</span>{esc(line)}' for i, line in enumerate(lines))
    nav = []
    if start > 0:
        nav.append(
            f'<a class="btn btn-secondary btn-sm" href="{esc(link("file", device, path, offset=max(0, start - PAGE_LINES) or None))}">'
            f'{icon("left")}Previous</a>'
        )
    if (isinstance(total, int) and start + count < total) or result.get("truncated"):
        nav.append(
            f'<a class="btn btn-secondary btn-sm" href="{esc(link("file", device, path, offset=start + count))}">Next{icon("right")}</a>'
        )
    span = f"Lines {start + 1}–{start + count}" if count else "No lines"
    of = f" of {total:,}" if isinstance(total, int) else ""
    meta = " · ".join(filter(None, [span + of, human_size(result.get("size")), str(result.get("encoding") or "")]))
    note = f'<div class="note note-warn" role="status">{esc(result["note"])}</div>' if result.get("note") else ""
    return f"""{note}<section class="panel">
<div class="list-head row" style="justify-content:space-between"><span class="small muted">{esc(meta)}</span>
<span class="row" style="gap:var(--space-2)">{"".join(nav)}</span></div>
<pre class="fx-pre mono">{numbered}</pre></section>"""
