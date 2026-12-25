"""The dashboard's Files page: browse folders, read text files, and download and upload files of any type.

Nothing here touches a file directly. Every listing, read and transfer is one of the device's own tools
(``list_directory``, ``read_file``, and the binary transfer tools of ``computer/transfer.py``), sent
through the gateway's :class:`DeviceRouter` exactly as an assistant's call would be, so the same limits
apply in the same order:

* ``remote.allow_scopes`` must include the tool's scope (``computer:read`` to browse and download,
  ``computer:write`` to upload) and ``remote.allow_devices`` the device;
* the device's registry grant must include that scope, it must be online, and offer the tool; an agent
  that predates the transfer tools does not offer them, and the page says it needs upgrading;
* the device's own policy then resolves the path (symlinks included), refuses anything outside its
  readable or writable roots, and hides denied entries such as ``.env`` files and ``.ssh`` folders.

Each call is written to the audit log as ``requested`` then ``completed``, ``denied`` or ``failed``,
with ``client=owner_dashboard`` and ``listener=dashboard``, and counts towards Usage. File contents are
never logged: a chunk is recorded by its size and hash.

File management (new folder, rename, move, delete, trash and restore) uses the device's own
``create_directory``, ``move_file``, ``delete_file``, ``list_deleted`` and ``restore_deleted`` with write
scope. Moves and renames never replace an existing item (``move_file`` refuses), deleting asks first and
says whether the device keeps a trash, and what each selected item is gets checked again before it is
deleted. There are no commands on this page.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from ..computer.audit import AuditError, ComputerAuditLog
from ..computer.copyjobs import Caller, CallFailed, authorized_call
from ..computer.dispatch import TRANSFER_READ_TOOLS, TRANSFER_WRITE_TOOLS
from ..computer.scopes import SCOPE_READ, SCOPE_WRITE
from ..ownership import ADMIN
from .dashboard_view import esc, hidden, icon

LISTENER = "dashboard"
CLIENT = "owner_dashboard"
USER_CLIENT = "user_dashboard"  # the account is in the event beside it
MANAGE_TOOLS = frozenset({"create_directory", "move_file"})
READ_TOOLS = frozenset({"list_directory", "read_file", "get_file_info", "list_deleted"}) | TRANSFER_READ_TOOLS
WRITE_TOOLS = TRANSFER_WRITE_TOOLS | MANAGE_TOOLS | {"delete_file", "restore_deleted"}
TOOLS = READ_TOOLS | WRITE_TOOLS
PAGE_LINES = 200
MAX_PATH = 4096


class ExplorerError(Exception):
    """A listing or read that could not be done; the message is shown to the owner."""


class DeviceFiles:
    """Calls from the dashboard to a device's file and transfer tools, authorized and audited."""

    def __init__(
        self,
        router: Any,
        audit: ComputerAuditLog,
        *,
        allow_scopes: tuple[str, ...],
        device_allowed: Any = lambda device: True,
        account: str = ADMIN,
        active: Callable[[], bool] = lambda: True,
        client: str = "",
        context: dict[str, Any] | None = None,
    ) -> None:
        self.router = router
        self.audit = audit
        self.allow_scopes = tuple(allow_scopes)
        self.device_allowed = device_allowed  # for one of ``account``'s devices
        self.account = account
        self._active = active  # whether the account may act now; asked again before every call
        self.client = client or (CLIENT if account == ADMIN else USER_CLIENT)
        # An admin session sees only its own copies, not those of the account it visits (admin_access.py).
        self._sees_all, self._context = not client, dict(context or {})

    def readable(self, device: str) -> bool:
        """Whether the dashboard may read on ``device`` at all (config and the device's own grant)."""
        return (
            SCOPE_READ in self.allow_scopes
            and bool(device)
            and self.device_allowed(device)
            and self.router.device_allows(device, SCOPE_READ, self.account)
        )

    def writable(self, device: str) -> bool:
        """Whether the dashboard may upload to ``device`` at all (config and the device's own grant)."""
        return (
            SCOPE_WRITE in self.allow_scopes
            and bool(device)
            and self.device_allowed(device)
            and self.router.device_allows(device, SCOPE_WRITE, self.account)
        )

    def _allowed(self, device: str, scope: str) -> bool:
        # Asked for every call, so a long download or delete stops when the account is suspended or removed.
        if not self._active():
            return False
        return self.readable(device) if scope == SCOPE_READ else scope == SCOPE_WRITE and self.writable(device)

    @property
    def caller(self) -> Caller:
        """The dashboard as a caller: its account, limited by config and each device's grant; sees all its copies."""
        return Caller(self.client, self._allowed, LISTENER, sees_all_jobs=self._sees_all, account=self.account,
                      context=self._context)

    async def caller_source(self) -> Caller | None:
        return self.caller if self._active() else None

    async def call(self, device: str, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool not in TOOLS:
            raise ExplorerError(f"The Files page does not use '{tool}'.")
        try:
            return await authorized_call(self.router, self.audit, self.caller, device, tool, args)
        except CallFailed as exc:
            raise ExplorerError(str(exc)) from exc

    def _quiet(self, event: str, **fields: Any) -> None:
        try:
            self.audit.record(event, **{**fields, "client": self.client, "account": self.account, **self._context})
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
    suffix = {"file": "/view", "download": "/download", "rename": "/rename", "trash": "/trash"}.get(view, "")
    return f"/devices/files{suffix}?{urlencode(query)}"


# ------------------------------------------------------------------ views

STYLE = """
.fx-bar{display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-2)}
.fx-crumbs{display:flex;flex-wrap:wrap;align-items:center;gap:4px;font-size:13px}
.fx-crumbs .sep{color:var(--color-neutral-500)}
.fx-crumbs a,.fx-crumbs span.here{font-family:var(--font-mono,monospace)}
.fx-row{display:grid;grid-template-columns:minmax(0,1fr) 90px 140px 150px;gap:var(--space-3);align-items:center;
 padding:8px var(--space-6);border-top:1px solid var(--color-neutral-900);font-size:13px}
.fx-row .n{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:var(--font-mono,monospace)}
.fx-row .s,.fx-row .m{color:var(--color-neutral-500);text-align:right;font-size:12px}
.fx-row .d{text-align:right;font-size:12px;white-space:nowrap}
.fx-row.fx-pick{grid-template-columns:22px minmax(0,1fr) 90px 140px 150px}
.fx-row.fx-pick input{margin:0;accent-color:var(--color-accent)}
button.fx-row{width:100%;background:none;border:0;border-top:1px solid var(--color-neutral-900);color:inherit;
 text-align:left;cursor:pointer;font:inherit}
button.fx-row:hover{background:color-mix(in srgb,var(--color-text) 5%,transparent)}
.fx-job{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:4px var(--space-3);align-items:center;font-size:13px}
.fx-job progress{grid-column:1/-1;width:100%;height:6px;accent-color:var(--color-accent)}
.fx-job .fx-name{font-family:var(--font-mono,monospace);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.fx-head{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--color-neutral-500);border-top:0}
.fx-pre{margin:0;padding:var(--space-4) var(--space-6);overflow:auto;max-height:70vh;font-size:12.5px;line-height:1.5;
 white-space:pre;tab-size:4}
.fx-ln{color:var(--color-neutral-500);user-select:none;display:inline-block;min-width:4ch;margin-right:var(--space-4);text-align:right}
.fx-devs{display:flex;flex-wrap:wrap;gap:var(--space-2)}
.fx-devs .fx-off{color:var(--color-neutral-500);cursor:default;pointer-events:none}
@media (max-width:640px){.fx-row{grid-template-columns:minmax(0,1fr) 70px 110px}.fx-row.fx-pick{grid-template-columns:22px minmax(0,1fr) 70px 110px}.fx-row .m{display:none}}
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


HIDDEN_NAMES = (".contextbridge-trash",)
"""Entries the Files page leaves out of listings: the device's trash has its own view."""


def _hidden_entry(rel: str) -> bool:
    name = rel.replace("\\", "/").rsplit("/", 1)[-1]
    return name in HIDDEN_NAMES or name.endswith(".cbpart")


def directory_listing(
    device: str, result: dict[str, Any], *, download: bool = False, manage: bool = False, delete: bool = False,
    copy: bool = False, csrf: str = "",
) -> str:
    """The folder's entries. With ``manage``, each row can be selected for Move (and Delete, with ``delete``)
    and renamed; the selection is one form, so the page needs no script."""
    base = str(result.get("path", ""))
    entries = [e for e in result.get("entries", []) if isinstance(e, dict) and not _hidden_entry(str(e.get("path", "")))]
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
        actions = []
        if download and kind == "file":
            actions.append(f'<a href="{esc(link("download", device, full))}" download aria-label="Download {esc(rel)}">Download</a>')
        if manage:
            actions.append(f'<a href="{esc(link("rename", device, full))}" aria-label="Rename {esc(rel)}">Rename</a>')
        selectable = manage or copy
        pick = (
            f'<input type="checkbox" name="path" value="{esc(full)}" form="fx-sel" aria-label="Select {esc(rel)}">'
            if selectable else ""
        )
        rows.append(
            f'<div class="fx-row{" fx-pick" if selectable else ""}">{pick}{name}<span class="s">{esc(human_size(e.get("size")))}</span>'
            f'<span class="m">{esc(short_time(e.get("modified")))}</span><span class="d">{" · ".join(actions)}</span></div>'
        )
    body = "".join(rows) or '<div class="item sm muted">This folder is empty, or everything in it is hidden by the device\'s policy.</div>'
    more = (
        '<div class="note note-warn" role="status" style="margin:var(--space-3) var(--space-6)">The listing reached the '
        "device's entry limit; some entries are not shown.</div>" if result.get("truncated") else ""
    )
    count = len(entries)
    toolbar = ""
    if manage or copy:
        buttons = "".join([
            '<button class="btn btn-secondary btn-sm" formaction="/devices/files/copy">Copy selected to…</button>' if copy else "",
            '<button class="btn btn-secondary btn-sm" formaction="/devices/files/sync" title="Select one folder">'
            "Sync folder to…</button>" if copy else "",
            '<button class="btn btn-secondary btn-sm" formaction="/devices/files/move">Move selected…</button>' if manage else "",
            '<button class="btn btn-secondary btn-sm" formaction="/devices/files/delete">Delete selected…</button>'
            if manage and delete else "",
        ])
        toolbar = f"""<form id="fx-sel" method="post" action="/devices/files/copy" class="row wrap" style="gap:var(--space-2)">
{hidden("csrf", csrf)}{hidden("device", device)}{hidden("dir", base)}{buttons}</form>"""
    head_pick = '<span aria-hidden="true"></span>' if manage or copy else ""
    return f"""<section class="panel">
<div class="list-head row wrap" style="justify-content:space-between"><span class="panel-title">{count} item{"s" if count != 1 else ""}</span>{toolbar}</div>
<div class="fx-row fx-head{" fx-pick" if manage or copy else ""}">{head_pick}<span>Name</span><span class="s">Size</span><span class="m">Modified</span><span class="d"></span></div>
{body}{more}
<div class="foot">Entries the device's policy hides, such as .env files and .ssh folders, are left out.</div></section>"""


# ------------------------------------------------------------------ file management views

MAX_SELECTION = 200


def parent(path: str) -> str:
    """The folder holding ``path`` (``path`` itself for a filesystem root)."""
    trail = crumbs(path)
    return trail[-2][1] if len(trail) >= 2 else path


def new_folder_form(device: str, directory: str, csrf: str) -> str:
    return f"""<form method="post" action="/devices/files/mkdir" class="row wrap" style="gap:var(--space-2)">
{hidden("csrf", csrf)}{hidden("device", device)}{hidden("dir", directory)}
<input class="input" name="name" placeholder="New folder name" aria-label="New folder name" required maxlength="255" style="width:220px">
<button class="btn btn-secondary btn-sm">{icon("plus")}New folder</button></form>"""


def manage_bar(device: str, directory: str, csrf: str, *, trash: bool) -> str:
    trash_link = (
        f'<a class="btn btn-ghost btn-sm" href="{esc(link("trash", device))}">Trash</a>' if trash else ""
    )
    return f"""<div class="row wrap" style="justify-content:space-between;gap:var(--space-3)">
{new_folder_form(device, directory, csrf)}{trash_link}</div>"""


def rename_form(device: str, path: str, csrf: str) -> str:
    current = basename(path)
    return f"""<section class="panel pad stack gap4">
<span class="panel-title">Rename {esc(current)}</span>
<form method="post" action="/devices/files/rename" class="row wrap" style="gap:var(--space-3)">
{hidden("csrf", csrf)}{hidden("device", device)}{hidden("path", path)}
<input class="input mono" name="name" value="{esc(current)}" aria-label="New name" required maxlength="255" style="flex:1;min-width:220px">
<a class="btn btn-secondary" href="{esc(link("dir", device, parent(path)))}">Cancel</a>
<button class="btn btn-primary">Rename</button></form>
<span class="small faint">Renaming never replaces another file: a name already in use is refused.</span></section>"""


def move_picker(device: str, paths: list[str], here: str, folders: list[str], csrf: str, *, up: str | None) -> str:
    keep = "".join(hidden("path", p) for p in paths)
    base = f'{hidden("csrf", csrf)}{hidden("device", device)}{keep}'
    nav = "".join(
        f'<button class="fx-row fx-folder" name="browse" value="{esc(f)}">'
        f'<span class="n">{icon("folder")} {esc(basename(f))}{esc(separator(here))}</span><span class="s"></span>'
        '<span class="m"></span><span class="d"></span></button>'
        for f in folders
    ) or '<div class="item sm muted">No folders here.</div>'
    up_button = (
        f'<button class="btn btn-ghost btn-sm" name="browse" value="{esc(up)}">{icon("left")}Up</button>' if up else ""
    )
    names = ", ".join(basename(p) for p in paths[:5]) + (f" and {len(paths) - 5} more" if len(paths) > 5 else "")
    return f"""<section class="panel">
<div class="list-head stack gap2"><span class="panel-title">Move {len(paths)} item{"s" if len(paths) != 1 else ""}</span>
<span class="small muted mono">{esc(names)}</span></div>
<form method="post" action="/devices/files/move">{base}
<div class="row wrap" style="justify-content:space-between;padding:var(--space-3) var(--space-6)">
<span class="row" style="gap:var(--space-2)">{up_button}<span class="sm mono">{esc(here)}</span></span></div>
{nav}</form>
<form method="post" action="/devices/files/move" class="row wrap" style="justify-content:flex-end;gap:var(--space-2);padding:var(--space-4) var(--space-6)">
{base}{hidden("to", here)}{hidden("confirm", "yes")}
<span class="small faint grow" style="min-width:200px">Nothing is replaced: an item whose name is already used here stays where it is.</span>
<a class="btn btn-secondary btn-sm" href="{esc(link("dir", device, parent(paths[0]) if paths else here))}">Cancel</a>
<button class="btn btn-primary btn-sm">Move here</button></form></section>"""


def delete_confirm(device: str, directory: str, items: list[dict[str, Any]], csrf: str, *, mode: str) -> str:
    rows = "".join(
        f'<div class="fx-row"><span class="n">{esc(basename(i["path"]))}{esc(separator(i["path"])) if i.get("type") == "directory" else ""}</span>'
        f'<span class="s">{esc(human_size(i.get("size")) if i.get("type") == "file" else "folder")}</span>'
        f'<span class="m">{esc(short_time(i.get("modified")))}</span><span class="d"></span></div>'
        for i in items
    )
    folders = sum(1 for i in items if i.get("type") == "directory")
    if mode == "trash":
        effect = "They go to the device's trash, where you can restore them."
    else:
        effect = "This device deletes permanently: they cannot be restored."
    inside = f" {folders} of them {'is a folder' if folders == 1 else 'are folders'}, deleted with everything inside." if folders else ""
    keep = "".join(hidden("path", i["path"]) for i in items)
    return f"""<section class="panel">
<div class="list-head stack gap2"><span class="panel-title">Delete {len(items)} item{"s" if len(items) != 1 else ""}?</span>
<span class="sm {"muted" if mode == "trash" else "strong"}">{esc(effect + inside)}</span></div>
{rows}
<form method="post" action="/devices/files/delete" class="row wrap" style="justify-content:flex-end;gap:var(--space-2);padding:var(--space-4) var(--space-6)">
{hidden("csrf", csrf)}{hidden("device", device)}{hidden("dir", directory)}{keep}{hidden("confirm", "yes")}
<a class="btn btn-secondary btn-sm" href="{esc(link("dir", device, directory))}">Cancel</a>
<button class="btn btn-primary btn-sm">{"Move to trash" if mode == "trash" else "Delete permanently"}</button></form></section>"""


def copy_picker(
    source_device: str, paths: list[str], devices: list[str], device: str, here: str, folders: list[str], csrf: str,
    *, up: str | None, back: str, sync: bool = False, delete_mode: str = "trash",
) -> str:
    """Choose a destination device and folder for copying ``paths`` (or syncing one folder) from ``source_device``."""
    action = "/devices/files/sync" if sync else "/devices/files/copy"
    keep = "".join(hidden("path", p) for p in paths)
    base = f'{hidden("csrf", csrf)}{hidden("device", source_device)}{hidden("dir", back)}{keep}'
    tabs = "".join(
        f'<button class="btn btn-{"primary" if d == device else "secondary"} btn-sm" name="dest_device" value="{esc(d)}"'
        f'{" aria-pressed=true" if d == device else ""}>{esc(d)}</button>'
        for d in devices
    )
    nav = "".join(
        f'<button class="fx-row fx-folder" name="browse" value="{esc(f)}">'
        f'<span class="n">{icon("folder")} {esc(basename(f))}{esc(separator(here))}</span><span class="s"></span>'
        '<span class="m"></span><span class="d"></span></button>'
        for f in folders
    ) or '<div class="item sm muted">No folders here.</div>'
    up_button = (
        f'<button class="btn btn-ghost btn-sm" name="browse" value="{esc(up)}">{icon("left")}Up</button>' if up else ""
    )
    names = ", ".join(basename(p) for p in paths[:5]) + (f" and {len(paths) - 5} more" if len(paths) > 5 else "")
    if sync:
        title = f"Sync {esc(names)} from {esc(source_device)}"
        gone = "go to the device's trash" if delete_mode == "trash" else "are deleted permanently"
        conflict_choices = "".join(
            f'<option value="{v}">{label}</option>' for v, label in (
                ("skip", "leave both, report it"), ("both", "keep both versions"), ("newer", "keep the newer"),
                ("source", "keep the source's"), ("destination", "keep the destination's"),
            )
        )
        options = f"""<div class="stack gap2" style="flex-basis:100%">
<span class="small muted">Syncs {esc(basename(paths[0]))} with the folder of the same name in this folder. Unchanged files
are left alone; what is copied is checked with SHA-256.</span>
<span class="row small" style="gap:var(--space-4)"><label class="row" style="gap:6px"><input type="radio" name="direction"
value="one_way" checked> One way: the destination follows the source</label>
<label class="row" style="gap:6px"><input type="radio" name="direction" value="two_way"> Both ways: changes on either side go to
the other</label></span>
<span class="small strong">One way</span>
<label class="row small" style="gap:6px"><input type="checkbox" name="delete_extra" value="yes"> Delete files that are not in the
source (they {gone}; only after every copy succeeded)</label>
<label class="row small" style="gap:6px"><input type="checkbox" name="overwrite_newer" value="yes"> Replace files changed at the
destination since the last sync (including conflicts: changed on both sides)</label>
<span class="small strong">Both ways</span>
<label class="row small" style="gap:6px">When a file changed on both sides: <select class="input" name="on_conflict"
style="width:auto;padding:4px 8px">{conflict_choices}</select></label>
<label class="row small" style="gap:6px"><input type="checkbox" name="propagate_deletes" value="yes"> Delete on the other side
files deleted on one side since the last sync (never over an edit; only after every copy succeeded)</label>
<label class="row small" style="gap:6px"><input type="checkbox" name="verify" value="yes"> Check every file's contents (slower;
ignores what the last sync of these folders remembered)</label></div>"""
        buttons = (
            '<button class="btn btn-secondary btn-sm" name="dry_run" value="yes">Preview</button>'
            '<button class="btn btn-primary btn-sm">Sync now</button>'
        )
        hint = "Preview shows what would change without changing anything."
    else:
        title = f'Copy {len(paths)} item{"s" if len(paths) != 1 else ""} from {esc(source_device)}'
        options = '<label class="row small" style="gap:6px"><input type="checkbox" name="overwrite" value="yes"> Replace files with the same name</label>'
        buttons = '<button class="btn btn-primary btn-sm">Copy here</button>'
        hint = "Checked with SHA-256 and placed only when complete. Runs in the background."
    return f"""<section class="panel">
<div class="list-head stack gap2"><span class="panel-title">{title}</span>
<span class="small muted mono">{esc(names) if not sync else esc(paths[0])}</span></div>
<form method="post" action="{action}">{base}
<div class="row wrap" style="gap:var(--space-2);padding:var(--space-3) var(--space-6)"><span class="small muted">To device</span>{tabs}</div>
</form>
<form method="post" action="{action}">{base}{hidden("dest_device", device)}
<div class="row wrap" style="justify-content:space-between;padding:var(--space-3) var(--space-6)">
<span class="row" style="gap:var(--space-2)">{up_button}<span class="sm mono">{esc(device)}: {esc(here)}</span></span></div>
{nav}</form>
<form method="post" action="{action}" class="row wrap" style="justify-content:flex-end;gap:var(--space-3);padding:var(--space-4) var(--space-6)">
{base}{hidden("dest_device", device)}{hidden("dest_dir", here)}{hidden("confirm", "yes")}
{options}
<span class="small faint grow" style="min-width:200px">{hint}</span>
<a class="btn btn-secondary btn-sm" href="{esc(link("dir", source_device, back))}">Cancel</a>
{buttons}</form></section>"""


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}" if n else ""


_STATE_LABELS = {
    "queued": "Waiting", "scanning": "Listing", "running": "Copying", "verifying": "Verifying", "completed": "Done",
    "failed": "Stopped", "cancelled": "Cancelled",
}


_TRANSPORT_LABELS = {"direct_lan": "Direct LAN", "direct_tailscale": "Direct Tailscale", "relay": "Gateway Relay"}


def transport_label(j: dict[str, Any]) -> str:
    """How the bytes moved: one label for a file, counts for a folder or sync."""
    if j.get("transport"):
        label = _TRANSPORT_LABELS.get(j["transport"], j["transport"])
        return f"{label} (direct failed: {j['fallback']})" if j.get("fallback") else label
    used = j.get("transports") or {}
    return " · ".join(f"{_TRANSPORT_LABELS.get(k, k)}: {n}" for k, n in sorted(used.items()))


def transfers_listing(jobs: list[dict[str, Any]], csrf: str) -> str:
    rows = []
    for j in jobs:
        state = j["state"]
        size = j.get("size")
        done = j.get("bytes_done") or 0
        progress = f'<progress max="{max(size or 1, 1)}" value="{done if size else 0}"></progress>'
        detail = f"{human_size(done)} of {human_size(size)}" if size is not None else "Starting…"
        if state in ("running", "verifying") and j.get("bytes_per_second"):
            detail += f" · {human_size(j['bytes_per_second'])}/s"
            if j.get("eta_seconds") is not None:
                detail += f" · about {max(1, round(j['eta_seconds']))} s left"
        files = j.get("files")
        plan = j.get("plan")
        summary = ""
        if plan and j.get("direction") == "two_way":
            parts = [
                f"{plan['to_destination']} to {j['destination_device']}", f"{plan['to_source']} to {j['source_device']}",
                f"{plan['unchanged']} unchanged" + (f" ({plan['quick']} known from the last sync)" if plan.get("quick") else ""),
                f"{plan['conflicts']} conflicts (left alone)" if plan["conflicts"] else "",
                f"{plan['resolved']} conflicts settled ({j.get('on_conflict')})" if plan["resolved"] else "",
                f"{plan['edits_kept']} edits kept over deletions" if plan["edits_kept"] else "",
                f"{plan['delete_at_source'] + plan['delete_at_destination']} deletions passed on"
                if plan["delete_at_source"] + plan["delete_at_destination"] else "",
                _plural(plan.get("folders_deleted_at_source", 0) + plan.get("folders_deleted_at_destination", 0),
                        "folder deleted", "folders deleted"),
                _plural(plan.get("folders_kept", 0), "folder kept", "folders kept") + " (changed inside since the last sync)"
                if plan.get("folders_kept") else "",
                f"{plan['clashes']} name clashes" if plan["clashes"] else "",
            ]
            summary = " · ".join(p for p in parts if p)
        elif plan:
            parts = [
                f"{plan['new']} new", f"{plan['changed']} changed",
                f"{plan['unchanged']} unchanged" + (
                    f" ({plan['quick']} known from the last sync)" if plan.get("quick") else ""
                ),
                f"{plan['extra']} to delete" if j.get("delete_extra") else
                (f"{plan['extra']} only at the destination (kept)" if plan["extra"] else ""),
                f"{plan['newer_kept']} newer at the destination (kept)" if plan["newer_kept"] else "",
                f"{plan['conflicts']} conflicts (kept)" if plan["conflicts"] else "",
            ]
            summary = " · ".join(p for p in parts if p)
        if plan and j.get("dry_run"):
            detail = f"Preview: {summary}"
        elif files:
            counts = f"{files['done']} of {files['total']} files"
            counts += f" · {files['skipped']} skipped" if files["skipped"] else ""
            counts += f" · {files['failed']} failed" if files["failed"] else ""
            detail = f"{counts} · {detail}"
            if j.get("current") and state == "running":
                detail += f" · {j['current']}"
        if state == "completed" and plan:
            if not j.get("dry_run"):
                detail = f"Synced: {summary}"
        elif state == "completed" and not files:
            detail = f"{human_size(size)} · SHA-256 {j.get('sha256', '')}" + (" · replaced the old file" if j.get("replaced") else "")
        elif state == "completed":
            detail = f"{files['done']} files · {human_size(size)} · each checked with SHA-256" + (
                f" · {files['skipped']} skipped" if files["skipped"] else ""
            )
        via = transport_label(j)
        if via:
            detail += f" · via {via}"
        label = _STATE_LABELS.get(state, state)
        if state == "completed" and j.get("kind") == "sync":
            label = "Previewed" if j.get("dry_run") else "Synced"
        actions = []
        job_field = f'{hidden("csrf", csrf)}{hidden("job", j["job_id"])}'
        if state in ("queued", "running", "verifying") or (state == "failed" and j.get("resumable")):
            actions.append(
                f'<form method="post" action="/devices/files/transfers/cancel">{job_field}'
                '<button class="btn btn-secondary btn-sm">Cancel</button></form>'
            )
        if state == "failed":
            actions.append(
                f'<form method="post" action="/devices/files/transfers/resume">{job_field}'
                '<button class="btn btn-primary btn-sm">Resume</button></form>'
            )
        if state == "completed" and j.get("dry_run"):
            actions.append(
                f'<form method="post" action="/devices/files/sync/run">{job_field}'
                '<button class="btn btn-primary btn-sm">Run this sync</button></form>'
            )
        error = f'<span class="small" style="grid-column:1/-1;color:var(--color-warn,#e0a040)">{esc(j["error"])}</span>' if j.get("error") else ""
        problems = j.get("problems") or []
        if j.get("dry_run") and j.get("changes"):
            def change(c: dict[str, Any]) -> str:
                why = f" ({esc(c['reason'])})" if c.get("reason") else ""
                return f"<li><span class=mono>{esc(c['path'])}</span>: {esc(c['action'])}{why}</li>"

            listed = "".join(change(c) for c in j["changes"])
            error += (
                f'<details class="small muted" style="grid-column:1/-1"><summary>{len(j["changes"])} planned changes</summary>'
                f'<ul style="margin:4px 0 0 1.2em;padding:0">{listed}</ul></details>'
            )
            problems = []
        if problems:
            listed = "".join(f"<li><span class=mono>{esc(p['path'])}</span>: {esc(p['error'])}</li>" for p in problems)
            more = (files or {}).get("skipped", 0) + (files or {}).get("failed", 0) - len(problems)
            error += (
                f'<details class="small muted" style="grid-column:1/-1"><summary>{len(problems) + max(more, 0)} not copied</summary>'
                f'<ul style="margin:4px 0 0 1.2em;padding:0">{listed}</ul>'
                f'{f"<span>and {more} more</span>" if more > 0 else ""}</details>'
            )
        rows.append(f"""<div class="fx-job" style="padding:var(--space-3) var(--space-6);border-top:1px solid var(--color-neutral-900)">
<span class="fx-name" title="{esc(j['source_path'])}">{esc(basename(j['source_path']))}
<span class="small faint" style="font-family:inherit"> {esc(j['source_device'])} → {esc(j['destination_device'])}: {esc(j['destination_path'])}</span></span>
<span class="row" style="gap:6px"><span class="tag {"tag-accent" if state in ("running", "verifying", "completed") else "tag-neutral"}">{esc(label)}</span>{"".join(actions)}</span>
{progress}<span class="small muted" style="grid-column:1/-1">{esc(detail)}</span>{error}</div>""")
    body = "".join(rows) or '<div class="item sm muted">No copies yet. Select files or folders and choose Copy selected to….</div>'
    return f"""<section class="panel"><div class="list-head"><span class="panel-title">Transfers</span></div>{body}
<div class="foot">Copies run on the gateway in the background. One that stopped keeps what arrived: Resume continues it.
Finished copies are listed for an hour; the list is cleared if the gateway restarts.</div></section>"""


def undo_form(device: str, trash_ids: list[str], csrf: str, *, back: str) -> str:
    if not trash_ids:
        return ""
    ids = "".join(hidden("trash_id", t) for t in trash_ids)
    return f"""<form method="post" action="/devices/files/restore" class="row" style="gap:var(--space-2)">
{hidden("csrf", csrf)}{hidden("device", device)}{hidden("back", back)}{ids}
<button class="btn btn-secondary btn-sm">Undo</button></form>"""


def trash_listing(device: str, result: dict[str, Any], csrf: str) -> str:
    items = [i for i in result.get("items", []) if isinstance(i, dict)]
    rows = []
    for i in items:
        original = str(i.get("original_path", ""))
        when = short_time(i.get("deleted_at"))
        blocked = i.get("original_exists")
        action = (
            '<span class="small faint" title="Something else now has this name; move it away first">name in use</span>'
            if blocked else
            f'<form method="post" action="/devices/files/restore">{hidden("csrf", csrf)}{hidden("device", device)}'
            f'{hidden("trash_id", str(i.get("trash_id", "")))}<button class="btn btn-secondary btn-sm">Restore</button></form>'
        )
        size = "folder" if i.get("type") == "directory" else human_size(i.get("bytes"))
        rows.append(
            f'<div class="fx-row"><span class="stack" style="gap:0;min-width:0" title="{esc(original)}">'
            f'<span class="n">{esc(basename(original))}</span>'
            f'<span class="small faint n" style="font-family:inherit">{esc(parent(original))}</span></span>'
            f'<span class="s">{esc(size)}</span><span class="m">{esc(when)}</span><span class="d">{action}</span></div>'
        )
    body = "".join(rows) or '<div class="item sm muted">The trash is empty.</div>'
    more = (
        f'<div class="foot">Showing the newest {len(items)} of {result.get("total")}.</div>' if result.get("truncated") else ""
    )
    return f"""<section class="panel">
<div class="list-head row" style="justify-content:space-between"><span class="panel-title">Trash on {esc(device)}</span>
<a class="btn btn-ghost btn-sm" href="{esc(link("dir", device))}">{icon("left")}Files</a></div>
<div class="fx-row fx-head"><span>Deleted item</span><span class="s">Size</span><span class="m">Deleted</span><span class="d"></span></div>
{body}{more}</section>"""


def download_button(device: str, path: str) -> str:
    return (
        f'<a class="btn btn-primary btn-sm" href="{esc(link("download", device, path))}" download>'
        f'{icon("download")}Download</a>'
    )


def binary_view(device: str, path: str, message: str, *, download: bool) -> str:
    action = download_button(device, path) if download else ""
    return f"""<section class="panel pad row wrap" style="justify-content:space-between">
<span class="sm muted grow" style="min-width:220px">{esc(message)}</span>{action}</section>"""


def file_view(device: str, path: str, result: dict[str, Any], *, download: bool = False) -> str:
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
<span class="row" style="gap:var(--space-2)">{"".join(nav)}{download_button(device, path) if download else ""}</span></div>
<pre class="fx-pre mono">{numbered}</pre></section>"""


# ------------------------------------------------------------------ transfers

MAX_UPLOAD_CHUNK = 8 * 1024 * 1024
"""The most the gateway accepts in one upload request. The device's own limit (``chunk_size`` from
``upload_begin``, its ``filesystem.max_write_bytes``) is usually lower and is what the page sends."""

_NAME_FORBIDDEN = set('/\\\x00') | {chr(c) for c in range(32)} | {"\x7f"}


def safe_name(name: str) -> str:
    """A file name to upload as: one path component, no separators or control characters."""
    name = (name or "").strip()
    if not name or name in (".", "..") or len(name.encode("utf-8")) > 255 or any(ch in _NAME_FORBIDDEN for ch in name):
        raise ExplorerError("That file name cannot be used. Rename the file and try again.")
    return name


def basename(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or "download"


def content_disposition(name: str) -> str:
    """``attachment`` with an ASCII fallback name and the exact UTF-8 name (RFC 6266 / RFC 5987)."""
    from urllib.parse import quote

    fallback = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "._- ") else "_" for ch in name) or "download"
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(name, safe='')}"


def parse_range(header: str | None, size: int) -> tuple[int, int] | None | str:
    """The single byte range ``header`` asks for as (first, last), None for the whole file, "invalid" for a 416."""
    if not header:
        return None
    unit, _, spec = header.partition("=")
    if unit.strip().lower() != "bytes" or "," in spec:
        return None  # not a single byte range: send the whole file, as a server may
    first_s, _, last_s = spec.strip().partition("-")
    try:
        if first_s == "":
            length = int(last_s)
            if length <= 0:
                return "invalid"
            first, last = max(0, size - length), size - 1
        else:
            first = int(first_s)
            last = int(last_s) if last_s else size - 1
    except ValueError:
        return None
    if first < 0 or first >= size or last < first:
        return "invalid"
    return first, min(last, size - 1)


def download_capable(tools: Any) -> bool:
    return isinstance(tools, list) and TRANSFER_READ_TOOLS <= set(tools)


def upload_capable(tools: Any) -> bool:
    return isinstance(tools, list) and TRANSFER_WRITE_TOOLS <= set(tools)


async def stream_file(
    files: DeviceFiles, device: str, info: dict[str, Any], first: int, last: int, *, verify_whole: bool
):
    """Yield the bytes ``first``..``last`` of the file ``info`` describes, chunk by chunk from the device.

    Each chunk must match its own SHA-256 and come from the same version of the file (its modification
    time is pinned). A whole-file download is also hashed as it goes and compared with ``info["sha256"]``
    at the end; on any mismatch the stream stops with an error, so the browser marks the download failed
    instead of keeping a corrupt file.
    """
    import base64
    import hashlib

    path, pinned = info["path"], info["modified_ns"]
    digest = hashlib.sha256() if verify_whole else None
    offset, sent = first, 0
    files._quiet("dashboard_download_started", device=device, path=path, client=CLIENT, offset=first, size=info["size"])
    try:
        while offset <= last:
            got = await files.call(
                device, "read_file_bytes",
                {"path": path, "offset": offset, "length": last - offset + 1, "expect_modified_ns": pinned},
            )
            data = base64.b64decode(got.get("data", ""))
            if not data or hashlib.sha256(data).hexdigest() != got.get("sha256"):
                raise ExplorerError("A chunk arrived damaged or empty; the download was stopped.")
            data = data[: last - offset + 1]
            if digest is not None:
                digest.update(data)
            offset += len(data)
            sent += len(data)
            yield data
        if digest is not None and digest.hexdigest() != info["sha256"]:
            raise ExplorerError("The downloaded bytes do not match the file's SHA-256; the download was stopped.")
    except BaseException as exc:
        files._quiet(
            "dashboard_download_failed", device=device, path=path, client=CLIENT, bytes=sent,
            reason=str(exc)[:300] or type(exc).__name__,
        )
        raise
    files._quiet(
        "dashboard_download_completed", device=device, path=path, client=CLIENT, bytes=sent,
        sha256=info["sha256"] if verify_whole else None, verified=verify_whole,
    )


def upload_panel(device: str, directory: str, csrf: str) -> str:
    return f"""<section class="panel pad stack gap3" id="fx-upload-panel">
<div class="row wrap" style="justify-content:space-between"><span class="panel-title">Upload</span>
<span class="small faint">Any file type. Checked with SHA-256, placed only when complete. Resumable.</span></div>
<form id="fx-upload" class="row wrap" style="gap:var(--space-3)" data-device="{esc(device)}" data-dir="{esc(directory)}"
 data-csrf="{esc(csrf)}">
 <input type="file" name="files" multiple required class="input" style="flex:1;min-width:220px">
 <button class="btn btn-primary">Upload</button>
</form>
<noscript><div class="note note-warn">Uploading needs JavaScript (it hashes and sends the file in chunks).</div></noscript>
<div id="fx-pending" class="stack gap2"></div>
<div id="fx-progress" class="stack gap2" aria-live="polite"></div>
</section>"""


def needs_upgrade_note(device: str) -> str:
    return (
        f'<div class="note note-warn" role="status">Downloading and uploading need a newer ContextBridge agent on '
        f"{esc(device)}. Run the installer on it again to upgrade; it keeps its identity.</div>"
    )
