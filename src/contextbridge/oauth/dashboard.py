"""Owner dashboard: devices, endpoints and assistant access, usage, and settings.

After signing in with the passphrase and an authenticator code (the same check, and the same
lockout, as the consent and activation pages) the owner has five pages:

* **Devices** (``/devices``): each enrolled device by name, then when it was last seen, its system
  and agent version, and Remove (revokes the device; its connection drops within about a second).
  **Add a device** (``/devices/add``) shows the one-command installers and leads to ``/activate``.
* **Endpoints** (``/devices/endpoints``): the MCP endpoint, how to connect each assistant, and every
  assistant's access, *per device*: which permissions it holds on which computer. Narrowing applies
  on the next request, for tokens already issued too. Widening never exceeds what the assistant's
  token was approved for; to go further the owner requests re-authorization, which the assistant
  completes on the consent page. Every change is kept in the grant's history and the audit log.
* **Files** (``/devices/files``): browse folders, read text files, and download and upload files of any
  type, through the device's own tools and policy, audited as ``client=owner_dashboard`` (see
  ``explorer``). Uploads are driven by ``static/transfer.js``: chunked, SHA-256-checked, resumable.
  Where the device allows writing, folders can also be created, items renamed, moved (several at once,
  with a folder picker) and deleted after a confirmation that says whether the device keeps a trash;
  deleted items can be restored from the device's trash. These are plain forms: no script needed.
* **Usage** (``/devices/usage``): tool calls this month, the daily average, and six months of totals.
* **Settings** (``/devices/settings``): sign out, change the passphrase, light or dark.

**User accounts** get the same pages for their own account under ``/account/devices``: an instance made for that
account (``account``), which looks up devices, assistants, copies and calls in that account only. It has no
sign-in, passphrase or Accounts page of its own; ``account_pages`` says who is signed in.

The session is a random id in a cookie (HttpOnly, SameSite=Strict, Secure on https, ``__Host-``
prefixed) that lasts 15 minutes from sign-in and is kept only in memory, so a gateway restart signs
everyone out. Every change is a POST carrying the session's CSRF token; Remove and Revoke ask for
confirmation first. The pages run no scripts (see ``dashboard_view``), except the Files pages, which load
one same-origin script for uploads (``script-src 'self'``, no inline code). Its JSON requests carry the
CSRF token in a header.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
import socket
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, urlsplit

from starlette.requests import Request
from starlette.responses import (
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Route

from ..computer.audit import AuditError, ComputerAuditLog
from ..computer.copyjobs import CopyError
from ..computer.scopes import ALL_SCOPES, SCOPE_READ
from ..ownership import ADMIN
from ..remote.desktop_sessions import DesktopRefused, DesktopSession, DesktopSessions
from ..remote.registry import DeviceRecord, DeviceRegistry, RegistryError
from . import explorer, gateways
from . import store as store_limits
from .accounts import AccountError, Accounts
from .admin_records import DEFAULT_MINUTES, MAX_REASON, MINUTES, AdminAccessError, AdminSessions, state_of
from .admin_records import describe as describe_session
from .dashboard_view import STYLE, centered, esc, hidden, icon, shell
from .logo import logo
from .store import MIN_PASSPHRASE_LENGTH, OAuthStateError, OAuthStore, assistant_key, clean_label, grant_label, scope_name
from .usage import UsageCounter

if TYPE_CHECKING:
    from ..remote.hub import AgentHub
    from .account_pages import AccountPages

SESSION_SECONDS = 15 * 60
RESET_SHOWN_SECONDS = 30 * 86400  # how long a used password reset link is shown on every page of its user
MAX_SESSIONS = 10
# A device seen this recently but not connected here was most likely heard by another gateway process.
RECENT_SECONDS = 3 * 60
THEME_COOKIE = "cb_theme"
LOCAL_DEVICE = "local"
TRANSFER_SCRIPT = "/devices/files/transfer.js"
TRANSFER_JS = (Path(__file__).parent / "static" / "transfer.js").read_text(encoding="utf-8")

SCOPE_LABELS = {
    "computer:read": ("Read", "Read files and system information"),
    "computer:write": ("Write", "Create, edit and delete files"),
    "computer:execute": ("Execute", "Run permitted commands"),
    "computer:process": ("Process", "End processes"),
    "desktop:observe": ("Desktop", "See window titles and the desktop session"),
    "media:discover": ("Media", "See which cameras and microphones exist"),
    "browser:observe": ("Browser view", "Observe pages and tabs in a managed browser"),
    "browser:act": ("Browser act", "Navigate and interact in a managed browser"),
    "backup:read": ("Backups", "Check for and list disk backups"),
}


# How a remote desktop session ended, where the device gives a code instead of a sentence.
DESKTOP_ENDINGS = {
    "denied": "Someone at the device chose Deny. You can ask again in a few minutes.",
    "stop_button": "Someone at the device stopped it.",
    "hotkey": "Someone at the device stopped it.",
    "locked": "The device was locked.",
    "device_transferred": "The device is being transferred to another account.",
    "session_changed": "Someone else signed in at the device.",
    "expired": "The time was up.",
    "disconnected": "It was disconnected.",
    "viewer_left": "The viewer's connection was lost.",
    "gateway_lost": "The device lost its connection to this gateway.",
    "agent_stopped": "ContextBridge stopped on the device.",
    "capture_stopped": "The device could not go on capturing its screen.",
    "banner_closed": "The notice on the device was closed.",
    "too_many_attempts": "Too many wrong tickets were offered to the device.",
}


def ago(when: datetime | None, now: datetime | None = None) -> str:
    """'just now', '5 minutes ago', '10 hours ago', '7 days ago'."""
    if when is None:
        return "not since the gateway started"
    now = now or datetime.now(timezone.utc)
    seconds = max(0, int((now - when).total_seconds()))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = seconds // size
            return f"{count} {unit}{'s' if count != 1 else ''} ago"
    return "just now"


def _parse(value: Any) -> datetime | None:
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _length(minutes: int) -> str:
    hours = minutes // 60
    return f"{minutes} minutes" if not hours else f"{hours} hour{'s' if hours > 1 else ''}"


def _is_loopback_url(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _stamp(when: Any) -> str:
    parsed = _parse(when)
    return f"{parsed:%b} {parsed.day} {parsed:%H:%M}" if parsed else ""


def _nice_ceiling(value: int) -> int:
    """The smallest 1, 2 or 5 times a power of ten at or above ``value`` (at least 10)."""
    step = 10
    while True:
        for factor in (1, 2, 5):
            if step * factor >= value:
                return step * factor
        step *= 10


_OWN_LINKS = re.compile(r'((?:href|action|formaction)=")/devices(?=[/?#"])')


class OwnerDashboard:
    def __init__(
        self,
        *,
        public_url: str,
        registry: DeviceRegistry,
        store: OAuthStore,
        audit: ComputerAuditLog,
        describe: Callable[[], list[dict[str, Any]]],
        client_address: Callable[[Request], str | None],
        page: Callable[..., Response],
        allow_scopes: tuple[str, ...] = ALL_SCOPES,
        device_allowed: Callable[[str], bool] = lambda device: True,
        tool_scopes: dict[str, tuple[str, ...]] | None = None,
        usage: UsageCounter | None = None,
        files: explorer.DeviceFiles | None = None,
        allowed_redirect_hosts: tuple[str, ...] = (),
        gateway_checker: gateways.DiscoveryChecker | None = None,
        accounts: Accounts | None = None,
        hub: AgentHub | None = None,
        forget_account: Callable[[str], None] | None = None,
        account: str = ADMIN,
        email: str = "",
        user_pages: AccountPages | None = None,
        admin_sessions: AdminSessions | None = None,
        devices_of: Callable[[str], list[dict[str, Any]]] | None = None,
        reachable: Callable[[str, str], bool] = lambda device, account: False,
        desktops: DesktopSessions | None = None,
    ) -> None:
        # Open as admin: a user's dashboard shows and answers the sessions on its devices; the admin's opens them
        # (``devices_of`` lists an account's devices, ``reachable`` says which ones a session could open).
        self.admin_sessions, self._devices_of, self._reachable = admin_sessions, devices_of, reachable
        # Whose dashboard this is: every device, grant, copy and count on it is this account's.
        self.account, self.email, self._user_pages = account, email, user_pages
        self.base = "" if account == ADMIN and user_pages is None else "/account"
        self.public_url = public_url.rstrip("/")
        self.registry = registry
        self.store = store
        self.audit = audit
        self._describe = describe
        self._client_address = client_address
        self._page = page
        self.allow_scopes = tuple(s for s in ALL_SCOPES if s in allow_scopes)
        self._device_allowed = device_allowed
        self._tool_scopes = tool_scopes or {}
        self.usage = usage or UsageCounter(getattr(audit, "path", None))
        self.files = files
        # Only used to tell gateway origins apart for display: authorization never reads it from here.
        self.allowed_redirect_hosts = tuple(h.lower() for h in allowed_redirect_hosts)
        self.gateway_checks = gateway_checker or gateways.DiscoveryChecker()
        self.accounts = accounts
        self.hub = hub
        self._forget_account = forget_account  # deletes what else is kept about a removed account
        self.desktops = desktops
        self.gateway_name = socket.gethostname().split(".")[0].lower()
        self._sessions: dict[str, dict[str, Any]] = {}
        secure = urlsplit(self.public_url).scheme == "https"
        # __Host- makes the browser refuse the cookie unless it is Secure, host-only and Path=/.
        self.cookie = "__Host-cb_owner" if secure else "cb_owner"
        self._secure = secure
        self.admin_cookie = "__Host-cb_admin" if secure else "cb_admin"

    def routes(self) -> list[Route]:
        return [
            Route("/devices", self._home, methods=["GET"]),
            Route("/devices/add", self._add, methods=["GET"]),
            Route("/devices/endpoints", self._endpoints, methods=["GET"]),
            Route("/devices/files", self._files_page, methods=["GET"]),
            Route("/devices/files/view", self._file_page, methods=["GET"]),
            Route("/devices/files/download", self._download, methods=["GET"]),
            Route("/devices/files/rename", self._rename_page, methods=["GET"]),
            Route("/devices/files/rename", self._rename, methods=["POST"]),
            Route("/devices/files/mkdir", self._mkdir, methods=["POST"]),
            Route("/devices/files/move", self._move, methods=["POST"]),
            Route("/devices/files/delete", self._delete, methods=["POST"]),
            Route("/devices/files/trash", self._trash_page, methods=["GET"]),
            Route("/devices/files/copy", self._copy, methods=["POST"]),
            Route("/devices/files/sync", self._sync, methods=["POST"]),
            Route("/devices/files/sync/run", self._sync_run, methods=["POST"]),
            Route("/devices/files/transfers", self._transfers_page, methods=["GET"]),
            Route("/devices/files/transfers/cancel", self._transfer_cancel, methods=["POST"]),
            Route("/devices/files/transfers/resume", self._transfer_resume, methods=["POST"]),
            Route("/devices/files/restore", self._restore, methods=["POST"]),
            Route(TRANSFER_SCRIPT, self._transfer_script, methods=["GET"]),
            Route("/devices/files/upload/begin", self._upload_begin, methods=["POST"]),
            Route("/devices/files/upload/chunk", self._upload_chunk, methods=["POST"]),
            Route("/devices/files/upload/status", self._upload_status, methods=["POST"]),
            Route("/devices/files/upload/commit", self._upload_commit, methods=["POST"]),
            Route("/devices/files/upload/cancel", self._upload_cancel, methods=["POST"]),
            Route("/devices/usage", self._usage_page, methods=["GET"]),
            Route("/devices/settings", self._settings, methods=["GET"]),
            Route("/devices/login", self._login, methods=["POST"]),
            Route("/devices/logout", self._logout, methods=["POST"]),
            Route("/devices/remove", self._remove, methods=["POST"]),
            Route("/devices/revoke-grant", self._revoke_grant, methods=["POST"]),
            Route("/devices/revoke-older", self._revoke_older, methods=["POST"]),
            Route("/devices/label", self._label, methods=["POST"]),
            Route("/devices/revoke-assistant", self._revoke_assistant, methods=["POST"]),
            Route("/devices/grant-access", self._grant_access, methods=["POST"]),
            Route("/devices/reauth", self._reauth, methods=["POST"]),
            Route("/devices/cancel-reauth", self._cancel_reauth, methods=["POST"]),
            Route("/devices/gateways/revoke", self._revoke_gateway, methods=["POST"]),
            Route("/devices/gateways/profile", self._name_profile, methods=["POST"]),
            Route("/devices/gateways/check", self._check_gateway, methods=["POST"]),
            Route("/devices/passphrase", self._passphrase, methods=["POST"]),
            Route("/devices/theme", self._theme, methods=["POST"]),
            Route("/devices/admin-access", self._admin_access, methods=["POST"]),
            *([
                Route("/devices/accounts", self._accounts, methods=["GET"]),
                Route("/devices/accounts/change", self._change_account, methods=["POST"]),
                Route("/devices/accounts/view", self._account_view, methods=["GET"]),
                Route("/devices/accounts/open", self._open_as_admin, methods=["POST"]),
                Route("/admin/end", self._end_admin_session, methods=["POST"]),
                Route("/devices/give", self._give, methods=["POST"]),
                Route("/devices/keep", self._keep, methods=["POST"]),
            ] if self.accounts is not None else []),
            *([
                Route("/devices/desktop", self._desktop_page, methods=["GET"]),
                Route("/devices/desktop/open", self._desktop_open, methods=["POST"]),
                Route("/devices/desktop/session", self._desktop_session, methods=["GET"]),
                Route("/devices/desktop/close", self._desktop_close, methods=["POST"]),
            ] if self.desktops is not None else []),
        ]

    # Named one by one, so that a page added to the admin's dashboard is not a user's until it is listed here.
    _USER_PAGES = frozenset({
        "_home", "_add", "_remove", "_endpoints", "_grant_access", "_label", "_reauth", "_cancel_reauth",
        "_revoke_grant", "_revoke_older", "_revoke_assistant", "_revoke_gateway", "_name_profile",
        "_check_gateway", "_files_page", "_file_page", "_download", "_rename_page", "_rename", "_mkdir",
        "_move", "_delete", "_trash_page", "_restore", "_copy", "_sync", "_sync_run", "_transfers_page",
        "_transfer_cancel", "_transfer_resume", "_upload_begin", "_upload_chunk", "_upload_status",
        "_upload_commit", "_upload_cancel", "_usage_page", "_settings", "_theme", "_admin_access",
    })

    def user_routes(self) -> list[tuple[str, str, list[str]]]:
        """(path, method name, HTTP methods) of the pages a user account has."""
        return [
            (self.base + r.path, r.endpoint.__name__, sorted((r.methods or set()) - {"HEAD"}))
            for r in self.routes() if r.endpoint.__name__ in self._USER_PAGES
        ]

    # ------------------------------------------------------------ helpers

    @property
    def _actor(self) -> str:
        return "owner_dashboard" if self.account == ADMIN else "user_dashboard"

    def _log(self, event: str, **fields: Any) -> None:
        try:
            self.audit.record(event, **({} if self.account == ADMIN else {"account": self.account}), **fields)
        except AuditError:
            pass

    def _session(self, request: Request) -> dict[str, Any] | None:
        if self._user_pages is not None:
            found = self._user_pages.signed_in(request)
            return found[0] if found and found[1]["id"] == self.account else None
        now = time.time()
        self._sessions = {k: v for k, v in self._sessions.items() if v["expires_at"] > now}
        return self._sessions.get(request.cookies.get(self.cookie, ""))

    async def _authorized_form(self, request: Request) -> tuple[dict[str, Any] | None, Any]:
        """The session and form of a POST that carries the session's CSRF token, else (None, form)."""
        session = self._session(request)
        form = await request.form()
        if session is None or not secrets.compare_digest(str(form.get("csrf", "")), session["csrf"]):
            return None, form
        return session, form

    def _signed_out(self) -> Response:
        return RedirectResponse(self.base or "/devices", status_code=303)

    @staticmethod
    def _theme_of(request: Request) -> str:
        return "light" if request.cookies.get(THEME_COOKIE) == "light" else "dark"

    def _render(
        self, request: Request, body: str, *, status: int = 200, title: str = "Devices", scripts: tuple[str, ...] = (),
    ) -> Response:
        extra = {"scripts": scripts} if scripts else {}
        if self.base:  # the pages' own links; text from devices is escaped, so it holds no bare quote
            body = _OWN_LINKS.sub(rf"\1{self.base}/devices", body)
        return self._page(
            body, status=status, raw=True, style=STYLE + explorer.STYLE, title=f"{esc(title)} · ContextBridge",
            html_attrs=f'data-theme="{self._theme_of(request)}"', **extra,
        )

    def _screen(
        self, request: Request, session: dict[str, Any], current: str, content: str, *, status: int = 200,
        title: str = "", notice: str = "", error: str = "", scripts: tuple[str, ...] = (),
    ) -> Response:
        flash = "".join([
            f'<div class="note note-ok" role="status">{esc(notice)}</div>' if notice else "",
            f'<div class="note note-warn" role="alert">{esc(error)}</div>' if error else "",
        ])
        body = shell(
            flash + self._admin_notices(session) + content, current=current, device_count=len(self._devices()), gateway=self.gateway_name,
            calls_this_month=int(self.usage.summary(account=self.account)["this_month"]), accounts=self.accounts is not None,
            **({} if self.account == ADMIN else {"who": self.email}),
        )
        return self._render(request, body, status=status, title=title or current.title(), scripts=scripts)

    @staticmethod
    def _csrf(session: dict[str, Any]) -> str:
        return hidden("csrf", session["csrf"])

    # ------------------------------------------------------------ sign-in

    async def _login(self, request: Request) -> Response:
        form = await request.form()
        address = self._client_address(request)
        failure = self.store.verify_owner(str(form.get("passphrase", "")), str(form.get("totp", "")), client=address)
        if failure is not None:
            self._log("dashboard_sign_in_failed", reason=failure, peer=address)
            if failure == "locked":
                minutes = max(1, round((self.store.locked_until(address) - time.time()) / 60))
                return self._login_form(
                    request, error=f"Too many failed attempts. Sign-in is locked for about {minutes} minutes.",
                    status=429,
                )
            return self._login_form(request, error="Wrong passphrase or authenticator code.", status=401)
        while len(self._sessions) >= MAX_SESSIONS:
            del self._sessions[min(self._sessions, key=lambda k: self._sessions[k]["expires_at"])]
        session_id = secrets.token_urlsafe(32)
        self._sessions[session_id] = {"csrf": secrets.token_urlsafe(24), "expires_at": time.time() + SESSION_SECONDS}
        self._log("dashboard_signed_in", peer=address)
        response = RedirectResponse("/devices", status_code=303)
        response.set_cookie(
            self.cookie, session_id, max_age=SESSION_SECONDS, path="/", secure=self._secure, httponly=True,
            samesite="strict",
        )
        return response

    async def _logout(self, request: Request) -> Response:
        session, _ = await self._authorized_form(request)
        if session is not None:
            self._sessions = {k: v for k, v in self._sessions.items() if v is not session}
            self._end_this_browsers(request)
            if self.desktops is not None:
                self.desktops.close_opened_by(session, "signed_out")
        response = RedirectResponse("/devices", status_code=303)
        for cookie in (self.cookie, self.admin_cookie):
            response.delete_cookie(cookie, path="/", secure=self._secure, httponly=True, samesite="strict")
        return response

    def _login_form(self, request: Request, *, error: str = "", status: int = 200) -> Response:
        body = centered(f"""
<div class="brand" style="padding:0">{logo(30)}
<div><b>ContextBridge</b><span>Remote MCP</span></div></div>
<div><h5>Sign in</h5><p class="sm muted">Manage your devices and the assistants that can reach them.</p></div>
{f'<div class="note note-warn" role="alert">{esc(error)}</div>' if error else ""}
<form method="post" action="/devices/login" class="stack gap4">
<div class="field"><label for="pp">Passphrase</label>
<input class="input" id="pp" type="password" name="passphrase" autocomplete="current-password" required></div>
<div class="field"><label for="code">Authenticator code</label>
<input class="input mono" id="code" name="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required></div>
<button class="btn btn-primary">Sign in</button>
</form>{'<p class="sm muted">Were you invited? <a href="/account">Sign in to your account</a>.</p>' if self.accounts else ""}""")
        return self._render(request, body, status=status, title="Sign in")

    # ------------------------------------------------------------ devices

    def _devices(self) -> list[dict[str, Any]]:
        return [d for d in self._describe() if d.get("device", "") != LOCAL_DEVICE]

    def _loopback_warning(self) -> str:
        if not _is_loopback_url(self.public_url):
            return ""
        return f"""<div class="note note-warn" role="alert">This gateway's public URL is {esc(self.public_url)}, which
only this computer can reach. Assistants and new devices elsewhere cannot use the addresses below. Set
<code>remote.public_url</code> to the https address clients reach (for example https://mcp.contextbridge.app) and
restart the gateway.</div>"""

    @staticmethod
    def _elsewhere_warning(devices: list[dict[str, Any]]) -> str:
        """Warn when no device is connected here although some were heard from moments ago.

        Online means connected to *this* process's agent listener. "Last seen" also comes from a state
        file the live hub rewrites every minute, so a second gateway sharing the state directory sees
        recent times for devices it holds no connection to, and would otherwise call them all offline.
        """
        if any(d.get("online") for d in devices):
            return ""
        now = datetime.now(timezone.utc)
        recent = [
            d.get("device", "") for d in devices
            if (seen := _parse(d.get("last_seen"))) is not None and (now - seen).total_seconds() <= RECENT_SECONDS
        ]
        if not recent:
            return ""
        return f"""<div class="note note-warn" role="alert">No device is connected to this gateway, yet
{esc(", ".join(recent))} {"was" if len(recent) == 1 else "were"} heard from in the last few minutes. If this
persists, another ContextBridge gateway is probably running with the same state directory and the agents are
connected to that one. Check which process listens on the agent port and serves the public URL.</div>"""

    def _not_offered_note(self, devices: list[dict[str, Any]]) -> str:
        """For a user: which devices the operator's config keeps from assistants and the Files page."""
        kept = [d["device"] for d in devices if not self._device_allowed(d["device"])] if self.account != ADMIN else []
        return (
            f'<div class="note note-warn" role="note">Assistants and the Files page cannot reach {esc(", ".join(kept))}: '
            "this gateway's settings do not allow it. Ask the person who invited you.</div>" if kept else ""
        )

    @staticmethod
    def _seen(device: dict[str, Any], now: datetime) -> str:
        if device.get("online"):
            return f"Online now · connected {ago(_parse(device.get('connected_since')), now)}"
        if _parse(device.get("last_seen")) is None:
            return "Not seen since the gateway started"
        return f"Last seen {ago(_parse(device.get('last_seen')), now)}"

    _TRANSFER_WAITS = {
        "offline": "Waiting for the device to come online and confirm",
        "unsupported": "Its agent is too old to confirm; run the installer on it again to upgrade it",
        "releasing": "Ending what is running on it",
        "released": "Nothing is running on it; finishing",
    }
    _QUARANTINE_WAITS = {
        "offline": "Offline. What was running on it is ended when it next connects",
        "unsupported": "Its agent is too old to confirm that what was running on it has ended",
        "releasing": "Ending what is running on it",
        "released": "Nothing is running on it for its old owner",
    }

    def _recipients(self) -> list[dict[str, Any]]:
        """The user accounts a device can be given to now."""
        if self.accounts is None or self.hub is None:
            return []
        return [a for a in self.accounts.all() if self.accounts.user(a["id"]) is not None]

    def _device_rows(self, session: dict[str, Any], devices: list[dict[str, Any]]) -> str:
        now = datetime.now(timezone.utc)
        rows = []
        can_give = bool(self._recipients())
        for device in devices:
            name = device.get("device", "")
            online = bool(device.get("online"))
            info = device.get("info") or {}
            details = " · ".join(filter(None, [
                info.get("platform"), info.get("agent_version") and f"agent {info['agent_version']}",
            ]))
            reconnect = "" if online else (
                '<a class="btn btn-ghost btn-sm" href="/devices/add" title="Run the installer on it again">Reconnect</a>'
            )
            tag = f'<span class="tag {"tag-accent" if online else "tag-neutral"}">{"Online" if online else "Offline"}</span>'
            waits, give = "", ""
            if device.get("transfer"):
                tag = '<span class="tag tag-neutral">Being transferred</span>'
                waits = (
                    f'<span class="small muted">Refuses every call. {esc(self._TRANSFER_WAITS[device["transfer"]])}.</span>'
                )
                give = f"""<form method="post" action="/devices/keep">{self._csrf(session)}{hidden("device", name)}
 <button class="btn btn-secondary btn-sm">Cancel transfer</button></form>""" if self.accounts is not None else ""
            elif can_give and device.get("device_id"):
                give = f"""<form method="post" action="/devices/give">{self._csrf(session)}{hidden("device", name)}
 <button class="btn btn-quiet">Transfer</button></form>"""
            rows.append(f"""
<div class="item">
 <span class="dot{' on' if online else ''}" aria-hidden="true"></span>
 <div class="grow stack" style="gap:2px"><span class="name">{esc(name)}</span>
 <span class="seen small muted">{esc(self._seen(device, now))}</span>
 {f'<span class="small fainter">{esc(details)}</span>' if details else ""}{waits}</div>
 {tag}
 {reconnect}{self._desktop_button(session, name)}{give}
 <form method="post" action="/devices/remove">{self._csrf(session)}{hidden("device", name)}
 <button class="btn btn-quiet">Remove</button></form>
</div>""")
        return "".join(rows) or '<div class="item muted sm">No devices yet. Add one to let your AI clients reach it.</div>'

    # ------------------------------------------------------------ remote desktop

    def _desktop_button(self, session: dict[str, Any], name: str) -> str:
        if self.desktops is None or not self.desktops.available(name):
            return ""
        opened = self.desktops.current(name)
        if opened is None:
            return f'<a class="btn btn-secondary btn-sm" href="/devices/desktop?device={quote(name)}">Connect</a>'
        return (f'<form method="post" action="/devices/desktop/close">{self._csrf(session)}'
                f'{hidden("session", opened.session_id)}<button class="btn btn-secondary btn-sm">Disconnect screen</button></form>')

    async def _desktop_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        name = request.query_params.get("device", "")
        assert self.desktops is not None
        if not self.desktops.available(name):
            return self._devices_page(request, session, error="That device is offline, or remote desktop is off on it.",
                                      status=404)
        return self._desktop_form(request, session, name)

    def _desktop_form(self, request: Request, session: dict[str, Any], name: str, *, error: str = "",
                      status: int = 200) -> Response:
        control = self.desktops is not None and self.desktops.mode(name) == "control"
        body = centered(f"""<h5>{"Control" if control else "View"} {esc(name)}{"" if control else "'s screen"}</h5>
<p class="sm muted">Someone at {esc(name)} must allow it with its own mouse or keyboard. This computer must be signed in
to Tailscale as the same user. The picture travels over Tailscale, never through this gateway.</p>
{f'<div class="note note-warn" role="alert">{esc(error)}</div>' if error else ""}
<form method="post" action="/devices/desktop/open" class="stack gap4">{self._csrf(session)}{hidden("device", name)}
<div class="field"><label for="code">New authenticator code</label>
<input class="input mono" id="code" name="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required autofocus></div>
<div class="actions"><a class="btn btn-secondary" href="/devices">Cancel</a><button class="btn btn-primary">Connect</button></div></form>""")
        return self._render(request, body, status=status, title=f"View {name}")

    async def _desktop_open(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        assert self.desktops is not None
        name, address = str(form.get("device", "")), self._client_address(request)
        if not self.desktops.available(name):
            return self._devices_page(request, session, error="That device is offline, or remote desktop is off on it.",
                                      status=404)
        failure = self.store.verify_owner_code(str(form.get("totp", "")), client=address)
        if failure is not None:
            self._log("remote_desktop_code_refused", reason=failure, device=name, peer=address)
            if failure == "locked":
                minutes = max(1, round((self.store.locked_until(address) - time.time()) / 60))
                return self._desktop_form(request, session, name, status=429,
                                          error=f"Too many failed attempts. Try again in about {minutes} minutes.")
            return self._desktop_form(request, session, name, status=401, error=(
                "That code is wrong or was already used. If you just signed in with it, wait for the next one."))
        try:
            opened = await self.desktops.open(name, opened_by=session, peer=address)
        except DesktopRefused as exc:
            return self._devices_page(request, session, error=str(exc), status=409)
        except AuditError:
            return self._devices_page(request, session, error="The audit log can't be written, so nothing was opened.",
                                      status=503)
        return RedirectResponse(f"/devices/desktop/session?id={opened.session_id}", status_code=303)

    def _own_desktop(self, session: dict[str, Any], session_id: str) -> DesktopSession | None:
        assert self.desktops is not None
        found = self.desktops.get(session_id)
        return found if found is not None and found.opened_by is session else None

    async def _desktop_session(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        assert self.desktops is not None
        opened = self._own_desktop(session, request.query_params.get("id", ""))
        if opened is None:
            return self._devices_page(request, session, error="That remote desktop session is over.", status=404)
        link = self.desktops.take_link(opened)
        name = esc(opened.device)
        if link is not None:
            # Not a redirect: a redirect's address, ticket included, is easier to end up in a proxy's log.
            body = f"""<meta http-equiv="refresh" content="0;url={esc(link)}"><h5>Opening {name}</h5>
<p class="sm muted">The viewer opens from {name} itself, over Tailscale. If nothing happens, this computer may not be
connected to Tailscale.</p><div class="actions"><a class="btn btn-secondary" href="/devices">Devices</a>
<a class="btn btn-primary" href="{esc(link)}">Open the viewer</a></div>"""
        elif opened.state in ("opening", "asking"):
            text = f"Waiting for someone at {name} to choose Allow." if opened.state == "asking" else f"Asking {name}…"
            body = f"""<meta http-equiv="refresh" content="1"><h5>Connecting to {name}</h5>
<p class="sm muted" role="status">{text}</p><form method="post" action="/devices/desktop/close" class="actions">
{self._csrf(session)}{hidden("session", opened.session_id)}<button class="btn btn-secondary">Cancel</button></form>"""
        elif opened.state == "ended":
            body = f"""<h5>{name} did not connect</h5><p class="sm muted">{esc(DESKTOP_ENDINGS.get(opened.reason, opened.reason))}</p>
<div class="actions"><a class="btn btn-secondary" href="/devices">Devices</a>
<a class="btn btn-primary" href="/devices/desktop?device={quote(opened.device)}">Try again</a></div>"""
        else:
            body = f"""<h5>{name} is open in the viewer</h5><p class="sm muted">Each link works once. To start over,
disconnect first.</p><form method="post" action="/devices/desktop/close" class="actions">{self._csrf(session)}
{hidden("session", opened.session_id)}<a class="btn btn-secondary" href="/devices">Devices</a>
<button class="btn btn-primary">Disconnect</button></form>"""
        return self._render(request, centered(body), title=f"View {opened.device}")

    async def _desktop_close(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        assert self.desktops is not None
        found = self.desktops.get(str(form.get("session", "")))  # the owner may end one opened in an earlier sign-in
        if found is not None:
            self.desktops.close(found, "disconnected")
        return self._devices_page(request, session, notice=f"Disconnected {found.device}." if found else "")

    async def _home(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out() if self.base else self._login_form(request)
        return self._devices_page(request, session)

    def _devices_page(
        self, request: Request, session: dict[str, Any], *, notice: str = "", error: str = "", status: int = 200
    ) -> Response:
        devices = self._devices()
        content = f"""
<header class="page-head"><div><h2>Devices</h2><p>Machines your AI clients can reach through the gateway.</p></div>
<a class="btn btn-primary" href="/devices/add" style="padding:9px 14px">{icon("plus")}Add a device</a></header>
{self._loopback_warning()}{self._elsewhere_warning(devices)}{self._not_offered_note(devices)}
<section class="panel">
 <div class="list-head"><span class="panel-title">Your devices <span class="faint" style="font-weight:400">· {len(devices)}</span></span></div>
 {self._device_rows(session, devices)}
 <div class="foot">Your AI clients reach these devices through an endpoint. <a href="/devices/endpoints">Manage endpoints</a></div>
</section>"""
        return self._screen(request, session, "devices", content, notice=notice, error=error, status=status)

    async def _add(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        os_name = "linux" if request.query_params.get("os") == "linux" else "windows"
        base = esc(self.public_url)
        tabs = "".join(
            f'<a href="/devices/add?os={key}"{" aria-current=page" if key == os_name else ""}>{label}</a>'
            for key, label in (("windows", "Windows"), ("linux", "Linux"))
        )
        recommended = '<span class="tag tag-accent" style="padding:1px 8px">Recommended</span>'
        if os_name == "windows":
            methods = f"""
<details class="method" open><summary><div class="grow stack" style="gap:2px">
 <span class="row strong" style="gap:var(--space-2);font-size:14px">Download and run{recommended}</span>
 <span class="small faint">Easiest option. No commands to type.</span></div><span class="chev">{icon("caret")}</span></summary>
 <div class="method-body"><a class="btn btn-primary" href="/install/ContextBridgeSetup.cmd" style="padding:10px">{icon("download")}Download ContextBridgeSetup.cmd</a>
 <span class="small muted">Double-click the file and approve the administrator prompt. SmartScreen may warn: the file is not signed.</span></div>
</details>
<details class="method"><summary><div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">PowerShell setup script</span>
 <span class="small faint">One command in PowerShell as Administrator.</span></div><span class="chev">{icon("caret")}</span></summary>
 <div class="method-body"><pre class="cmd">irm -ErrorAction Stop '{base}/install/remote-windows.ps1' | iex</pre>
 <span class="small muted">Installs Python and Git with winget if they are missing.</span></div>
</details>
<details class="method"><summary><div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">Manual (advanced)</span>
 <span class="small faint">Clone the repository and use your own Python 3.11+.</span></div><span class="chev">{icon("caret")}</span></summary>
 <div class="method-body"><pre class="cmd">git clone https://github.com/Deep-Sixed/ContextBridge C:\\ContextBridge
cd C:\\ContextBridge; py -3 -m venv .venv
.venv\\Scripts\\python -m pip install -e .</pre>
 <span class="small muted">Then run <code>contextbridge-agent activate</code> with <code>--server {base}</code>.</span></div>
</details>"""
        else:
            methods = f"""
<div class="stack" style="gap:2px"><span class="row strong" style="gap:var(--space-2);font-size:14px">Quick setup{recommended}</span>
<span class="small faint">Run as the user the agent should run as, not root. Asks for sudo only to install missing packages.</span></div>
<pre class="cmd"><span class="prompt">$ </span>curl -fsSL {base}/install/remote-linux.sh | sh</pre>
<span class="small faint">Installs into ~/.local/share/contextbridge and runs as a systemd user service. Options go after
<code>sh -s --</code>, for example <code>--name NAME</code> or <code>--policy full</code>.</span>"""
        content = f"""
<a class="btn btn-ghost btn-sm" href="/devices" style="align-self:flex-start">{icon("left")}Devices</a>
{self._loopback_warning()}
<div class="panel stack gap6" style="padding:var(--space-8)">
 <div class="stepper"><span class="on"><b>1</b>Choose method</span><span><b>2</b>Approve</span><span><b>3</b>Verify</span></div>
 <div><h4>Connect a device</h4><p class="muted" style="font-size:14px">The agent runs on the device and dials out to your
 gateway, so it needs no inbound ports. It enforces its own policy and keeps its own audit log.</p></div>
 <div class="tabs">{tabs}</div>
 <div class="stack gap3">{methods}</div>
 <div class="row wrap" style="justify-content:space-between">
  <span class="small faint grow" style="min-width:220px">Run the installer on the new computer. It will display an
  eight-character activation code. Enter that code on the activation page and approve the device. No SSH configuration
  or manually generated credentials are required.</span>
  <a class="btn btn-secondary" href="/activate">I have a code{icon("right")}</a>
 </div>
 <p class="small faint">To reconnect or upgrade a device, run the same command on it again: it keeps its identity. Once
 approved, it appears on <a href="/devices">Devices</a> as Online.</p>
</div>"""
        return self._screen(request, session, "devices", content, title="Add a device")

    async def _remove(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        name = str(form.get("device", ""))
        record = self.registry.by_name(name, self.account)
        if record is None:
            return self._devices_page(request, session, error=f"No active device named {name!r}.", status=404)
        if form.get("confirm") != "yes":
            return self._confirm(
                request, session, title=f"Remove {name}?",
                text=f"{name} is disconnected at once and can no longer connect. Assistants lose access to it. "
                     "To add it back later, run the installer on it again.",
                action="/devices/remove", fields={"device": name}, verb="Remove", back="/devices",
            )
        try:
            self.registry.revoke(record.device_id)
        except RegistryError as exc:
            return self._devices_page(request, session, error=str(exc), status=409)
        self._log("device_revoked_by_owner", device=name, device_id=record.device_id, via="dashboard")
        return self._devices_page(request, session, notice=f"Removed {name}.")

    def _to_hand_over(
        self, session: dict[str, Any], request: Request, form: Any
    ) -> tuple[DeviceRecord | None, Callable[..., Response]]:
        """The device a transfer form names, and the page it came from: one of the admin's by its name, or a
        quarantined one by its id. A user's device is never found this way."""
        if form.get("device_id"):
            wanted = next((d for d in self.registry.quarantined() if d.device_id == form.get("device_id")), None)
            return wanted, lambda **kw: self._accounts_page(request, session, **kw)
        return (
            self.registry.by_name(str(form.get("device", "")), self.account),
            lambda **kw: self._devices_page(request, session, **kw),
        )

    async def _give(self, request: Request) -> Response:
        """Transfer one of the admin's devices, or a quarantined one, to another account."""
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        record, page = self._to_hand_over(session, request, form)
        if record is None:
            return page(error="There is no such device.", status=404)
        name, orphan = record.name, record.quarantine is not None
        people = self._recipients()
        if orphan:
            people = [{"id": ADMIN, "email": "Site admin (you)"}, *people]
        chosen = next((a for a in people if a["id"] == form.get("to")), None)
        if form.get("confirm") != "yes" or chosen is None:
            if not people:
                return page(error="There is no active user account to give it to.", status=409)
            able = self.hub.can_release(record.device_id) if self.hub is not None else None
            warn = {
                None: "It is offline now, so the transfer waits until it connects again.",
                False: "Its agent is too old to confirm a transfer. Run the installer on it again first, or the transfer "
                       "waits, and the device refuses every call, until you do.",
            }.get(able, "")
            options = "".join(f'<option value="{esc(a["id"])}">{esc(a["email"])}</option>' for a in people)
            about = """<p class="sm muted">The device stays connected and keeps its files, but it leaves your account. You and
your assistants can no longer reach it. To get it back, its new owner must remove it and you add it again.</p>
<p class="sm muted">Commands, browsers and uploads running on it for you are stopped. Its new owner starts with no
assistant connected to it.</p>""" if not orphan else """<p class="sm muted">Its owner's account was removed, but this may still be
that person's computer, with their files on it. Its new owner can reach those files, and the person is not told. Transfer it
only if they agreed, or if the computer is not theirs.</p>"""
            which = hidden("device_id", record.device_id) if orphan else hidden("device", name)
            back = "/devices/accounts" if orphan else "/devices"
            body = centered(f"""<h5>Transfer {esc(name)}?</h5>{about}
{f'<div class="note note-warn" role="note">{esc(warn)}</div>' if warn else ""}
<form method="post" action="/devices/give" class="stack gap4">{self._csrf(session)}{which}
{hidden("confirm", "yes")}<div class="field"><label for="to">New owner</label>
<select class="input" id="to" name="to" required><option value="">Choose an account</option>{options}</select></div>
<div class="actions"><a class="btn btn-secondary" href="{back}">Cancel</a>
<button class="btn btn-primary">Transfer</button></div></form>""")
            return self._render(request, body, title=f"Transfer {name}")
        assert self.hub is not None
        try:
            moving = self.registry.start_transfer(record.device_id, owner=record.owner, to=chosen["id"])
        except RegistryError as exc:
            return page(error=f"Not transferred: {exc}.", status=409)
        self._log("device_transfer_started", device=name, device_id=moving.device_id, to=chosen["id"])
        self.hub.check_transfers()
        return page(notice=f"Transferring {name} to {chosen['email']}. It leaves this list once it has confirmed.")

    async def _keep(self, request: Request) -> Response:
        """Cancel a transfer that has not finished."""
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        record, page = self._to_hand_over(session, request, form)
        try:
            if record is None:
                raise RegistryError("the transfer has already finished")
            self.registry.cancel_transfer(record.device_id, owner=record.owner)
        except RegistryError as exc:
            return page(error=f"Not cancelled: {exc}.", status=409)
        self._log("device_transfer_cancelled", device=record.name, device_id=record.device_id)
        if self.hub is not None:
            self.hub.check_transfers()
        return page(notice=f"Cancelled. {record.name} stays {'quarantined' if record.quarantine else 'yours'}.")

    def _confirm(
        self, request: Request, session: dict[str, Any], *, title: str, text: str, action: str,
        fields: dict[str, str], verb: str, back: str,
    ) -> Response:
        body = centered(f"""<h5>{esc(title)}</h5><p class="sm muted">{esc(text)}</p>
<form method="post" action="{esc(action)}" class="actions">{self._csrf(session)}
{"".join(hidden(k, v) for k, v in fields.items())}{hidden("confirm", "yes")}
<a class="btn btn-secondary" href="{esc(back)}">Cancel</a><button class="btn btn-primary">{esc(verb)}</button></form>""")
        return self._render(request, body, title=title)

    # ---------------------------------------------------------- endpoints

    def _federation(self) -> gateways.Federation:
        return gateways.federate(self.store.clients(self.account), self.allowed_redirect_hosts)

    def _grants(
        self, federation: gateways.Federation | None = None, clients: list[dict[str, Any]] | None = None
    ) -> list[dict[str, Any]]:
        """Every active grant. ``clients`` (as :meth:`OAuthStore.clients` returns them) reads that state instead."""
        rows = []
        clients = self.store.clients(self.account) if clients is None else clients
        classes = (federation or gateways.federate(clients, self.allowed_redirect_hosts)).classes
        for client in clients:
            kind = classes.get(client["client_id"])
            hosts = sorted({urlsplit(u).netloc for u in client.get("redirect_uris", []) if "://" in u})
            loopback = bool(hosts) and all(_is_loopback_url("http://" + h) for h in hosts)
            for grant in client["grants"]:
                if grant.get("revoked_at") is not None or grant.get("refresh_expires_at", 0) <= time.time():
                    continue
                created = _parse(grant.get("created_at"))
                used = _parse(grant.get("last_issued_at")) or created
                rows.append({
                    "grant_id": grant["grant_id"],
                    "client_id": client["client_id"],
                    "client_name": grant_label(grant, client),
                    "assistant": client.get("client_name") or "Unnamed client",
                    "key": assistant_key(client),
                    "approved_from": grant.get("approved_from") or "",
                    "hosts": hosts,
                    "origin": "Local PKCE" if loopback else ", ".join(hosts) or "unknown origin",
                    "devices": list(grant.get("devices", [])),
                    "scopes": list(grant.get("scopes", [])),
                    "device_scopes": self.store.device_scopes(grant),
                    "history": list(grant.get("history", [])),
                    "reauth": bool(grant.get("reauth_requested_at")),
                    "created": created,
                    "since": created.strftime("%b %d, %Y %H:%M UTC") if created else "unknown",
                    "approved": f"{created:%b} {created.day}" if created else "unknown",
                    "used": used,
                    # Holds an access token that has not expired: the assistant used it within the last hour or so.
                    "live": any(exp > time.time() for exp in grant.get("access", {}).values()),
                    # Gateway grouping, for display only (see gateways.py): never consulted for access.
                    "grouped": kind is not None and kind.kind in (gateways.GATEWAY, gateways.POSSIBLE),
                    "flags": list(kind.flags) if kind is not None else [],
                    "cli_link": bool(kind is not None and kind.cli_link),
                })
        return sorted(
            rows, key=lambda r: (r["client_name"].lower(), r["created"] or datetime.min.replace(tzinfo=timezone.utc))
        )

    def _assistants(self, grants: list[dict[str, Any]] | None = None) -> list[list[dict[str, Any]]]:
        """Direct grants grouped into named connections (assistant + the owner's name for it), newest token first.

        A new authorization replaces the earlier grants of its connection, but grants from before that,
        or from before connections had names, can still be several per connection. The first in each
        group is the one in use; the dashboard manages that one and lists the rest so they can be revoked
        or renamed into a connection of their own (a second account of the same assistant, for example).

        A gateway's delegations are left out: they have their own section, one entry per principal, and
        nothing done to a group here (revoking its idle connections, say) may reach them.
        """
        oldest = datetime.min.replace(tzinfo=timezone.utc)
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for grant in self._grants() if grants is None else grants:
            if grant["grouped"]:
                continue
            groups.setdefault((grant["client_name"].lower(), grant["key"]), []).append(grant)
        for members in groups.values():
            members.sort(key=lambda g: (g["used"] or oldest, g["created"] or oldest), reverse=True)
        return [groups[key] for key in sorted(groups)]

    def _assistant_of(self, grant_id: str, grants: list[dict[str, Any]] | None = None) -> list[dict[str, Any]] | None:
        return next((group for group in self._assistants(grants) if any(g["grant_id"] == grant_id for g in group)), None)

    def _capabilities(self) -> dict[str, dict[str, Any]]:
        """Each device an assistant may be given: what it can do at all, and a short description.

        For an online device that is what its agent offers (a read-only agent has no write tools);
        otherwise the scopes it was approved for. The dashboard can only narrow what a device allows.
        """
        caps: dict[str, dict[str, Any]] = {}
        for row in self._describe():
            name = row.get("device", "")
            if not name or not self._device_allowed(name):
                continue
            if name == LOCAL_DEVICE:
                scopes = set(ALL_SCOPES)
            else:
                record = self.registry.by_name(name, self.account) if self.registry is not None else None
                scopes = set(record.scopes if record is not None else row.get("scopes") or [])
                tools = row.get("tools")
                if row.get("online") and isinstance(tools, list) and self._tool_scopes:
                    scopes &= {s for t in tools for s in self._tool_scopes.get(t, ())}
            scopes &= set(self.allow_scopes)
            info = row.get("info") or {}
            platform = str(info.get("platform") or "").split(" ")[0]
            mode = "full" if set(self.allow_scopes) <= scopes else ("read-only" if scopes <= {SCOPE_READ} else "limited")
            caps[name] = {
                "scopes": scopes,
                "host": " · ".join(filter(None, ["this gateway" if name == LOCAL_DEVICE else platform, mode])),
            }
        return caps

    def _rename_form(self, session: dict[str, Any], grant: dict[str, Any], verb: str) -> str:
        """A small 'name this connection' form: tells two accounts of one assistant apart."""
        return (
            f'<details class="rename"><summary class="btn btn-quiet">{esc(verb)}</summary>'
            f'<form method="post" action="/devices/label" class="row" style="gap:var(--space-2);margin-top:var(--space-2)">'
            f'{self._csrf(session)}{hidden("grant", grant["grant_id"])}'
            f'<input class="input" name="label" maxlength="60" value="{esc(grant["client_name"])}" '
            f'aria-label="Connection name" style="min-height:30px;font-size:13px">'
            '<button class="btn btn-secondary btn-sm">Save</button></form></details>'
        )

    def _connections(self, session: dict[str, Any], group: list[dict[str, Any]]) -> str:
        """Every connection an assistant holds: the one in use, then older ones, each revocable."""
        if len(group) < 2:
            return ""
        now = datetime.now(timezone.utc)
        rows = []
        for index, grant in enumerate(group):
            devices = grant["devices"]
            what = (
                f'{"Token issued" if index == 0 else "Last token"} {ago(grant["used"], now)} · approved {grant["approved"]}'
                f'{" from " + grant["approved_from"] if grant["approved_from"] else ""} · '
                f'{len(devices)} device{"s" if len(devices) != 1 else ""}'
                f'{": " + ", ".join(devices) if devices else ""}'
            )
            label = (
                '<span class="tag tag-accent">In use</span>' if index == 0 or grant["live"]
                else '<span class="tag tag-neutral">Idle</span>'
            )
            rows.append(
                f'<div class="row" style="gap:var(--space-3);padding:var(--space-2) 0;border-top:1px solid var(--color-neutral-900)">'
                f'{label}<span class="grow small muted">{esc(what)}</span>'
                f'{self._rename_form(session, grant, "Name it")}'
                f'<form method="post" action="/devices/revoke-grant">{self._csrf(session)}{hidden("grant", grant["grant_id"])}'
                f'<button class="btn btn-quiet">Revoke</button></form></div>'
            )
        idle = len(self._idle(group))
        bulk = (
            f'<form method="post" action="/devices/revoke-older">{self._csrf(session)}{hidden("grant", group[0]["grant_id"])}'
            f'<button class="btn btn-secondary btn-sm">Revoke {idle} idle connection{"s" if idle != 1 else ""}</button></form>'
            if idle else ""
        )
        return f"""<div class="stack gap2">
 <div class="row wrap" style="gap:var(--space-2)"><span class="small faint grow">Connections · {len(group)}. These are
 from before connections had names. More than one <em>In use</em> usually means two accounts (two people's
 {esc(group[0]["assistant"])}): name the other one to give it its own panel, then revoke the idle ones. The permissions
 above are for the newest.</span>{bulk}</div>
 <div>{"".join(rows)}</div>
</div>"""

    def _grant_panel(
        self, session: dict[str, Any], group: list[dict[str, Any]], caps: dict[str, dict[str, Any]], open_: bool,
        *, bare: bool = False,
    ) -> str:
        """The panel of a connection; ``bare`` leaves out its own expander, for use inside a profile's."""
        grant = group[0]
        scopes = self.allow_scopes
        token = set(grant["scopes"])
        current = grant["device_scopes"]
        name = grant["client_name"]
        cols = f"minmax(96px,1.4fr) repeat({len(scopes)},minmax(52px,1fr))"
        head = "".join(
            f'<span style="text-align:center" title="{esc(SCOPE_LABELS[s][1])}">{esc(SCOPE_LABELS[s][0])}</span>'
            for s in scopes
        )

        def row(device: str, granted: bool) -> str:
            cap = caps.get(device, {"scopes": set(), "host": "not connected"})
            # What the owner could tick, so saving can tell "unticked" from "never offered".
            shown = " ".join(s for s in scopes if s in cap["scopes"])
            cells = [hidden("shown", f"{device}|{shown}")]
            for s in scopes:
                label = SCOPE_LABELS[s][0]
                if s not in cap["scopes"]:
                    dormant = "Approved for this assistant, but " if s in current.get(device, []) else ""
                    cells.append(
                        f'<div class="cell"><span class="deny" title="{esc(dormant)}{esc(device)} does not allow '
                        f'{esc(scope_name(s))}">—</span></div>'
                    )
                    continue
                beyond = s not in token
                title = f"{label} isn't in this assistant's token scopes" if beyond else f"{label} on {device}"
                cells.append(
                    f'<div class="cell"><label class="{"beyond" if beyond else ""}" title="{esc(title)}">'
                    f'<input type="checkbox" name="perm" value="{esc(device)}|{esc(s)}"'
                    f'{" checked" if s in current.get(device, []) else ""} aria-label="{esc(label)} on {esc(device)}">'
                    "</label></div>"
                )
            return (
                f'<div class="grid grid-row{"" if granted else " out"}" style="grid-template-columns:{cols}">'
                f'<div class="stack" style="line-height:1.3"><span class="devname mono sm">{esc(device)}</span>'
                f'<span class="fainter" style="font-size:11px">{esc(cap["host"])}</span></div>{"".join(cells)}</div>'
            )

        granted = sorted(d for d in current if current[d])
        others = sorted(d for d in caps if d not in granted)
        rows = "".join(row(d, True) for d in granted)
        if others:
            rows += (
                f'<div class="grid" style="grid-template-columns:{cols}"><span class="grid-sep">Not in this grant: '
                "tick a permission to add the device</span></div>" + "".join(row(d, False) for d in others)
            )
        beyond = sorted(
            {s for d in granted for s in current[d] if s not in token and s in caps.get(d, {}).get("scopes", set())},
            key=ALL_SCOPES.index,
        )
        reauth = ""
        if beyond:
            where = "; ".join(f"{SCOPE_LABELS[s][0]} on {', '.join(d for d in granted if s in current[d])}" for s in beyond)
            gid_field = self._csrf(session) + hidden("grant", grant["grant_id"])
            action = (
                '<div class="row wrap" style="gap:var(--space-2)"><span class="tag tag-accent">Requested · consent page '
                f'on next connection</span><form method="post" action="/devices/cancel-reauth">{gid_field}'
                '<button class="btn btn-secondary btn-sm">Cancel request</button></form></div>' if grant["reauth"] else
                f'<form method="post" action="/devices/reauth">{gid_field}'
                '<button class="btn btn-primary btn-sm">Request re-authorization</button></form>'
            )
            reauth = f"""<div class="note note-ok row wrap"><div class="grow stack" style="gap:2px;min-width:220px">
<span class="sm strong">{esc(where)} isn't covered by {esc(name)}'s token</span>
<span class="small muted">Until {esc(name)} re-authorizes, the gateway enforces only what its token allows. Requesting it
lets the current token run until it expires (at most an hour); the assistant then reconnects through the consent page,
where you approve it again. Until then it cannot refresh, so if you deny that page or it never
reconnects, it loses access: cancel the request to keep its current access instead.</span></div>{action}</div>"""
        history = "".join(
            f'<span class="at">{esc(_stamp(h.get("at")))}</span><span class="what">'
            f'{esc(("Owner " if h.get("by") == "owner" else "") + str(h.get("text", "")))}</span>'
            for h in grant["history"][:4]
        ) or '<span class="at"></span><span class="what fainter">No changes recorded yet.</span>'
        count = len(granted)
        connections = f" · {len(group)} connections" if len(group) > 1 else ""
        assistant = f"{grant['assistant']} · " if grant["assistant"].lower() != name.lower() else ""
        approved_from = f" · approved from {grant['approved_from']}" if grant["approved_from"] else ""
        # A gateway names its own delegations, and each is managed alone.
        rename = "" if grant["grouped"] else self._rename_form(session, grant, "Rename")
        revoke = "/devices/revoke-grant" if grant["grouped"] else "/devices/revoke-assistant"
        tags = (
            '<span class="tag tag-accent">Re-authorization requested</span>' if grant["reauth"] else
            '<span class="tag tag-outline">Needs re-authorization</span>' if beyond else ""
        )
        flags = grant.get("flags") or []
        claim_note = ""
        if flags:
            tags += (
                f'<span class="tag tag-outline" title="{esc("; ".join(flags))}">'
                f"Claims {esc(gateways.PRODUCT)} · not verified</span>"
            )
            claim_note = (
                '<div class="note note-warn small" role="note">This client presents itself as a '
                f"{esc(gateways.PRODUCT)} delegation, but {esc('; '.join(flags))}. It is listed as a direct "
                "connection and is treated like any other client.</div>"
            )
        elif grant.get("cli_link"):
            tags += f'<span class="tag tag-neutral">Claims {esc(gateways.PRODUCT)} CLI link</span>'
        chips = "".join(f'<code class="chip">{esc(s)}</code>' for s in grant["scopes"])
        summary = f"""
<details class="grant" id="{esc(grant["grant_id"])}"{" open" if open_ else ""}>
<summary class="row" style="padding:var(--space-4) var(--space-6)"><div class="grow stack" style="gap:2px">
<span class="strong" style="font-size:14px">{esc(name)}</span>
<span class="small faint">{esc(assistant)}{esc(grant["origin"])} · {count} device{"s" if count != 1 else ""}{esc(approved_from)}{connections}</span></div>
{tags}<span class="chev">{icon("caret")}</span></summary>
<div class="grant-body">"""
        body = f"""
 {claim_note}
 <div class="row wrap small muted" style="gap:var(--space-2)"><span>Token scopes</span>{chips}
 <span class="fainter">· approved {esc(grant["approved"])}. The gateway never enforces more than these.</span></div>
 <form method="post" action="/devices/grant-access" class="stack gap6">{self._csrf(session)}{hidden("grant", grant["grant_id"])}
  <div class="grid-scroll"><div class="grid grid-head" style="grid-template-columns:{cols}"><span>Device</span>{head}</div>{rows}</div>
  <div class="legend"><span>— That device doesn't allow it. The dashboard never raises a device's own limits, and agents
  run with the account and token chosen when they were installed.</span>
  <span class="row" style="gap:6px"><span class="swatch"></span>Outside the token's scopes</span></div>
  <div class="row wrap" style="justify-content:flex-end;gap:var(--space-2)">
   <span class="small faint grow" style="min-width:200px">Removals apply on the next request, including for tokens already issued.</span>
   <button type="reset" class="btn btn-secondary btn-sm">Discard</button>
   <button class="btn btn-primary btn-sm">Save changes</button></div>
 </form>
 {reauth}
 <div class="stack gap2"><span class="small faint">Recent changes</span><div class="log">{history}</div></div>
 {self._connections(session, group)}
 <div class="row wrap" style="justify-content:flex-end;gap:var(--space-2)">{rename}
 <form method="post" action="{revoke}">{self._csrf(session)}
 {hidden("grant", grant["grant_id"])}<button class="btn btn-secondary btn-sm muted">Revoke access</button></form></div>
"""
        if bare:
            return f'<div class="stack gap6" id="{esc(grant["grant_id"])}">{tags and f"<div>{tags}</div>"}{body}</div>'
        return f"{summary}{body}</div>\n</details>"

    def _endpoints_page(
        self, request: Request, session: dict[str, Any], *, open_grant: str = "", notice: str = "", error: str = "",
        status: int = 200,
    ) -> Response:
        endpoint = self.public_url + "/mcp"
        federation = self._federation()
        all_grants = self._grants(federation)
        assistants = self._assistants(all_grants)
        caps = self._capabilities()
        wanted = open_grant or (assistants[0][0]["grant_id"] if assistants else "")
        panels = "".join(
            self._grant_panel(session, group, caps, any(g["grant_id"] == wanted for g in group)) for group in assistants
        ) or (
            '<div class="panel pad sm muted">No assistant has direct access. Connect one below.</div>'
        )
        gateway_section = self._gateways_section(
            session, federation, {g["grant_id"]: g for g in all_grants if g["grouped"]}, caps, open_grant
        )
        sign_in = (
            "Sign in with your passphrase and an authenticator code." if self.account == ADMIN
            else "Choose “Continue with my account” and sign in as you do here."
        )
        clients = (
            ("GPT", "ChatGPT", "Paste the connector URL into a custom connector.", [
                ("Add a connector", (
                    "In ChatGPT, open Settings, Apps & Connectors, and create a custom connector with the endpoint URL."
                )),
                ("Approve on the consent page", (
                    f"{sign_in} Only read starts ticked; "
                    "set more per device here afterwards."
                ))]),
            ("CL", "Claude", "Paste the connector URL into a custom connector.", [
                ("Add a connector", "In Claude, open Settings, Connectors, Add custom connector, and paste the endpoint URL."),
                ("Approve on the consent page", "Only computer:read starts ticked; anything more is a deliberate choice.")]),
            ("GEM", "Gemini / Antigravity", "Add ContextBridge as a custom MCP server.", [
                ("Add the server", "Register the endpoint URL as a remote MCP server."),
                ("Approve on the consent page", "Pick the devices it may use, then adjust permissions here.")]),
            ("MCP", "Any MCP client", "Cursor, VS Code, OpenCode, custom agents.", [
                ("Register the endpoint", "Add it as a remote MCP server; it signs in with OAuth."),
                ("Authorize once", "Access is kept per assistant and can be narrowed or revoked here at any time.")]),
        )

        def steps(items: list[tuple[str, str]]) -> str:
            return "".join(
                f'<li><span class="num">{i}</span><div class="stack" style="gap:2px"><span class="sm strong">{esc(t)}</span>'
                f'<span class="sm muted">{esc(b)}</span></div></li>'
                for i, (t, b) in enumerate(items, 1)
            )

        client_rows = "".join(f"""
<details class="disclosure" style="border-top:1px solid var(--color-neutral-900)">
<summary><span class="mono-badge">{mono}</span><div class="grow stack" style="gap:2px">
<span class="strong" style="font-size:14px">{esc(title)}</span><span class="small faint">{esc(desc)}</span></div>
<span class="row sm" style="gap:6px;color:var(--color-accent-300)">Set up<span class="chev">{icon("caret")}</span></span></summary>
<ol class="steps">{steps(items)}</ol>
</details>""" for mono, title, desc, items in clients)
        content = f"""
<header class="page-head"><div><h2>Endpoints</h2><p>Where your assistants connect. Every client shares the same devices,
policies and audit log.</p></div></header>
{self._loopback_warning()}
<section class="panel pad stack gap4">
 <div class="row" style="align-items:flex-start"><div class="grow stack" style="gap:2px"><span class="panel-title">Remote endpoint</span>
 <span class="sm muted">For ChatGPT, Claude and other cloud clients, published through your tunnel.</span></div>
 <span class="tag tag-accent">OAuth</span></div>
 <input class="input urlbox" readonly value="{esc(endpoint)}" aria-label="Endpoint URL">
 <span class="small faint">Select the address and copy it into your assistant.</span>
</section>
{gateway_section}
<section class="stack gap3" id="direct">
 <div class="stack" style="gap:2px"><div class="row panel-title" style="gap:var(--space-2)"><span class="muted">{icon("shield")}</span>Direct assistant access</div>
 <div class="sm muted">Assistants connected to this gateway themselves. Pairing creates a minimal read grant. Set each assistant's devices and permissions here, per device.
 Reductions apply on the next request, including for existing tokens.</div></div>
 {panels}
</section>
{self._evicted_section()}
<section class="panel">
 <div style="padding:var(--space-6) var(--space-6) var(--space-4)"><div class="panel-title" style="margin-bottom:2px">Connect a client</div>
 <div class="sm muted">Add the remote endpoint as a custom connector. The client opens a consent page where you approve it.</div></div>
 {client_rows}
</section>"""
        return self._screen(request, session, "endpoints", content, notice=notice, error=error, status=status)

    async def _endpoints(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        return self._endpoints_page(request, session, open_grant=request.query_params.get("open", ""))

    def _found_grant(self, grant_id: str) -> dict[str, Any] | None:
        return next((g for g in self._grants() if g["grant_id"] == grant_id), None)

    async def _grant_access(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        grant_id = str(form.get("grant", ""))
        found = self._found_grant(grant_id)
        if found is None:
            return self._endpoints_page(request, session, error="That access was already revoked.", status=404)
        caps = self._capabilities()
        before = found["device_scopes"]
        wanted: dict[str, set[str]] = {}
        for value in form.getlist("perm"):
            device, _, scope = str(value).partition("|")
            # Only what the device itself allows and remote use permits; anything else is ignored.
            if device in caps and scope in caps[device]["scopes"]:
                wanted.setdefault(device, set()).add(scope)
        # A permission the page showed as "—" had no checkbox, so leaving it out says nothing: it keeps what
        # it had. The page says what it offered, because a device's limits can change before the save.
        offered = {d: set(v["scopes"]) for d, v in caps.items()}
        for value in form.getlist("shown"):
            device, _, scopes = str(value).partition("|")
            offered[device] = set(scopes.split())
        ticked = {str(value) for value in form.getlist("perm")}
        for device, held in before.items():
            could_untick = set(held) & offered.get(device, set())
            kept = {s for s in could_untick if f"{device}|{s}" in ticked}
            # Unticking everything a device showed removes the device, with nothing left behind.
            if could_untick and not kept and not wanted.get(device):
                continue
            wanted.setdefault(device, set()).update(kept, set(held) - could_untick)
        after = {d: [s for s in ALL_SCOPES if s in v] for d, v in wanted.items() if v}
        changes = []
        for device in sorted(set(before) | set(after)):
            old, new = set(before.get(device, [])), set(after.get(device, []))
            if not old and new:
                changes.append(f"added {device} with {', '.join(scope_name(s) for s in ALL_SCOPES if s in new)}")
            elif old and not new:
                changes.append(f"removed {device}")
            else:
                for s in ALL_SCOPES:
                    if s in new and s not in old:
                        changes.append(f"allowed {scope_name(s)} on {device}")
                    elif s in old and s not in new:
                        changes.append(f"removed {scope_name(s)} on {device}")
        if not changes:
            return self._endpoints_page(request, session, open_grant=grant_id, notice="No changes to save.")
        try:
            self.store.set_device_scopes(grant_id, after, changes=changes)
        except OAuthStateError as exc:
            return self._endpoints_page(request, session, error=str(exc), status=409)
        self._log(
            "oauth_grant_changed", client=found["client_id"], grant=grant_id, by=self._actor,
            before=before, after=after, changes=changes,
        )
        note = f"Saved {len(changes)} change{'s' if len(changes) != 1 else ''} for {found['client_name']}."
        if any(s not in found["scopes"] for v in after.values() for s in v):
            note += " Some permissions are outside its token and need re-authorization before they apply."
        return self._endpoints_page(request, session, open_grant=grant_id, notice=note)

    async def _reauth(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        grant_id = str(form.get("grant", ""))
        found = self._found_grant(grant_id)
        if found is None:
            return self._endpoints_page(request, session, error="That access was already revoked.", status=404)
        wanted = sorted(
            {s for v in found["device_scopes"].values() for s in v if s not in found["scopes"]}, key=ALL_SCOPES.index
        )
        if not wanted:
            return self._endpoints_page(
                request, session, open_grant=grant_id, notice="Its token already covers everything ticked."
            )
        try:
            self.store.request_reauth(grant_id, [scope_name(s) for s in wanted], found["device_scopes"])
        except OAuthStateError as exc:
            return self._endpoints_page(request, session, error=str(exc), status=409)
        self._log("oauth_reauth_requested", client=found["client_id"], grant=grant_id, scopes=wanted, by=self._actor)
        return self._endpoints_page(
            request, session, open_grant=grant_id,
            notice=f"Requested re-authorization. {found['client_name']} sees the consent page when its current token expires.",
        )

    async def _cancel_reauth(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        grant_id = str(form.get("grant", ""))
        found = self._found_grant(grant_id)
        if found is None:
            return self._endpoints_page(request, session, error="That access was already revoked.", status=404)
        try:
            self.store.cancel_reauth(grant_id)
        except OAuthStateError as exc:
            return self._endpoints_page(request, session, error=str(exc), status=409)
        self._log("oauth_reauth_cancelled", client=found["client_id"], grant=grant_id, by=self._actor)
        return self._endpoints_page(
            request, session, open_grant=grant_id,
            notice=f"Cancelled. {found['client_name']} keeps its current access and refreshes normally.",
        )

    @staticmethod
    def _idle(group: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Connections other than the newest that hold no unexpired access token."""
        return [g for g in group[1:] if not g["live"]]

    async def _revoke_many(
        self, request: Request, *, older_only: bool,
    ) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        grant_id = str(form.get("grant", ""))
        group = self._assistant_of(grant_id)
        if group is None:
            return self._endpoints_page(request, session, error="That access was already revoked.", status=404)
        name = group[0]["client_name"]
        targets = self._idle(group) if older_only else group
        if not targets:
            return self._endpoints_page(request, session, open_grant=grant_id, notice=f"{name} has no idle connections.")
        action = "/devices/revoke-older" if older_only else "/devices/revoke-assistant"

        def confirm(targets: list[dict[str, Any]], *, changed: bool = False) -> Response:
            count = f"{len(targets)} idle connection{'s' if len(targets) != 1 else ''}"
            if older_only:
                title = f"Revoke {name}'s {count}?"
                text = (f"The newest connection (token issued {ago(group[0]['used'])}) and any in use keep working. The "
                        "idle ones stop at once. If one belongs to someone else, name it first so it gets its own panel.")
            else:
                title = f"Revoke all of {name}'s access?"
                text = (f"All {len(targets)} of its connections stop working on the next request. To use it again, "
                        "connect it from the assistant and approve it.")
            if changed:
                text = "Its connections changed since you opened this page; nothing was revoked. " + text
            return self._confirm(
                request, session, title=title, text=text, action=action, verb="Revoke", back="/devices/endpoints",
                fields={"grant": grant_id, "grants": " ".join(sorted(g["grant_id"] for g in targets))},
            )

        if form.get("confirm") != "yes":
            return confirm(targets)
        confirmed = set(str(form.get("grants", "")).split())

        def exactly_what_was_confirmed(clients: list[dict[str, Any]]) -> list[str] | None:
            # Runs inside the store's lock, so a connection used, added or renamed meanwhile is seen.
            now = self._assistant_of(grant_id, self._grants(clients=clients)) or []
            ids = [g["grant_id"] for g in (self._idle(now) if older_only else now)]
            return ids if ids and set(ids) == confirmed else None

        try:
            revoked = self.store.revoke_selected(exactly_what_was_confirmed, by="owner", account=self.account)
        except OAuthStateError:
            group = self._assistant_of(grant_id) or []
            targets = self._idle(group) if older_only else group
            if not targets:
                return self._endpoints_page(
                    request, session, open_grant=grant_id, status=409,
                    error=f"{name}'s connections changed since you opened the page. Nothing was revoked.",
                )
            return confirm(targets, changed=True)
        for revoked_id, client_id in revoked:
            self._log("oauth_grant_revoked", client=client_id, grant=revoked_id, by=self._actor)
        count = f"{len(revoked)} connection{'s' if len(revoked) != 1 else ''}"
        notice = f"Revoked {count} of {name}." + (" The one in use keeps working." if older_only else "")
        return self._endpoints_page(request, session, open_grant=group[0]["grant_id"] if older_only else "", notice=notice)

    async def _label(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        grant_id = str(form.get("grant", ""))
        found = self._found_grant(grant_id)
        if found is None:
            return self._endpoints_page(request, session, error="That access was already revoked.", status=404)
        if found["grouped"]:
            return self._endpoints_page(
                request, session, open_grant=grant_id, error="A gateway names its own delegations.", status=400
            )
        try:
            self.store.set_label(grant_id, str(form.get("label", "")))
        except OAuthStateError as exc:
            return self._endpoints_page(request, session, open_grant=grant_id, error=str(exc), status=400)
        renamed = self._found_grant(grant_id)
        self._log("oauth_grant_renamed", client=found["client_id"], grant=grant_id, label=renamed["client_name"] if renamed else None)
        return self._endpoints_page(
            request, session, open_grant=grant_id,
            notice=f"Renamed to {renamed['client_name'] if renamed else ''}. Approving it again on the consent page "
                   "replaces only this connection.",
        )

    async def _revoke_older(self, request: Request) -> Response:
        return await self._revoke_many(request, older_only=True)

    async def _revoke_assistant(self, request: Request) -> Response:
        return await self._revoke_many(request, older_only=False)

    async def _revoke_grant(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        grant_id = str(form.get("grant", ""))
        found = self._found_grant(grant_id)
        if found is None:
            return self._endpoints_page(request, session, error="That access was already revoked.", status=404)
        if form.get("confirm") != "yes":
            return self._confirm(
                request, session, title=f"Revoke {found['client_name']}'s access?",
                text=f"Approved {found['since']} for {', '.join(found['devices']) or 'no devices'}. Its tokens stop "
                     "working on the next request; to use it again, connect it from the assistant and approve it.",
                action="/devices/revoke-grant", fields={"grant": grant_id}, verb="Revoke", back="/devices/endpoints",
            )
        try:
            self.store.revoke_grant(grant_id, by="owner")
        except OAuthStateError as exc:
            return self._endpoints_page(request, session, error=str(exc), status=409)
        self._log("oauth_grant_revoked", client=found["client_id"], grant=grant_id, by=self._actor)
        return self._endpoints_page(request, session, notice=f"Revoked {found['client_name']} ({found['since']}).")

    _EVICTION_REASONS = {
        "superseded": "its access had been replaced", "all_grants_ended": "all its access had ended",
    }

    def _evicted_section(self) -> str:
        """Approved registrations removed to make room: kept as a record, since their grants already ended."""
        records = self.store.evicted_clients(self.account)
        if not records:
            return ""
        rows = []
        for r in records:
            c = gateways.classify(r, self.allowed_redirect_hosts)
            where = (
                f"{gateways.PRODUCT} delegation via {c.origin}" if c.kind == gateways.GATEWAY else
                f"possible delegation via {c.origin}" if c.kind == gateways.POSSIBLE else
                ", ".join(sorted({urlsplit(u).netloc for u in r.get("redirect_uris", []) if "://" in str(u)})) or "unknown origin"
            )
            last = (r.get("ended_grants") or [{}])[0]
            ended = f"last grant {last.get('reason')} {_stamp(last.get('ended_at'))}" if last.get("reason") else "no grant history kept"
            rows.append(
                f'<span class="at">{esc(_stamp(r.get("evicted_at")))}</span><span class="what">'
                f'{esc(r.get("client_name") or "Unnamed client")} · {esc(where)} · removed because '
                f'{esc(self._EVICTION_REASONS.get(r.get("reason", ""), "it had no access"))} · {esc(ended)}</span>'
            )
        return f"""<details class="panel disclosure" id="evicted"><summary><div class="grow stack" style="gap:2px">
<span class="panel-title">Removed registrations ({len(records)})</span>
<span class="small faint">Registrations with no remaining access, removed to make room for new ones (at most
{store_limits.MAX_CLIENTS if self.account == ADMIN else store_limits.MAX_USER_CLIENTS} are kept). They held no usable token; a client that returns with an old registration
has to register again.</span></div><span class="chev">{icon("caret")}</span></summary>
<div class="log" style="padding:0 var(--space-6) var(--space-4)">{"".join(rows)}</div></details>"""

    # ----------------------------------------------------------- gateways

    _STATUS_TAGS = {
        gateways.ACTIVE: "tag-accent", gateways.REVOKED: "tag-outline",
        gateways.SUPERSEDED: "tag-neutral", gateways.EXPIRED: "tag-neutral",
    }
    _REVOKED_BY = {
        "owner": "by you", "client": "by the client (RFC 7009)",
        "refresh_reuse": "after a used refresh token came back",
    }

    @staticmethod
    def _gateway_anchor(origin: str) -> str:
        return "gw-" + hashlib.sha256(origin.encode()).hexdigest()[:10]

    def _ended_grant(self, grant: gateways.GrantView) -> str:
        ended = _stamp(grant.ended_at)
        by = self._REVOKED_BY.get(grant.by or "", "")
        access = "; ".join(
            f"{', '.join(scope_name(s) for s in scopes) or 'nothing'} on {device}"
            for device, scopes in sorted(grant.device_scopes.items())
        ) or "no devices"
        history = "".join(
            f'<span class="at">{esc(_stamp(h.get("at")))}</span><span class="what">'
            f'{esc(("Owner " if h.get("by") == "owner" else "") + str(h.get("text", "")))}</span>'
            for h in grant.history[:6]
        ) or '<span class="at"></span><span class="what fainter">No history kept.</span>'
        return f"""<details class="disclosure" style="border-top:1px solid var(--color-neutral-900)">
<summary><div class="grow row wrap" style="gap:var(--space-2)"><span class="tag {self._STATUS_TAGS.get(grant.status, "tag-outline")}">{esc(grant.status.title())}</span>
<span class="small faint">approved {esc(_stamp(grant.created_at) or "unknown")}{" · ended " + esc(ended) if ended else ""}{" " + esc(by) if by else ""}{" · " + esc(grant.note) if grant.note else ""}</span></div>
<span class="chev">{icon("caret")}</span></summary>
<div class="stack gap2" style="padding:0 var(--space-6) var(--space-4)"><span class="small muted">Had: {esc(access)}</span>
<div class="log">{history}</div></div></details>"""

    def _gateway_member(
        self, session: dict[str, Any], member: gateways.Member, rows: dict[str, dict[str, Any]],
        caps: dict[str, dict[str, Any]], open_grant: str,
    ) -> str:
        facts = [f"principal {member.principal} (self-reported)"]
        if member.software_version:
            facts.append(f"version {member.software_version} (self-reported)")
        if member.registered_at:
            facts.append(f"registered {_stamp(member.registered_at)}")
        parts = []
        for grant in member.grants:
            row = rows.get(grant.grant_id) if grant.status == gateways.ACTIVE else None
            parts.append(
                self._grant_panel(session, [row], caps, row["grant_id"] == open_grant) if row is not None
                else self._ended_grant(grant)
            )
        if not member.grants:
            status = member.status or gateways.REVOKED
            parts.append(
                f'<div class="row wrap small faint" style="gap:var(--space-2);padding:var(--space-2) 0">'
                f'<span class="tag {self._STATUS_TAGS.get(status, "tag-outline")}">{esc(status.title())}</span>'
                "No grant history kept for this registration.</div>"
            )
        return f"""<div class="stack gap2" style="padding-top:var(--space-2)">
<div class="stack" style="gap:2px"><span class="strong sm">{esc(member.client_name)}</span>
<span class="small faint">{esc(" · ".join(facts))}</span></div>{"".join(parts)}</div>"""

    def _registration(self, member: gateways.Member) -> str:
        """One past or current registration in a profile's history: its facts and the grants that ended."""
        facts = [f"registered {_stamp(member.registered_at)}" if member.registered_at else "registered at an unknown time"]
        if member.software_version:
            facts.append(f"version {member.software_version} (self-reported)")
        facts.append(f"client {member.client_id}")
        ended = "".join(self._ended_grant(g) for g in member.grants if g.status != gateways.ACTIVE)
        if member.active:
            tag, note = gateways.ACTIVE, "in use now"
        else:
            tag = member.grants[0].status if member.grants else (member.status or gateways.REVOKED)
            note = "" if member.grants else "no grant history kept"
        return (
            '<div class="stack" style="gap:2px;padding-top:var(--space-3)">'
            f'<div class="row wrap" style="gap:var(--space-2)"><span class="tag {self._STATUS_TAGS.get(tag, "tag-outline")}">'
            f'{esc(tag.title())}</span><span class="small faint" style="overflow-wrap:anywhere">'
            f'{esc(" · ".join(filter(None, [*facts, note])))}</span></div>{ended}</div>'
        )

    def _profile_name(self, profile: gateways.Profile, names: dict[str, str]) -> str:
        return names.get(profile.key) or gateways.friendly(profile.principal)

    def _profile_panel(
        self, session: dict[str, Any], profile: gateways.Profile, rows: dict[str, dict[str, Any]],
        caps: dict[str, dict[str, Any]], names: dict[str, str], calls: dict[str, dict[str, str]], open_grant: str,
    ) -> str:
        """One delegated principal: its name, each active grant with its own controls, and what came before."""
        now = datetime.now(timezone.utc)
        name = self._profile_name(profile, names)
        active = [rows[g.grant_id] for _, g in profile.active if g.grant_id in rows]
        devices = {d for r in active for d, scopes in r["device_scopes"].items() if scopes}
        last = max((calls[m.client_id] for m in profile.members if m.client_id in calls), key=lambda c: c["at"], default=None)
        used = f"last used {ago(_parse(last['at']), now)}" if last else "no recorded use"
        issued = max((r["used"] for r in active if r["used"]), default=None)
        detail = (
            f"{last['tool']}{' on ' + last['device'] if last['device'] else ''}, {_stamp(last['at'])} UTC" if last
            else "No completed tool call in the current audit log"
        )
        status = gateways.ACTIVE if active else gateways.REVOKED
        count = len(devices)
        several = (
            f'<div class="note note-warn small" role="note">{len(active)} separate authorizations are active under this '
            "name. Each has its own devices, permissions and Revoke; changing one leaves the other as it is.</div>"
            if len(active) > 1 else ""
        )
        panels = '<hr style="border:0;border-top:1px solid var(--color-neutral-900);margin:0">'.join(
            self._grant_panel(session, [r], caps, True, bare=True) for r in active
        ) or '<div class="sm muted">No active authorization. To use it again, link it from the gateway and approve it.</div>'
        is_open = open_grant == profile.key or any(r["grant_id"] == open_grant for r in active)
        n = len(profile.members)
        return f"""
<details class="grant" id="{profile.key}"{" open" if is_open else ""}>
<summary class="row" style="padding:var(--space-3) var(--space-6)"><div class="grow stack" style="gap:2px">
<span class="strong" style="font-size:14px">{esc(name)}</span>
<span class="small faint">{count} device{"s" if count != 1 else ""} · {esc(used)}</span></div>
<span class="tag {self._STATUS_TAGS[status]}">{"Active" if active else "Inactive"}</span>
<span class="chev">{icon("caret")}</span></summary>
<div class="grant-body">
 <form method="post" action="/devices/gateways/profile" class="stack gap2">{self._csrf(session)}{hidden("origin", profile.origin)}{hidden("principal", profile.principal)}
  <label class="small faint" for="name-{profile.key}">Display name</label>
  <div class="row wrap" style="gap:var(--space-2)"><input class="input" id="name-{profile.key}" name="name" maxlength="60"
  value="{esc(name)}" style="max-width:320px"><button class="btn btn-secondary btn-sm">Save name</button></div>
  <span class="small fainter">Principal {esc(profile.principal)} (self-reported). The name is only for this page; leave it empty to go back.</span></form>
 <div class="log" style="grid-template-columns:max-content minmax(0,1fr)"><span class="at">Last activity</span><span class="what">{esc(detail)}</span>
 <span class="at">Last token</span><span class="what">{esc(ago(issued, now)) if issued else "none active"}</span></div>
 {several}{panels}
 <details class="disclosure"><summary style="padding-left:0;padding-right:0"><span class="grow small faint">Registration history ({n})</span>
 <span class="chev">{icon("caret")}</span></summary>{"".join(self._registration(m) for m in profile.members)}</details>
</div></details>"""

    @staticmethod
    def _fact(key: str, ok: bool, label: str, detail: str, extra: str = "") -> str:
        """One separately stated fact about a gateway (CB-04): never merged into a single "verified" label."""
        return (
            f'<span class="at" data-fact="{key}"><span class="tag {"tag-accent" if ok else "tag-outline"}">{esc(label)}</span></span>'
            f'<span class="what">{detail}{extra}</span>'
        )

    def _issuer_fact(self, session: dict[str, Any], gw: gateways.Gateway) -> str:
        """Issuer verified: only an HTTPS discovery check whose issuer equals the origin, with when it ran."""
        if not gw.members:
            return self._fact(
                "issuer", False, "Issuer not checked",
                "Checked only for registrations whose gateway metadata matched.",
            )
        result = self.gateway_checks.result(gw.origin)
        button = f"""<form method="post" action="/devices/gateways/check" style="display:inline">{self._csrf(session)}{hidden("origin", gw.origin)}
<button class="btn btn-secondary btn-sm">Check discovery</button></form>"""
        if self.gateway_checks.running(gw.origin):
            return self._fact("issuer", False, "Checking issuer…", "Reload in a moment. ", button)
        if result is None:
            return self._fact(
                "issuer", False, "Issuer not checked",
                f"Not yet fetched from {esc(gw.origin + gateways.DISCOVERY_PATH)}. ", button,
            )
        if result.ok:
            return self._fact(
                "issuer", True, "Issuer verified",
                f"{esc(gw.origin + gateways.DISCOVERY_PATH)} named this origin as its issuer, over HTTPS, at "
                f"{esc(_stamp(result.checked_at))} UTC. It shows the origin runs that authorization server, not "
                "who wrote it. ", button,
            )
        return self._fact(
            "issuer", False, "Issuer not verified",
            f"{esc(result.detail)} · {esc(_stamp(result.checked_at))} UTC. ", button,
        )

    def _gateway_facts(self, session: dict[str, Any], gw: gateways.Gateway) -> str:
        if gw.members:
            metadata = self._fact(
                "metadata", True, "Gateway metadata matched",
                f"software_id {esc(gateways.SOFTWARE_ID)} {esc(', '.join(gw.versions) or '(no version)')}, client_uri "
                f"{esc(', '.join(gw.client_uris))} agrees with the redirect origin. Self-reported by each client: it "
                "matches the classification rules, and proves nothing about who runs the client.",
            )
        else:
            metadata = self._fact(
                "metadata", False, "No gateway metadata",
                f"Registered before gateways sent identifying metadata; only the name looks like {esc(gateways.PRODUCT)}.",
            )
        origin = self._fact(
            "origin", True, "Origin allowed",
            f"<code>{esc(gw.origin)}</code> is in allowed_redirect_hosts, and it is the only place ContextBridge sends "
            "these registrations' authorization codes. ContextBridge's own policy, not a claim.",
        )
        # Counted for the registrations this card is about: those with matching metadata, or, on a card that
        # has none, the possible delegations. Possible delegations beside members are counted apart.
        count = sum(len(m.active) for m in (gw.members or gw.possible))
        aside = sum(len(m.active) for m in gw.possible) if gw.members else 0
        note = (
            f" {aside} more {'are' if aside != 1 else 'is'} held by possible delegations without gateway metadata, below."
            if aside else ""
        )
        authorization = self._fact(
            "authorization", bool(count), "Authorization active" if count else "No active authorization",
            (f"{count} grant{'s' if count != 1 else ''} you approved on the consent page "
             f"{'are' if count != 1 else 'is'} active." if count else "No grant you approved is active.") + note,
        )
        return (
            '<div class="log" style="grid-template-columns:max-content minmax(0,1fr);align-items:start;overflow-wrap:anywhere">'
            f"{metadata}{origin}{self._issuer_fact(session, gw)}{authorization}</div>"
        )

    def _gateways_section(
        self, session: dict[str, Any], federation: gateways.Federation, rows: dict[str, dict[str, Any]],
        caps: dict[str, dict[str, Any]], open_grant: str,
    ) -> str:
        cards = []
        names, calls = self.store.profile_names(self.account), self.usage.last_calls()
        for gw in federation.gateways:
            profiles = gw.profiles
            current = [p for p in profiles if p.active]
            inactive = [p for p in profiles if not p.active]

            def panels(group: list[gateways.Profile]) -> str:
                ordered = sorted(group, key=lambda p: self._profile_name(p, names).lower())
                return "".join(self._profile_panel(session, p, rows, caps, names, calls, open_grant) for p in ordered)

            members = panels(current)
            if inactive:
                shown = " open" if any(p.key == open_grant for p in inactive) else ""
                members += f"""<details class="disclosure"{shown}><summary style="padding-left:0;padding-right:0">
<span class="grow small faint">Inactive profiles ({len(inactive)})</span><span class="chev">{icon("caret")}</span></summary>
<div class="stack gap3">{panels(inactive)}</div></details>"""
            possible = "".join(self._gateway_member(session, m, rows, caps, open_grant) for m in gw.possible)
            if possible:
                # Folded away once it is only history; a registration that still has access stays in view.
                held = sum(1 for m in gw.possible if m.active)
                possible = f"""<details class="disclosure" style="border-top:1px solid var(--color-neutral-900)"{" open" if held else ""}>
<summary style="padding-left:0;padding-right:0"><div class="grow stack" style="gap:2px"><span class="sm strong">Possible gateway delegations · no gateway metadata ({len(gw.possible)})</span>
<span class="small faint">{f"{held} still active" if held else "Legacy registrations, none active"}</span></div><span class="chev">{icon("caret")}</span></summary>
<div class="stack gap3"><span class="small muted">Registered before gateways sent identifying metadata. They are named like {esc(gateways.PRODUCT)}
delegations and their redirects go to {esc(gw.origin)}, but they are not counted as this gateway's members and the
gateway-wide revocation leaves them alone. Manage each one on its own.</span>{possible}</div></details>"""
            if gw.members:
                active = gw.active_grants()
                revoke_all = f"""<form method="post" action="/devices/gateways/revoke" class="row" style="justify-content:flex-end">
{self._csrf(session)}{hidden("origin", gw.origin)}
<button class="btn btn-secondary btn-sm muted">Revoke all of this gateway's access ({len(active)})</button></form>""" if active else ""
                subtitle = (
                    f"{esc(gateways.PRODUCT)} (self-reported) · delegated principals: {esc(', '.join(gw.principals))} "
                    "(self-reported)"
                )
                body = (
                    f'<div class="stack gap3" id="{self._gateway_anchor(gw.origin)}-profiles"><span class="panel-title">Profiles '
                    f'<span class="faint" style="font-weight:400">· {len(current)} active</span></span>{members}</div>{revoke_all}'
                )
            else:
                subtitle = "No registration here sent gateway metadata."
                body = ""
            cards.append(f"""<section class="panel pad stack gap4" id="{self._gateway_anchor(gw.origin)}">
<div class="stack" style="gap:2px"><span class="panel-title">{esc(gw.host)}</span><span class="sm muted">{subtitle}</span></div>
{self._gateway_facts(session, gw)}
{body}{possible}</section>""")
        listing = "".join(cards) or (
            '<div class="panel pad sm muted">No gateway is connected. A gateway such as '
            f"{esc(gateways.PRODUCT)} appears here once you approve one of its delegations.</div>"
        )
        return f"""<section class="stack gap3" id="gateways">
 <div class="stack" style="gap:2px"><div class="row panel-title" style="gap:var(--space-2)"><span class="muted">{icon("shield")}</span>Connected gateways</div>
 <div class="sm muted">Other gateways that reach this one on behalf of their own users, grouped by the origin their
 authorizations return to. Names, versions and principals are what each gateway says about itself; grouping is for
 display only and gives no delegation more access than you approved for it on the consent page.</div></div>
 {listing}
</section>"""

    def _gateway_confirm(self, request: Request, session: dict[str, Any], gw: gateways.Gateway, *, changed: bool) -> Response:
        items = "".join(
            f'<li class="sm">{esc(m.client_name)} · approved {esc(_stamp(g.created_at) or "unknown")} · '
            f'{esc(", ".join(g.devices) or "no devices")}</li>'
            for m, g in gw.active_grants()
        )
        left = sum(1 for m in gw.possible if m.active)  # the ones that still have access to lose
        warning = (
            '<div class="note note-warn small" role="alert">This gateway\'s access changed since you opened the page. '
            "Review the list again.</div>" if changed else ""
        )
        body = centered(f"""{warning}<h5>Revoke all access of {esc(gw.host)}?</h5>
<p class="sm muted">Every active grant of its {len(gw.members)} registration{"s" if len(gw.members) != 1 else ""} with matching gateway metadata
is revoked. Their tokens stop working on the next request; the gateway sees the revocation at its next refresh, and
reconnecting needs your approval on the consent page again.</p>
<ul class="stack gap2">{items}</ul>
<p class="small faint">Not affected: direct assistant connections{f", and {left} possible delegation{'s' if left != 1 else ''} of this origin without gateway metadata" if left else ""}.</p>
<form method="post" action="/devices/gateways/revoke" class="actions">{self._csrf(session)}
{hidden("origin", gw.origin)}{hidden("fingerprint", gw.fingerprint())}{hidden("confirm", "yes")}
<a class="btn btn-secondary" href="/devices/endpoints#{self._gateway_anchor(gw.origin)}">Cancel</a>
<button class="btn btn-primary">Revoke {len(gw.active_grants())} grant{"s" if len(gw.active_grants()) != 1 else ""}</button></form>""")
        return self._render(request, body, title="Revoke gateway access")

    async def _revoke_gateway(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        origin = str(form.get("origin", ""))
        gw = self._federation().gateway(origin)
        if gw is None or not gw.members:
            return self._endpoints_page(request, session, error="No registration at that origin has matching gateway metadata.", status=404)
        active = gw.active_grants()
        if not active:
            return self._endpoints_page(request, session, notice=f"{gw.host} has no active access to revoke.")
        if form.get("confirm") != "yes":
            return self._gateway_confirm(request, session, gw, changed=False)
        confirmed = str(form.get("fingerprint", ""))
        hosts = self.allowed_redirect_hosts

        def exactly_what_was_confirmed(clients: list[dict[str, Any]]) -> list[str] | None:
            # Runs inside the store's lock: the set is checked and revoked in one transaction.
            now = gateways.federate(clients, hosts).gateway(origin)
            if now is None or not secrets.compare_digest(confirmed, now.fingerprint()):
                return None
            return [g.grant_id for _, g in now.active_grants()]

        try:
            revoked = self.store.revoke_selected(exactly_what_was_confirmed, by="owner", account=self.account)
        except OAuthStateError:
            current = self._federation().gateway(origin)
            if current is None or not current.active_grants():
                return self._endpoints_page(
                    request, session, error=f"{gw.host}'s access changed since you opened the page. Nothing was revoked.",
                    status=409,
                )
            return self._gateway_confirm(request, session, current, changed=True)
        for grant_id, client_id in revoked:
            self._log(
                "oauth_grant_revoked", client=client_id, grant=grant_id, by=self._actor,
                via="gateway", gateway=gw.origin,
            )
        self._log(
            "oauth_gateway_revoked", gateway=gw.origin, by=self._actor, grants=[g for g, _ in revoked],
            clients=sorted({c for _, c in revoked}),
        )
        return self._endpoints_page(
            request, session,
            notice=f"Revoked {len(revoked)} grant{'s' if len(revoked) != 1 else ''} of {gw.host}. Direct connections are unchanged.",
        )

    async def _name_profile(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        gw = self._federation().gateway(str(form.get("origin", "")))
        principal = str(form.get("principal", ""))
        profile = next((p for p in gw.profiles if p.principal == principal), None) if gw is not None else None
        if gw is None or profile is None:
            return self._endpoints_page(request, session, error="That gateway profile no longer exists.", status=404)
        names = self.store.profile_names(self.account)
        name = clean_label(form.get("name"))
        if name == gateways.friendly(principal):
            name = ""  # its own name: nothing to remember
        shown = name or gateways.friendly(principal)
        if any(p.key != profile.key and self._profile_name(p, names).lower() == shown.lower() for p in gw.profiles):
            return self._endpoints_page(
                request, session, open_grant=profile.key, status=400,
                error=f"Another profile is already called {shown}. Choose a different name.",
            )
        self.store.set_profile_name(profile.key, name, self.account)
        self._log("oauth_profile_renamed", gateway=gw.origin, principal=principal, name=shown, by=self._actor)
        return self._endpoints_page(request, session, open_grant=profile.key, notice=f"This profile is called {shown}.")

    async def _check_gateway(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        origin = str(form.get("origin", ""))
        gw = self._federation().gateway(origin)
        # Only the origin of a group with matching metadata right now, on an allowed host: never an address from the form.
        if gw is None or not gw.members:
            return self._endpoints_page(request, session, error="Only a connected gateway's origin can be checked.", status=404)
        started = self.gateway_checks.start(gw.origin, self.allowed_redirect_hosts)
        if started:
            self._log("oauth_gateway_checked", gateway=gw.origin, by=self._actor)
        return self._endpoints_page(
            request, session,
            notice=f"Checking {gw.host} in the background; reload in a moment." if started
            else "A check is already running; reload in a moment.",
        )

    # -------------------------------------------------------------- files

    def _file_devices(self) -> list[dict[str, Any]]:
        """Devices the dashboard may read on: name, online, readable roots, and whether it can transfer files."""
        if self.files is None:
            return []
        rows = []
        for row in self._describe():
            name = str(row.get("device", ""))
            if not self.files.readable(name):
                continue
            policy = row.get("policy") if isinstance(row.get("policy"), dict) else {}
            roots = [str(r) for r in policy.get("readable_roots") or [] if isinstance(r, str)]
            writable_roots = [str(r) for r in policy.get("writable_roots") or [] if isinstance(r, str)]
            tools = row.get("tools")
            rows.append({
                "device": name,
                "online": bool(row.get("online")),
                "roots": roots,
                "writable_roots": writable_roots,
                "download": explorer.download_capable(tools),
                "upload": explorer.upload_capable(tools) and self.files.writable(name),
                "manage": self.files.writable(name) and isinstance(tools, list) and explorer.MANAGE_TOOLS <= set(tools),
                "delete": self.files.writable(name) and isinstance(tools, list) and "delete_file" in tools,
                "trash": isinstance(tools, list) and {"list_deleted", "restore_deleted"} <= set(tools)
                and self.files.writable(name),
                "delete_mode": str(policy.get("delete") or "trash"),
                # An online agent that offers neither predates the transfer tools.
                "outdated": bool(row.get("online")) and isinstance(tools, list) and not explorer.download_capable(tools),
            })
        return sorted(rows, key=lambda r: (r["device"] == LOCAL_DEVICE, r["device"].casefold()))

    def _files_screen(
        self, request: Request, session: dict[str, Any], device: str, body: str, *, path: str = "",
        roots: list[str] | None = None, is_file: bool = False, error: str = "", status: int = 200,
    ) -> Response:
        devices = self._file_devices()
        trail = explorer.breadcrumb(device, path, roots or [], last_is_file=is_file) if device and path else ""
        found = next((d for d in devices if d["device"] == device), None)
        upgrade = explorer.needs_upgrade_note(device) if found and found["outdated"] else ""
        copies = self._copies()
        active = len([j for j in copies.list(self.files.caller) if not j.finished]) if copies and self.files else 0
        transfers = (
            f'<a class="btn btn-ghost btn-sm" href="/devices/files/transfers">Transfers'
            f'{f" · {active} running" if active else ""}</a>' if copies is not None else ""
        )
        content = f"""
<header class="page-head"><div><h2>Files</h2><p>Browse, download, upload and copy files between your devices. Everything
goes through the device's own policy and is recorded in the audit log.</p></div>{transfers}</header>
{explorer.device_tabs(devices, device)}
{f'<div class="fx-bar">{trail}</div>' if trail else ""}
{upgrade}{body}"""
        return self._screen(
            request, session, "files", content, error=error, status=status, title="Files",
            scripts=(TRANSFER_SCRIPT,),
        )

    def _file_target(self, request: Request) -> tuple[str, str, dict[str, Any] | None]:
        device = request.query_params.get("device", "")
        path = request.query_params.get("path", "")[: explorer.MAX_PATH]
        found = next((d for d in self._file_devices() if d["device"] == device), None)
        return device, path, found

    async def _files_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        device, path, found = self._file_target(request)
        if not device:
            first = next((d for d in self._file_devices() if d["online"]), None)
            if first is None:
                return self._files_screen(request, session, "", "")
            device, found = first["device"], first
        if found is None:
            return self._files_screen(request, session, "", "", error=f"No readable device named {device!r}.", status=404)
        if not found["online"]:
            return self._files_screen(request, session, device, "", error=f"{device} is offline.", status=409)
        if not path and found["roots"]:
            return self._files_screen(request, session, device, explorer.roots_listing(device, found["roots"]))
        return await self._listing(request, session, found, path or ".")

    async def _listing(
        self, request: Request, session: dict[str, Any], found: dict[str, Any], path: str, *, notice: str = "",
        error: str = "", extra: str = "", status: int = 200,
    ) -> Response:
        """A folder's page: its entries, and the upload and management controls the device allows."""
        device = found["device"]
        try:
            result = await self.files.call(device, "list_directory", {"path": path, "depth": 1})
        except explorer.ExplorerError as exc:
            message = "; ".join(filter(None, [error, str(exc)]))
            return self._files_screen(
                request, session, device, extra, path=path if path != "." else "", roots=found["roots"],
                error=message, status=403 if status == 200 else status,
            )
        shown = str(result.get("path") or path)
        csrf = session["csrf"]
        can_copy = found["download"] and any(d["upload"] and d["online"] for d in self._file_devices())
        # Writing controls only where the device's policy lets this folder change (when it says which folders do).
        writable_here = not found["writable_roots"] or explorer.within(shown, found["writable_roots"])
        manage = found["manage"] and writable_here
        body = explorer.directory_listing(
            device, result, download=found["download"], manage=manage, delete=found["delete"],
            copy=can_copy, csrf=csrf,
        )
        if manage:
            body = explorer.manage_bar(device, shown, csrf, trash=found["trash"]) + body
        elif found["trash"]:
            body = f'<div class="row" style="justify-content:flex-end"><a class="btn btn-ghost btn-sm" href="{esc(explorer.link("trash", device))}">Trash</a></div>' + body
        if found["upload"] and writable_here:
            body = explorer.upload_panel(device, shown, csrf) + body
        flash = f'<div class="note note-ok row wrap" role="status" style="justify-content:space-between"><span>{esc(notice)}</span>{extra}</div>' if notice else extra
        return self._files_screen(
            request, session, device, flash + body, path=shown, roots=found["roots"], error=error, status=status,
        )

    async def _file_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        device, path, found = self._file_target(request)
        if found is None or not path:
            return self._files_screen(request, session, "", "", error="Choose a file from a folder listing.", status=404)
        if not found["online"]:
            return self._files_screen(request, session, device, "", error=f"{device} is offline.", status=409)
        try:
            offset = max(0, int(request.query_params.get("offset", "0") or 0))
        except ValueError:
            offset = 0
        try:
            result = await self.files.call(
                device, "read_file", {"path": path, "offset": offset, "length": explorer.PAGE_LINES}
            )
        except explorer.ExplorerError as exc:
            if "binary file" in str(exc):
                note = "This file is not text, so it is not shown here."
                if not found["download"]:
                    note += " Downloading it needs a newer agent on the device."
                return self._files_screen(
                    request, session, device, explorer.binary_view(device, path, note, download=found["download"]),
                    path=path, roots=found["roots"], is_file=True,
                )
            return self._files_screen(
                request, session, device, "", path=path, roots=found["roots"], is_file=True, error=str(exc),
                status=403,
            )
        shown = str(result.get("path") or path)
        return self._files_screen(
            request, session, device, explorer.file_view(device, shown, result, download=found["download"]),
            path=shown, roots=found["roots"], is_file=True,
        )

    async def _transfer_script(self, request: Request) -> Response:
        return Response(
            TRANSFER_JS, media_type="text/javascript",
            headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"},
        )

    async def _download(self, request: Request) -> Response:
        """Stream a file of any type from a device, checked against its SHA-256, resumable with Range."""
        session = self._session(request)
        if session is None:
            return self._signed_out()
        device, path, found = self._file_target(request)
        if found is None or not path:
            return self._files_screen(request, session, "", "", error="Choose a file to download.", status=404)
        if not found["online"]:
            return self._files_screen(request, session, device, "", error=f"{device} is offline.", status=409)
        if not found["download"]:
            return self._files_screen(
                request, session, device, explorer.needs_upgrade_note(device), path=path, roots=found["roots"],
                is_file=True, status=409,
            )
        try:
            info = await self.files.call(device, "file_checksum", {"path": path})
        except explorer.ExplorerError as exc:
            return self._files_screen(
                request, session, device, "", path=path, roots=found["roots"], is_file=True, error=str(exc), status=403,
            )
        size, digest = int(info["size"]), str(info["sha256"])
        etag = f'"sha256-{digest}"'
        headers = {
            "Content-Disposition": explorer.content_disposition(explorer.basename(str(info["path"]))),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            "Accept-Ranges": "bytes",
            "ETag": etag,
            "Repr-Digest": f"sha-256=:{base64.b64encode(bytes.fromhex(digest)).decode()}:",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        }
        wanted = request.headers.get("range")
        if_range = request.headers.get("if-range")
        if if_range is not None and if_range != etag:
            wanted = None  # the file changed since the partial download began: send it whole
        span = explorer.parse_range(wanted, size)
        if span == "invalid":
            return Response(status_code=416, headers={**headers, "Content-Range": f"bytes */{size}"})
        if size == 0:
            return Response(b"", media_type="application/octet-stream", headers={**headers, "Content-Length": "0"})
        first, last = span if isinstance(span, tuple) else (0, size - 1)
        whole = span is None
        headers["Content-Length"] = str(last - first + 1)
        if not whole:
            headers["Content-Range"] = f"bytes {first}-{last}/{size}"
        return StreamingResponse(
            explorer.stream_file(self.files, device, info, first, last, verify_whole=whole),
            status_code=200 if whole else 206, media_type="application/octet-stream", headers=headers,
        )

    # ------------------------------------------------------------ file management (forms, no script)

    async def _manage_form(self, request: Request, need: str) -> tuple[Any, Any, dict[str, Any] | None, Response | None]:
        """Session, form and device of a management POST; or a response saying why it cannot go ahead."""
        session, form = await self._authorized_form(request)
        if session is None:
            return None, form, None, self._signed_out()
        device = str(form.get("device", ""))
        found = next((d for d in self._file_devices() if d["device"] == device), None)
        if found is None or not found["online"]:
            return session, form, None, self._files_screen(
                request, session, "", "", error=f"{device or 'That device'} is not available.", status=409,
            )
        if not found[need]:
            what = {"manage": "Managing files", "delete": "Deleting", "trash": "The trash"}[need]
            return session, form, found, self._files_screen(
                request, session, device, "", error=f"{what} on {device} is not allowed from the dashboard.", status=403,
            )
        return session, form, found, None

    @staticmethod
    def _selection(form: Any) -> list[str]:
        paths = [str(p)[: explorer.MAX_PATH] for p in form.getlist("path") if str(p)]
        return list(dict.fromkeys(paths))[: explorer.MAX_SELECTION]

    async def _mkdir(self, request: Request) -> Response:
        session, form, found, problem = await self._manage_form(request, "manage")
        if problem is not None:
            return problem
        directory = str(form.get("dir", ""))[: explorer.MAX_PATH]
        try:
            name = explorer.safe_name(str(form.get("name", "")))
            done = await self.files.call(found["device"], "create_directory", {"path": explorer.join(directory, name)})
        except explorer.ExplorerError as exc:
            return await self._listing(request, session, found, directory, error=str(exc), status=422)
        note = f"Created {name}." if done.get("created") else f"{name} already exists."
        return await self._listing(request, session, found, directory, notice=note)

    async def _rename_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        device, path, found = self._file_target(request)
        if found is None or not path or not found["manage"]:
            return self._files_screen(request, session, device if found else "", "", error="Renaming is not available here.", status=403)
        return self._files_screen(
            request, session, device, explorer.rename_form(device, path, session["csrf"]), path=path,
            roots=found["roots"], is_file=True,
        )

    async def _rename(self, request: Request) -> Response:
        session, form, found, problem = await self._manage_form(request, "manage")
        if problem is not None:
            return problem
        source = str(form.get("path", ""))[: explorer.MAX_PATH]
        folder = explorer.parent(source)
        try:
            name = explorer.safe_name(str(form.get("name", "")))
            if name == explorer.basename(source):
                return await self._listing(request, session, found, folder, notice="The name is unchanged.")
            await self.files.call(found["device"], "move_file", {"source": source, "destination": explorer.join(folder, name)})
        except explorer.ExplorerError as exc:
            return await self._listing(request, session, found, folder, error=str(exc), status=422)
        return await self._listing(request, session, found, folder, notice=f"Renamed {explorer.basename(source)} to {name}.")

    async def _move(self, request: Request) -> Response:
        session, form, found, problem = await self._manage_form(request, "manage")
        if problem is not None:
            return problem
        device = found["device"]
        paths = self._selection(form)
        back = str(form.get("dir", "")) or (explorer.parent(paths[0]) if paths else ".")
        if not paths:
            return await self._listing(request, session, found, back, error="Select something to move first.", status=400)
        if form.get("confirm") == "yes":
            target = str(form.get("to", ""))[: explorer.MAX_PATH]
            moved, failed = 0, []
            for source in paths:
                destination = explorer.join(target, explorer.basename(source))
                if destination == source:
                    continue
                try:
                    await self.files.call(device, "move_file", {"source": source, "destination": destination})
                    moved += 1
                except explorer.ExplorerError as exc:
                    failed.append(f"{explorer.basename(source)}: {exc}")
            note = f"Moved {moved} item{'s' if moved != 1 else ''}." if moved else ""
            return await self._listing(
                request, session, found, target, notice=note, error=" · ".join(failed), status=422 if failed and not moved else 200,
            )
        here = str(form.get("browse") or form.get("to") or explorer.parent(paths[0]))[: explorer.MAX_PATH]
        try:
            listed = await self.files.call(device, "list_directory", {"path": here, "depth": 1})
        except explorer.ExplorerError as exc:
            return await self._listing(request, session, found, back, error=str(exc), status=403)
        here = str(listed.get("path") or here)
        folders = sorted(
            (explorer.join(here, str(e["path"])) for e in listed.get("entries", [])
             if isinstance(e, dict) and e.get("type") == "directory" and not explorer._hidden_entry(str(e.get("path", "")))),
            key=str.casefold,
        )
        # A folder cannot go inside itself: leave the selected folders out of the choices.
        folders = [f for f in folders if f not in paths]
        up = explorer.parent(here)
        up = up if up != here and (not found["roots"] or explorer.within(up, found["roots"])) else None
        return self._files_screen(
            request, session, device, explorer.move_picker(device, paths, here, folders, session["csrf"], up=up),
            path=here, roots=found["roots"],
        )

    async def _delete(self, request: Request) -> Response:
        session, form, found, problem = await self._manage_form(request, "delete")
        if problem is not None:
            return problem
        device = found["device"]
        paths = self._selection(form)
        back = str(form.get("dir", "")) or (explorer.parent(paths[0]) if paths else ".")
        if not paths:
            return await self._listing(request, session, found, back, error="Select something to delete first.", status=400)
        items, failed = [], []
        for path in paths:  # what each item is, now, decides how it is deleted
            try:
                info = await self.files.call(device, "get_file_info", {"path": path})
                items.append({"path": path, "type": info.get("type"), "size": info.get("size"), "modified": info.get("modified")})
            except explorer.ExplorerError as exc:
                failed.append(f"{explorer.basename(path)}: {exc}")
        if form.get("confirm") != "yes":
            if not items:
                return await self._listing(request, session, found, back, error=" · ".join(failed), status=422)
            return self._files_screen(
                request, session, device,
                explorer.delete_confirm(device, back, items, session["csrf"], mode=found["delete_mode"]),
                path=back, roots=found["roots"], error=" · ".join(failed),
            )
        deleted, trash_ids = 0, []
        for item in items:
            try:
                done = await self.files.call(
                    device, "delete_file", {"path": item["path"], "recursive": item["type"] == "directory"},
                )
                deleted += 1
                if done.get("trash_id"):
                    trash_ids.append(str(done["trash_id"]))
            except explorer.ExplorerError as exc:
                failed.append(f"{explorer.basename(item['path'])}: {exc}")
        where = " to the trash" if trash_ids else " permanently"
        note = f"Deleted {deleted} item{'s' if deleted != 1 else ''}{where}." if deleted else ""
        undo = explorer.undo_form(device, trash_ids, session["csrf"], back=back) if found["trash"] else ""
        return await self._listing(
            request, session, found, back, notice=note, extra=undo if note else "", error=" · ".join(failed),
            status=422 if failed and not deleted else 200,
        )

    async def _trash_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        device, _, found = self._file_target(request)
        if found is None or not found["online"] or not found["trash"]:
            return self._files_screen(request, session, device if found else "", "", error="This device has no trash to show here.", status=404)
        return await self._trash_screen(request, session, found)

    async def _trash_screen(
        self, request: Request, session: dict[str, Any], found: dict[str, Any], *, notice: str = "", error: str = "",
        status: int = 200,
    ) -> Response:
        try:
            listed = await self.files.call(found["device"], "list_deleted", {"limit": 200})
        except explorer.ExplorerError as exc:
            return self._files_screen(request, session, found["device"], "", error=str(exc), status=403)
        flash = f'<div class="note note-ok" role="status">{esc(notice)}</div>' if notice else ""
        return self._files_screen(
            request, session, found["device"], flash + explorer.trash_listing(found["device"], listed, session["csrf"]),
            error=error, status=status,
        )

    async def _restore(self, request: Request) -> Response:
        session, form, found, problem = await self._manage_form(request, "trash")
        if problem is not None:
            return problem
        restored, failed, last = 0, [], ""
        for trash_id in list(dict.fromkeys(str(t) for t in form.getlist("trash_id")))[: explorer.MAX_SELECTION]:
            try:
                done = await self.files.call(found["device"], "restore_deleted", {"trash_id": trash_id})
                restored += 1
                last = str(done.get("path") or "")
            except explorer.ExplorerError as exc:
                failed.append(str(exc))
        note = f"Restored {restored} item{'s' if restored != 1 else ''}." if restored else ""
        back = str(form.get("back", ""))[: explorer.MAX_PATH]
        status = 422 if failed and not restored else 200
        if back:
            return await self._listing(request, session, found, back, notice=note, error=" · ".join(failed), status=status)
        if restored == 1 and last:
            note = f"Restored {last}."
        return await self._trash_screen(request, session, found, notice=note, error=" · ".join(failed), status=status)

    # ------------------------------------------------------------ copies between devices

    def _copies(self) -> Any:
        return getattr(self.files.router, "copies", None) if self.files is not None else None

    async def _copy(self, request: Request) -> Response:
        return await self._copy_flow(request, sync=False)

    async def _sync(self, request: Request) -> Response:
        return await self._copy_flow(request, sync=True)

    async def _copy_flow(self, request: Request, *, sync: bool) -> Response:
        """Choose where to copy the selected files (any device that accepts uploads), or where to keep
        one folder in sync, then start the job."""
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        device = str(form.get("device", ""))
        found = next((d for d in self._file_devices() if d["device"] == device), None)
        copies = self._copies()
        if found is None or not found["online"] or not found["download"] or copies is None:
            return self._files_screen(request, session, "", "", error="Copying from that device is not available.", status=409)
        paths = self._selection(form)
        back = str(form.get("dir", "")) or (explorer.parent(paths[0]) if paths else ".")
        if not paths:
            return await self._listing(request, session, found, back, error="Select files to copy first.", status=400)
        if sync:
            if len(paths) != 1:
                return await self._listing(request, session, found, back, error="Select one folder to sync.", status=400)
            try:
                kind = (await self.files.call(device, "get_file_info", {"path": paths[0]})).get("type")
            except explorer.ExplorerError as exc:
                return await self._listing(request, session, found, back, error=str(exc), status=403)
            if kind != "directory":
                return await self._listing(
                    request, session, found, back, error="Sync works on a folder; use Copy for files.", status=400,
                )
        targets = [d for d in self._file_devices() if d["upload"] and d["online"]]
        if not targets:
            return await self._listing(request, session, found, back, error="No device can receive files right now.", status=409)
        names = [d["device"] for d in targets]
        dest = str(form.get("dest_device", ""))
        dest = dest if dest in names else (device if device in names else names[0])
        target = next(d for d in targets if d["device"] == dest)
        if form.get("confirm") == "yes":
            if sync:
                return self._start_sync(request, session, found, target, paths[0], form)
            return await self._start_copies(request, session, found, target, paths, form)
        default = (target["writable_roots"] or target["roots"] or ["."])[0]
        # Device tabs send no folder: a new device starts at its first root.
        here = str(form.get("browse") or form.get("dest_dir") or default)[: explorer.MAX_PATH]
        try:
            listed = await self.files.call(dest, "list_directory", {"path": here, "depth": 1})
        except explorer.ExplorerError as exc:
            if here == default:
                return await self._listing(request, session, found, back, error=str(exc), status=403)
            here = default
            listed = await self.files.call(dest, "list_directory", {"path": here, "depth": 1})
        here = str(listed.get("path") or here)
        folders = sorted(
            (explorer.join(here, str(e["path"])) for e in listed.get("entries", [])
             if isinstance(e, dict) and e.get("type") == "directory" and not explorer._hidden_entry(str(e.get("path", "")))),
            key=str.casefold,
        )
        up = explorer.parent(here)
        up = up if up != here and (not target["roots"] or explorer.within(up, target["roots"])) else None
        picker = explorer.copy_picker(
            device, paths, names, dest, here, folders, session["csrf"], up=up, back=back, sync=sync,
            delete_mode=target["delete_mode"],
        )
        return self._files_screen(request, session, device, picker, path=back, roots=found["roots"])

    async def _start_copies(
        self, request: Request, session: dict[str, Any], found: dict[str, Any], target: dict[str, Any],
        paths: list[str], form: Any,
    ) -> Response:
        copies = self._copies()
        dest_dir = str(form.get("dest_dir", ""))[: explorer.MAX_PATH]
        overwrite = form.get("overwrite") == "yes"
        started, problems = 0, []
        for path in paths:
            name = explorer.basename(path)
            try:
                info = await self.files.call(found["device"], "get_file_info", {"path": path})
                if info.get("type") not in ("file", "directory"):
                    problems.append(f"{name}: only files and folders can be copied.")
                    continue
                copies.start(
                    self.files.caller, self.files.caller_source, source_device=found["device"], source_path=path,
                    destination_device=target["device"], destination_path=explorer.join(dest_dir, name),
                    overwrite=overwrite, recursive=info.get("type") == "directory",
                )
                started += 1
            except (explorer.ExplorerError, CopyError) as exc:
                problems.append(f"{name}: {exc}")
        note = f"Started {started} cop{'ies' if started != 1 else 'y'} to {target['device']}." if started else ""
        return self._transfers_screen(
            request, session, notice=note, error=" · ".join(problems), status=422 if problems and not started else 200,
        )

    def _start_sync(
        self, request: Request, session: dict[str, Any], found: dict[str, Any], target: dict[str, Any], path: str,
        form: Any,
    ) -> Response:
        dest_dir = str(form.get("dest_dir", ""))[: explorer.MAX_PATH]
        dry_run = form.get("dry_run") == "yes"
        two_way = form.get("direction") == "two_way"
        try:
            if two_way and (form.get("delete_extra") == "yes" or form.get("overwrite_newer") == "yes"):
                raise CopyError(
                    "The one-way options (deleting extra files, replacing destination edits) do not apply to a "
                    "two-way sync; use its own options instead."
                )
            self._copies().start(
                self.files.caller, self.files.caller_source, source_device=found["device"], source_path=path,
                destination_device=target["device"], destination_path=explorer.join(dest_dir, explorer.basename(path)),
                mode="sync", delete_extra=form.get("delete_extra") == "yes",
                overwrite_newer=form.get("overwrite_newer") == "yes", dry_run=dry_run, verify=form.get("verify") == "yes",
                direction="two_way" if two_way else "one_way", on_conflict=str(form.get("on_conflict") or "skip"),
                propagate_deletes=two_way and form.get("propagate_deletes") == "yes",
            )
        except CopyError as exc:
            return self._transfers_screen(request, session, error=str(exc), status=422)
        what = "Previewing" if dry_run else "Syncing"
        return self._transfers_screen(request, session, notice=f"{what} {explorer.basename(path)} to {target['device']}.")

    async def _sync_run(self, request: Request) -> Response:
        """Run, for real, a sync that was previewed: same folders, same options."""
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        copies = self._copies()
        try:
            preview = copies.get(self.files.caller, str(form.get("job", "")))
            if preview.mode != "sync" or not preview.dry_run or preview.state != "completed":
                raise CopyError("Only a finished preview can be run.")
            copies.start(
                self.files.caller, self.files.caller_source, source_device=preview.source_device,
                source_path=preview.source_path, destination_device=preview.destination_device,
                destination_path=preview.destination_path, mode="sync", delete_extra=preview.delete_extra,
                overwrite_newer=preview.overwrite_newer, verify=preview.verify, direction=preview.direction,
                on_conflict=preview.on_conflict, propagate_deletes=preview.propagate_deletes,
            )
        except CopyError as exc:
            return self._transfers_screen(request, session, error=str(exc), status=409)
        return self._transfers_screen(
            request, session, notice=f"Syncing {explorer.basename(preview.source_path)} to {preview.destination_device}.",
        )

    def _transfers_screen(
        self, request: Request, session: dict[str, Any], *, notice: str = "", error: str = "", status: int = 200,
    ) -> Response:
        copies = self._copies()
        jobs = [j.public() for j in copies.list(self.files.caller)] if copies is not None else []
        busy = any(j["state"] in ("queued", "running", "verifying") for j in jobs)
        refresh = '<meta http-equiv="refresh" content="2">' if busy else ""
        flash = f'<div class="note note-ok" role="status">{esc(notice)}</div>' if notice else ""
        return self._files_screen(
            request, session, "", refresh + flash + explorer.transfers_listing(jobs, session["csrf"]), error=error,
            status=status,
        )

    async def _transfers_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        return self._transfers_screen(request, session)

    async def _transfer_action(self, request: Request, action: str) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        copies = self._copies()
        if copies is None:
            return self._transfers_screen(request, session, error="Copies are not available.", status=409)
        job_id = str(form.get("job", ""))
        try:
            if action == "cancel":
                job = await copies.cancel(self.files.caller, job_id)
                note = f"Cancelled the copy of {explorer.basename(job.source_path)}."
            else:
                job = copies.resume(self.files.caller, self.files.caller_source, job_id)
                note = f"Resuming the copy of {explorer.basename(job.source_path)}."
        except CopyError as exc:
            return self._transfers_screen(request, session, error=str(exc), status=409)
        return self._transfers_screen(request, session, notice=note)

    async def _transfer_cancel(self, request: Request) -> Response:
        return await self._transfer_action(request, "cancel")

    async def _transfer_resume(self, request: Request) -> Response:
        return await self._transfer_action(request, "resume")

    # ------------------------------------------------------------ uploads (JSON, called by transfer.js)

    @staticmethod
    def _json(body: dict[str, Any], status: int = 200) -> Response:
        return JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})

    def _upload_session(self, request: Request, device: str) -> tuple[dict[str, Any] | None, Response | None]:
        """The session of an upload request carrying its CSRF token in a header, and the device's checks."""
        session = self._session(request)
        token = request.headers.get("x-csrf-token", "")
        if session is None:
            return None, self._json({"error": "Your dashboard session ended. Sign in again, then resume."}, 401)
        if not secrets.compare_digest(token, session["csrf"]):
            return None, self._json({"error": "This page is out of date. Reload it and try again."}, 403)
        found = next((d for d in self._file_devices() if d["device"] == device), None)
        if found is None or not found["online"]:
            return None, self._json({"error": f"{device or 'That device'} is not available."}, 409)
        if not found["upload"]:
            return None, self._json({"error": f"Uploading to {device} is not allowed or needs a newer agent."}, 403)
        return session, None

    async def _upload_call(self, device: str, tool: str, args: dict[str, Any]) -> Response:
        try:
            result = await self.files.call(device, tool, args)
        except explorer.ExplorerError as exc:
            message = str(exc)
            status = 409 if "already exists" in message else 422
            return self._json({"error": message, "exists": "already exists" in message}, status)
        return self._json(result)

    async def _upload_begin(self, request: Request) -> Response:
        form = await request.form()
        device = str(form.get("device", ""))
        _, problem = self._upload_session(request, device)
        if problem is not None:
            return problem
        try:
            name = explorer.safe_name(str(form.get("name", "")))
            size = int(str(form.get("size", "")))
        except (explorer.ExplorerError, ValueError) as exc:
            return self._json({"error": str(exc) if isinstance(exc, explorer.ExplorerError) else "Bad size."}, 400)
        directory = str(form.get("dir", ""))[: explorer.MAX_PATH]
        if not directory:
            return self._json({"error": "Choose a folder first."}, 400)
        args = {"path": explorer.join(directory, name), "size": size, "overwrite": form.get("overwrite") == "yes"}
        return await self._upload_call(device, "upload_begin", args)

    async def _upload_chunk(self, request: Request) -> Response:
        params = request.query_params
        device = params.get("device", "")
        _, problem = self._upload_session(request, device)
        if problem is not None:
            return problem
        declared = request.headers.get("content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > explorer.MAX_UPLOAD_CHUNK):
            return self._json({"error": "That chunk is too large."}, 413)
        body = bytearray()
        async for piece in request.stream():
            body += piece
            if len(body) > explorer.MAX_UPLOAD_CHUNK:
                return self._json({"error": "That chunk is too large."}, 413)
        try:
            offset = int(params.get("offset", ""))
        except ValueError:
            return self._json({"error": "Bad offset."}, 400)
        args = {
            "transfer_id": params.get("transfer", ""), "offset": offset,
            "data": base64.b64encode(bytes(body)).decode("ascii"), "sha256": params.get("sha256") or None,
        }
        return await self._upload_call(device, "upload_chunk", args)

    async def _upload_finish(self, request: Request, tool: str) -> Response:
        form = await request.form()
        device = str(form.get("device", ""))
        _, problem = self._upload_session(request, device)
        if problem is not None:
            return problem
        args: dict[str, Any] = {"transfer_id": str(form.get("transfer", ""))}
        if tool == "upload_commit":
            args["sha256"] = str(form.get("sha256", "")) or None
        return await self._upload_call(device, tool, args)

    async def _upload_status(self, request: Request) -> Response:
        return await self._upload_finish(request, "upload_status")

    async def _upload_commit(self, request: Request) -> Response:
        return await self._upload_finish(request, "upload_commit")

    async def _upload_cancel(self, request: Request) -> Response:
        return await self._upload_finish(request, "upload_cancel")

    # -------------------------------------------------------------- usage

    async def _usage_page(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        usage = self.usage.summary(account=self.account)
        months = usage["months"]
        top = _nice_ceiling(max([n for _, n in months] + [1]))
        bars = "".join(
            f'<div class="bar" title="{label}: {n:,} calls" style="height:{max(n / top * 100, 1 if n else 0):.1f}%"></div>'
            for label, n in months
        )
        labels = "".join(f"<span>{label}</span>" for label, _ in months)
        since, today = usage["since"], usage["today"]
        content = f"""
<header class="page-head"><div><h2>Usage</h2><p>Tool calls across every endpoint and device, from the audit log.</p></div></header>
<div class="tiles">
 <div class="panel pad stack gap2"><span class="sm muted">Tool calls this month</span><span class="big">{usage["this_month"]:,}</span>
 <span class="small faint">{since:%b} 1 – {today:%b} {today.day}</span></div>
 <div class="panel pad stack gap2"><span class="sm muted">Daily average</span><span class="big">{usage["daily_average"]:,}</span>
 <span class="small faint">Calls so far this month ÷ days elapsed</span></div>
</div>
<div class="panel pad stack gap6">
 <div><div class="panel-title">Calls over time</div><div class="sm muted">Last 6 months, grouped by month</div></div>
 <div class="chart"><div class="yaxis"><span>{top:,}</span><span>{top // 2:,}</span><span>0</span></div>
 <div class="bars">{bars}</div><span></span><div class="xaxis">{labels}</div></div>
</div>"""
        return self._screen(request, session, "usage", content)

    # ----------------------------------------------------------- accounts

    def _accounts_page(
        self, request: Request, session: dict[str, Any], *, notice: str = "", error: str = "", status: int = 200,
        link: tuple[str, str] | None = None,
    ) -> Response:
        assert self.accounts is not None
        csrf = self._csrf(session)

        def button(action: str, target: str, label: str) -> str:
            return f"""<form method="post" action="/devices/accounts/change">{csrf}{hidden("action", action)}
 {hidden("target", target)}<button class="btn btn-quiet">{label}</button></form>"""

        rows = []
        for account in self.accounts.all():
            if account["kind"] == "admin":
                rows.append("""
<div class="item"><div class="grow stack" style="gap:2px"><span class="name">Site admin</span>
 <span class="small muted">Signs in with the passphrase and an authenticator code</span></div>
 <span class="tag tag-accent">Admin</span></div>""")
                continue
            method = " or ".join(filter(None, ["Google" if account["google_sub"] else "", "email and password" if account["password"] else ""]))
            proven = "" if account["email_verified"] else " · email unverified"
            seen = f"Last signed in {ago(_parse(account['last_sign_in']))}" if account["last_sign_in"] else "Never signed in"
            suspended = account["suspended_at"] is not None
            owned = sum(1 for d in self.registry.devices() if d.active and d.owner == account["id"])
            linked = sum(
                1 for c in self.store.clients(account["id"])
                if any(g["revoked_at"] is None and g["refresh_expires_at"] > time.time() for g in c["grants"])
            )
            calls = int(self.usage.summary(account=account["id"])["this_month"])
            counts = (
                f'{owned} device{"s" if owned != 1 else ""} · {linked} assistant{"s" if linked != 1 else ""} · '
                f'{calls:,} call{"s" if calls != 1 else ""} this month'
            )
            rows.append(f"""
<div class="item"><div class="grow stack" style="gap:2px"><a class="name" href="/devices/accounts/view?id={esc(account["id"])}">{esc(account["email"])}</a>
 <span class="small muted">{method}{proven} · {seen}</span>
 <span class="small fainter">{counts}</span></div>
 <span class="tag {'tag-neutral' if suspended else 'tag-accent'}">{'Suspended' if suspended else 'Active'}</span>
 {button("reset", account["id"], "Reset password") if account["password"] else ""}
 {button("unsuspend", account["id"], "Unsuspend") if suspended else button("suspend", account["id"], "Suspend")}
 {button("remove", account["id"], "Remove")}</div>""")
        invites = "".join(f"""
<div class="item"><div class="grow stack" style="gap:2px"><span class="name">{esc(row["email"])}</span>
 <span class="small muted">Invited · expires {_stamp(row["expires_at"])} UTC</span></div>
 {button("cancel", row["key"], "Cancel invite")}</div>""" for row in self.accounts.pending_invites())
        held = "".join(self._quarantined_row(session, record, button) for record in self.registry.quarantined())
        live = self.admin_session(request)
        here = f"""<div class="note note-warn row wrap" style="justify-content:space-between"><span>Your admin session is open until
{_stamp(live["expires_at"])} UTC: {describe_session(live)}</span><span class="row"><a class="btn btn-primary btn-sm" href="/admin/devices/files">Continue</a>
{self._end_button(session, live["id"])}</span></div>""" if live else ""
        shown = f"""<div class="panel pad stack gap2"><span class="panel-title">{esc(link[0])}</span>
 <input class="input mono" readonly value="{esc(link[1])}" aria-label="Link">
 <span class="small muted">Shown once. Anyone who opens this link can use it, so send it privately to that person
 alone.</span></div>""" if link else ""
        content = f"""
<header class="page-head"><div><h2>Accounts</h2><p>People who can sign in to this gateway. Each reaches only its
own devices, and you cannot reach theirs unless you open a session as admin, which they see. Choose an account to do that.
To give someone one of your devices, use Transfer on the Devices page.</p></div></header>{shown}{here}
<form method="post" action="/devices/accounts/change" class="panel pad row wrap">{csrf}{hidden("action", "invite")}
 <div class="field grow"><label for="invite">Invite by email</label>
 <input class="input" id="invite" type="email" name="target" maxlength="254" autocomplete="off" required></div>
 <button class="btn btn-primary">Create invite link</button></form>
<section class="panel"><div class="list-head"><span class="panel-title">Accounts</span></div>{"".join(rows)}</section>
{f'<section class="panel"><div class="list-head"><span class="panel-title">Waiting</span></div>{invites}</section>' if invites else ""}
{f'<section class="panel"><div class="list-head"><span class="panel-title">Quarantined devices</span></div>{held}<div class="foot">Their owner was removed. They refuse every call until you transfer or delete them.</div></section>' if held else ""}"""
        return self._screen(request, session, "accounts", content, notice=notice, error=error, status=status)

    def _quarantined_row(self, session: dict[str, Any], record: DeviceRecord, button: Callable[..., str]) -> str:
        """One device whose owner was removed. The person is not named: nothing about them is kept."""
        state = self.hub.transfer_status(record) if self.hub is not None else "offline"
        waits = (self._TRANSFER_WAITS if record.transfer else self._QUARANTINE_WAITS)[state]
        host = str(record.info.get("hostname") or "")
        act = "keep" if record.transfer else "give"
        move = f"""<form method="post" action="/devices/{act}">{self._csrf(session)}{hidden("device_id", record.device_id)}
 <button class="btn btn-quiet">{"Cancel transfer" if record.transfer else "Transfer"}</button></form>"""
        since = _stamp((record.quarantine or {}).get("at"))
        return f"""
<div class="item"><div class="grow stack" style="gap:2px"><span class="name">{esc(record.name)}</span>
 <span class="small muted">{f"{esc(host)} · " if host and host != record.name else ""}since {since} UTC</span>
 <span class="small fainter">{esc(waits)}.</span></div>
 <span class="tag tag-neutral">{"Being transferred" if record.transfer else "Quarantined"}</span>
 {move}{button("delete-device", record.device_id, "Delete")}</div>"""

    def _remove_account(self, target: str) -> str:
        """Block the account's devices, then delete it. Stopped in between, the devices stay blocked: do it again."""
        assert self.accounts is not None
        if (self.accounts.get(target) or {}).get("kind") != "user":
            raise AccountError("there is no such user account")
        devices = self.registry.quarantine_account(target)
        for device in devices:
            self._log("device_quarantined", device=device.name, device_id=device.device_id, account=target)
        if self.hub is not None:
            self.hub.check_transfers()
        ended = self.store.remove_account(target)
        self._log("account_removed", account=target, devices=len(devices), grants=ended)
        if self._forget_account is not None:
            self._forget_account(target)
        kept = f" {len(devices)} device{'s are' if len(devices) != 1 else ' is'} quarantined below." if devices else ""
        return f"The account was removed.{kept}"

    async def _accounts(self, request: Request) -> Response:
        session = self._session(request)
        return self._accounts_page(request, session) if session is not None else self._signed_out()

    async def _change_account(self, request: Request) -> Response:
        assert self.accounts is not None
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        action, target = str(form.get("action", "")), str(form.get("target", ""))
        link = None
        try:
            if action == "invite":
                token = self.accounts.invite(target)
                self._log("account_invited")
                notice = "Invite created. It works once, for 7 days, and replaces any earlier one for that address."
                link = (f"Invite link for {target.strip().lower()}", f"{self.public_url}/account/invite?token={token}")
            elif action == "reset":
                token = self.accounts.reset_link(target)
                self._log("account_reset_link_created", account=target)
                notice = "Reset link created. It works once, for 1 hour."
                link = ("Password reset link", f"{self.public_url}/account/reset?token={token}")
            elif action == "cancel":
                cancelled = self.accounts.cancel_invite(target)
                if cancelled:
                    self._log("account_invite_cancelled")
                notice = "Invite cancelled." if cancelled else "That invite was already used or has expired."
            elif action in ("suspend", "unsuspend"):
                self.accounts.set_suspended(target, action == "suspend")
                self._log(f"account_{action}ed", account=target)
                notice = "Suspended and signed out." if action == "suspend" else "The account can sign in again."
            elif action == "remove":
                account = self.accounts.get(target)
                if account is None or account["kind"] != "user":
                    raise AccountError("there is no such user account")
                if form.get("confirm") != "yes":
                    return self._confirm(
                        request, session, title=f"Remove {account['email']}?",
                        text="They are signed out for good and every assistant they connected loses access. Their devices "
                             "are quarantined: they refuse every call until you transfer or delete them. This cannot be "
                             "undone, not even by inviting them again. To pause an account, suspend it instead.",
                        action="/devices/accounts/change", fields={"action": action, "target": target}, verb="Remove account",
                        back="/devices/accounts",
                    )
                notice = self._remove_account(target)
            elif action == "delete-device":
                record = next((d for d in self.registry.quarantined() if d.device_id == target), None)
                if record is None:
                    raise AccountError("there is no such quarantined device")
                if form.get("confirm") != "yes":
                    return self._confirm(
                        request, session, title=f"Delete {record.name}?",
                        text=f"{record.name} is disconnected and can no longer connect. Nothing on the computer itself is "
                             "deleted. To use it again, run the installer on it.",
                        action="/devices/accounts/change", fields={"action": action, "target": target}, verb="Delete",
                        back="/devices/accounts",
                    )
                self.registry.revoke(record.device_id)
                self._log("device_revoked_by_owner", device=record.name, device_id=record.device_id, via="dashboard")
                notice = f"Deleted {record.name}."
            else:
                raise AccountError("unknown action")
        except (AccountError, OAuthStateError, RegistryError) as exc:
            return self._accounts_page(request, session, error=f"Not done: {exc}.", status=400)
        return self._accounts_page(request, session, notice=notice, link=link)

    # ------------------------------------------------------ open as admin

    def admin_session(self, request: Request) -> dict[str, Any] | None:
        """The live admin session of this browser, if any."""
        found = self.admin_sessions.find(request.cookies.get(self.admin_cookie, "")) if self.admin_sessions else None
        return self.admin_sessions.live(found["id"]) if found and self.admin_sessions else None

    def _end_this_browsers(self, request: Request) -> None:
        """End the admin session this browser holds: the admin signs out, or opens another."""
        if self.admin_sessions is None:
            return
        found = self.admin_sessions.find(request.cookies.get(self.admin_cookie, ""))
        if found is not None and state_of(found) != "over":
            self.admin_sessions.end(found["id"], by="admin")
            self._log("admin_session_ended", admin_session=found["id"], account=found["account"], by="admin")

    @staticmethod
    def _session_line(record: dict[str, Any]) -> str:
        """When a session was open and how it ended, for its history."""
        if record["opened_at"] is None:
            how = {"user": "refused", "admin": "withdrawn", "suspended": "withdrawn"}.get(record["ended_by"] or "", "never approved")
            return f"Asked {_stamp(record['requested_at'])} UTC · {how}"
        ended = record["ended_at"] or record["expires_at"]
        by = {"user": "ended by the user", "admin": "ended by the admin", "suspended": "account suspended"}
        how = by.get(record["ended_by"] or "", "ran out" if ended <= time.time() else "open now")
        return f"{_stamp(record['opened_at'])} to {_stamp(ended)} UTC · {how}"

    def _account_page(
        self, request: Request, session: dict[str, Any], account: dict[str, Any], *, notice: str = "", error: str = "",
        status: int = 200, form: Any = None,
    ) -> Response:
        """What the admin may see of a user's account without opening a session: names, times and counts."""
        assert self.admin_sessions is not None
        form = form or {}
        now, target = datetime.now(timezone.utc), account["id"]
        rows = self._devices_of(target) if self._devices_of is not None else []
        devices = "".join(f"""
<div class="item"><span class="dot{' on' if d.get('online') else ''}" aria-hidden="true"></span>
 <div class="grow stack" style="gap:2px"><span class="name">{esc(d["device"])}</span>
 <span class="small muted">{esc(self._seen(d, now))}</span>
 <span class="small fainter">{esc(" · ".join(filter(None, [(d.get("info") or {}).get("platform"), ", ".join(scope_name(s) for s in d.get("scopes", []))])))}</span></div></div>""" for d in rows)
        linked = []
        for client in self.store.clients(target):
            for grant in client["grants"]:
                if grant["revoked_at"] is None and grant["refresh_expires_at"] > time.time():
                    linked.append(f"""
<div class="item"><div class="grow stack" style="gap:2px"><span class="name">{esc(grant_label(grant, client))}</span>
 <span class="small muted">{esc(", ".join(grant["devices"]) or "no devices")} · last connected {ago(_parse(grant.get("last_issued_at")), now)}</span></div></div>""")
        past = "".join(f"""
<div class="item"><div class="grow stack" style="gap:2px"><span class="small">{describe_session(r)}</span>
 <span class="small fainter">{esc(self._session_line(r))}</span></div>
 {self._end_button(session, r["id"]) if state_of(r) != "over" else ""}</div>""" for r in self.admin_sessions.of(target))
        chosen = set(form.getlist("device")) if hasattr(form, "getlist") else set()
        picks = "".join(
            f'<label class="row" style="gap:8px"><input type="checkbox" name="device" value="{esc(d["device_id"])}"'
            f'{" checked" if d["device_id"] in chosen else ""}'
            f'{"" if self._reachable(d["device"], target) else " disabled"}><span class="mono">{esc(d["device"])}</span>'
            f'{"" if self._reachable(d["device"], target) else " <span class=muted>cannot be opened: not allowed by the device or this gateway</span>"}</label>'
            for d in rows
        )
        times = "".join(
            f'<option value="{m}"{" selected" if str(m) == str(form.get("minutes") or DEFAULT_MINUTES) else ""}>'
            f"{_length(m)}</option>" for m in MINUTES
        )
        asks = "They asked to approve each session first, so it opens once they do." if account.get("admin_approval") else (
            "They see it on their dashboard and can end it."
        )
        opener = f"""<details class="panel"{" open" if form else ""}><summary class="row pad"><div class="grow stack" style="gap:2px">
<span class="strong" style="font-size:14px">Open as admin</span><span class="sm muted">Browse their files for a limited time, to fix a problem. {asks}</span></div>
<span class="btn btn-secondary">Open as admin</span></summary>
<form method="post" action="/devices/accounts/open" class="stack gap4" style="padding:0 var(--space-6) var(--space-6)">{self._csrf(session)}
{hidden("account", target)}
<div class="stack gap2"><span class="small muted">Devices</span>{picks}</div>
<div class="field"><label for="reason">Reason (they see this)</label>
<input class="input" id="reason" name="reason" maxlength="{MAX_REASON}" value="{esc(form.get("reason") or "")}" autocomplete="off" required></div>
<div class="field"><label for="minutes">For at most</label><select class="input" id="minutes" name="minutes">{times}</select></div>
<label class="row" style="gap:8px"><input type="checkbox" name="write" value="yes"{" checked" if form.get("write") == "yes" else ""}>
<span>Also change files: upload, move, rename and delete</span></label>
<div class="field"><label for="passphrase">Your passphrase</label>
<input class="input" id="passphrase" type="password" name="passphrase" autocomplete="current-password" required></div>
<div class="field"><label for="totp">A new authenticator code</label>
<input class="input mono" id="totp" name="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required></div>
<button class="btn btn-primary">Open as admin</button></form></details>""" if rows and account["suspended_at"] is None else ""
        content = f"""
<a class="btn btn-ghost btn-sm" href="/devices/accounts" style="align-self:flex-start">{icon("left")}Accounts</a>
<header class="page-head"><div><h2 style="overflow-wrap:anywhere">{esc(account["email"])}</h2>
<p>Names, times and counts only. Their files and what their assistants do stay private to them.</p>
<p class="small faint">Account id <span class="mono">{esc(target)}</span>, for <code>remote.allow_devices</code> and <code>wake.targets</code>.</p></div></header>{opener}
<section class="panel"><div class="list-head"><span class="panel-title">Devices</span></div>{devices or '<div class="item muted sm">No devices.</div>'}</section>
<section class="panel"><div class="list-head"><span class="panel-title">Assistants</span></div>{"".join(linked) or '<div class="item muted sm">No assistants.</div>'}</section>
{f'<section class="panel"><div class="list-head"><span class="panel-title">Admin sessions</span></div>{past}</section>' if past else ""}"""
        return self._screen(
            request, session, "accounts", content, notice=notice, error=error, status=status, title=account["email"],
        )

    def _end_button(self, session: dict[str, Any], session_id: str) -> str:
        return (f'<form method="post" action="/admin/end">{self._csrf(session)}{hidden("id", session_id)}'
                '<button class="btn btn-secondary btn-sm">End</button></form>')

    def _user_account(self, target: str) -> dict[str, Any] | None:
        found = self.accounts.get(target) if self.accounts is not None else None
        return found if found is not None and found["kind"] == "user" else None

    async def _account_view(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        account = self._user_account(request.query_params.get("id", ""))
        if account is None:
            return self._accounts_page(request, session, error="There is no such user account.", status=404)
        return self._account_page(request, session, account)

    async def _open_as_admin(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        account = self._user_account(str(form.get("account", "")))
        if account is None or self.admin_sessions is None:
            return self._accounts_page(request, session, error="There is no such user account.", status=404)

        def again(error: str, status: int) -> Response:
            return self._account_page(request, session, account, error=error, status=status, form=form)

        # Being signed in is not enough: the passphrase and a code that was not used before, every time.
        address = self._client_address(request)
        failure = self.store.verify_owner(str(form.get("passphrase", "")), str(form.get("totp", "")), client=address)
        if failure is not None:
            self._log("admin_session_failed", account=account["id"], reason=failure, peer=address)
            if failure == "locked":
                minutes = max(1, round((self.store.locked_until(address) - time.time()) / 60))
                return again(f"Too many failed attempts. Locked for about {minutes} minutes.", 429)
            return again("Wrong passphrase or authenticator code.", 401)
        wanted = set(form.getlist("device"))
        devices = {
            d.device_id: d.name for d in self.registry.devices()
            if d.device_id in wanted and d.active and d.owner == account["id"] and self._reachable(d.name, account["id"])
        }
        if len(devices) != len(wanted):
            return again("One of those devices cannot be opened.", 400)
        try:
            record, secret = self.admin_sessions.request(
                account["id"], devices, reason=form.get("reason"), write=form.get("write") == "yes",
                minutes=int(form.get("minutes") or 0) if str(form.get("minutes") or "").isdigit() else 0,
            )
        except AdminAccessError as exc:
            return again(f"Not opened: {exc}.", 400)
        self._end_this_browsers(request)
        waiting = record["opened_at"] is None
        self._log(
            "admin_session_requested" if waiting else "admin_session_started", admin_session=record["id"],
            account=account["id"], devices=sorted(devices), names=sorted(devices.values()), reason=record["reason"],
            write=record["write"], minutes=record["minutes"], peer=address,
        )
        if waiting:
            response = self._account_page(
                request, session, account, notice="Waiting for them to approve. Once they have, use Continue on the "
                "Accounts page, in this browser.",
            )
        else:
            response = RedirectResponse("/admin/devices/files", status_code=303)
        response.set_cookie(
            self.admin_cookie, secret, max_age=28 * 3600, path="/", secure=self._secure, httponly=True, samesite="strict",
        )
        return response

    async def _end_admin_session(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        assert self.admin_sessions is not None
        try:
            ended = self.admin_sessions.end(str(form.get("id", "")), by="admin")
        except AdminAccessError as exc:
            return self._accounts_page(request, session, error=f"Not ended: {exc}.", status=409)
        self._log("admin_session_ended", admin_session=ended["id"], account=ended["account"], by="admin")
        return self._accounts_page(request, session, notice="The admin session has ended.")

    def _admin_notices(self, session: dict[str, Any]) -> str:
        """On every page of a user: an admin session that is open on their devices, or waits for them."""
        if self.admin_sessions is None or self.account == ADMIN:
            return ""
        account = self._user_pages.accounts.get(self.account) if self._user_pages is not None else None

        def button(action: str, label: str, record: dict[str, Any], kind: str = "btn-secondary") -> str:
            return f"""<form method="post" action="/devices/admin-access">{self._csrf(session)}{hidden("action", action)}
{hidden("id", record["id"])}<button class="btn {kind} btn-sm">{label}</button></form>"""

        # A reset link lets whoever opens it sign in as the user, past "Require my approval". So its use is shown
        # on every page for a while, and nobody can dismiss that, not even who used it.
        out = [
            f'<div class="note note-warn" role="status"><b>Your password was changed with a reset link from the site admin '
            f'on {_stamp(r["used_at"])} UTC.</b> If that was not you, someone else may have signed in as you. '
            "See Settings.</div>"
            for r in (account or {}).get("resets", [])[:1]
            if r["used_at"] is not None and time.time() - r["used_at"] < RESET_SHOWN_SECONDS
        ]
        for record in self.admin_sessions.of(self.account):
            state = state_of(record)
            if state == "open":
                text = f"<b>The site admin has access until {_stamp(record['expires_at'])} UTC.</b> {describe_session(record)}"
                buttons = button("end", "End admin access", record)
            elif state == "waiting":
                text = f"<b>The site admin asks for access for {record['minutes']} minutes.</b> {describe_session(record)}"
                buttons = button("approve", "Approve", record, "btn-primary") + button("refuse", "Refuse", record)
            else:
                continue
            out.append(f'<div class="note note-warn row wrap" role="status" style="justify-content:space-between">'
                       f'<span class="grow">{text}</span><span class="row">{buttons}</span></div>')
        return "".join(out)

    def _admin_history(self, session: dict[str, Any], account: dict[str, Any]) -> str:
        """A user's Settings: whether the admin must ask first, and every session there has been."""
        if self.admin_sessions is None:
            return ""
        needed = bool(account.get("admin_approval"))
        past = "".join(f"""<div class="item"><div class="grow stack" style="gap:2px"><span class="small">{describe_session(r)}</span>
<span class="small fainter">{esc(self._session_line(r))}</span></div></div>""" for r in self.admin_sessions.of(self.account))
        resets = ""
        for r in account.get("resets", []):
            made = f"Made {_stamp(r['made_at'])} UTC · " if r["made_at"] else ""
            used = f"password changed {_stamp(r['used_at'])} UTC" if r["used_at"] else "not used"
            resets += f'<div class="item"><span class="small">{made}{used}</span></div>'
        return f"""<div class="panel pad row wrap"><div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">Admin access</span>
<span class="sm muted">{"The site admin must wait for your approval before each session on your devices." if needed else "The site admin can open a time-limited session on your devices. You see it here and can end it."}</span></div>
<form method="post" action="/devices/admin-access">{self._csrf(session)}{hidden("action", "allow" if needed else "require")}
<button class="btn btn-secondary">{"Stop requiring approval" if needed else "Require my approval"}</button></form></div>
{f'<section class="panel"><div class="list-head"><span class="panel-title">Admin sessions on your devices</span></div>{past}</section>' if past else ""}
{f'<section class="panel"><div class="list-head"><span class="panel-title">Password reset links from the site admin</span></div>{resets}<div class="foot">Whoever opens one can sign in as you, also when you require approval.</div></section>' if resets else ""}"""

    async def _admin_access(self, request: Request) -> Response:
        """A user answers the site admin: approve, refuse or end a session, or ask to approve each one."""
        session, form = await self._authorized_form(request)
        if session is None or self.admin_sessions is None or self.account == ADMIN:
            return self._signed_out()
        action, target = str(form.get("action", "")), str(form.get("id", ""))
        try:
            if action == "approve":
                self.admin_sessions.approve(target, self.account)
                self._log("admin_session_started", admin_session=target, approved=True)
                return self._devices_page(request, session, notice="Approved. You can end it at any time.")
            if action in ("refuse", "end"):
                self.admin_sessions.end(target, by="user", account=self.account)
                self._log("admin_session_refused" if action == "refuse" else "admin_session_ended", admin_session=target, by="user")
                return self._devices_page(request, session, notice="Refused." if action == "refuse" else "Admin access has ended.")
            if action in ("require", "allow"):
                self.admin_sessions.set_approval(self.account, action == "require")
                self._log("admin_approval_changed", required=action == "require")
                return self.user_settings(request, session, notice="Saved.")
        except AdminAccessError as exc:
            return self._devices_page(request, session, error=f"Not done: {exc}.", status=409)
        return self._devices_page(request, session, error="Unknown action.", status=400)

    # ----------------------------------------------------------- settings

    def _settings_page(
        self, request: Request, session: dict[str, Any], *, notice: str = "", error: str = "", status: int = 200,
        open_passphrase: bool = False, theme: str | None = None,
    ) -> Response:
        if self.account != ADMIN:
            return self.user_settings(request, session, notice=notice, error=error, status=status)
        minutes = max(1, round((session["expires_at"] - time.time()) / 60))
        n = MIN_PASSPHRASE_LENGTH
        content = f"""
<header class="page-head"><div><h2>Settings</h2><p>Account and appearance.</p></div></header>
<div class="stack gap4">
<div class="panel pad row"><span class="avatar lg">{icon("user")}</span>
 <div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">Gateway owner</span>
 <span class="small faint">Sessions end after 15 minutes · about {minutes} more minute{"s" if minutes != 1 else ""}</span></div>
 <form method="post" action="/devices/logout">{self._csrf(session)}<button class="btn btn-secondary">Sign out</button></form></div>
<details class="panel"{" open" if open_passphrase else ""}><summary class="row pad">
 <div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">Owner passphrase</span>
 <span class="sm muted">Changing it needs your current passphrase and an authenticator code.</span></div>
 <span class="btn btn-secondary">Change passphrase</span></summary>
 <form method="post" action="/devices/passphrase" class="stack gap4" style="padding:0 var(--space-6) var(--space-6)">{self._csrf(session)}
 <div class="field"><label for="cur">Current passphrase</label>
 <input class="input" id="cur" type="password" name="current" autocomplete="current-password" required></div>
 <div class="field"><label for="tc">Authenticator code</label>
 <input class="input mono" id="tc" name="totp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" required></div>
 <div class="field"><label for="np">New passphrase ({n}+ characters)</label>
 <input class="input" id="np" type="password" name="new" autocomplete="new-password" minlength="{n}" required></div>
 <div class="field"><label for="rp">Repeat new passphrase</label>
 <input class="input" id="rp" type="password" name="repeat" autocomplete="new-password" minlength="{n}" required></div>
 <div class="row wrap"><span class="small faint grow">Other dashboard sessions are signed out. The same passphrase
 approves assistants and devices.</span><button class="btn btn-primary">Change passphrase</button></div>
 </form></details>
{self._appearance(request, session, theme)}
</div>"""
        return self._screen(request, session, "settings", content, notice=notice, error=error, status=status)

    def _appearance(self, request: Request, session: dict[str, Any], theme: str | None = None) -> str:
        theme = theme or self._theme_of(request)
        seg = "".join(
            f'<button name="theme" value="{v}" aria-pressed="{"true" if v == theme else "false"}">{label}</button>'
            for v, label in (("dark", "Dark"), ("light", "Light"))
        )
        return f"""<div class="panel pad row wrap"><div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">Appearance</span>
 <span class="sm muted">Match the rest of your tooling.</span></div>
 <form method="post" action="/devices/theme" class="seg">{self._csrf(session)}{seg}</form></div>"""

    def user_settings(
        self, request: Request, session: dict[str, Any], *, notice: str = "", error: str = "", status: int = 200
    ) -> Response:
        """A user account's Settings: how they sign in, and appearance."""
        assert self._user_pages is not None
        account = self._user_pages.accounts.user(self.account)
        if account is None:
            return self._signed_out()
        content = f"""
<header class="page-head"><div><h2>Settings</h2><p>Account and appearance.</p></div></header>
<div class="stack gap4">{self._user_pages.settings(session, account)}{self._admin_history(session, account)}{self._appearance(request, session)}</div>"""
        return self._screen(request, session, "settings", content, notice=notice, error=error, status=status)

    async def _settings(self, request: Request) -> Response:
        session = self._session(request)
        if session is None:
            return self._signed_out()
        return self._settings_page(request, session)

    async def _passphrase(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        new, repeat = str(form.get("new", "")), str(form.get("repeat", ""))
        if len(new) < MIN_PASSPHRASE_LENGTH:
            return self._settings_page(
                request, session, error=f"The new passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters.",
                status=400, open_passphrase=True,
            )
        if new != repeat:
            return self._settings_page(
                request, session, error="The new passphrases do not match.", status=400, open_passphrase=True
            )
        address = self._client_address(request)
        failure = self.store.verify_owner(str(form.get("current", "")), str(form.get("totp", "")), client=address)
        if failure is not None:
            self._log("owner_passphrase_change_failed", reason=failure, peer=address)
            locked = failure == "locked"
            return self._settings_page(
                request, session, status=429 if locked else 401, open_passphrase=True,
                error="Too many failed attempts. Try again later." if locked
                else "Wrong current passphrase or authenticator code.",
            )
        try:
            self.store.change_passphrase(new)
        except OAuthStateError as exc:
            return self._settings_page(request, session, error=str(exc), status=409)
        self._sessions = {k: v for k, v in self._sessions.items() if v is session}
        if self.desktops is not None:
            self.desktops.close_all("signed_out")
        self._log("owner_passphrase_changed", peer=address, via="dashboard")
        return self._settings_page(request, session, notice="Passphrase changed. Other sessions were signed out.")

    async def _theme(self, request: Request) -> Response:
        session, form = await self._authorized_form(request)
        if session is None:
            return self._signed_out()
        theme = "light" if form.get("theme") == "light" else "dark"
        response = RedirectResponse(f"{self.base}/devices/settings", status_code=303)
        response.set_cookie(
            THEME_COOKIE, theme, max_age=365 * 86400, path="/", secure=self._secure, httponly=True, samesite="strict",
        )
        return response
