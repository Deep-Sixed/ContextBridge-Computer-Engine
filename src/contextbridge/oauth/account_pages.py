"""The pages an invited user sees: accepting an invite, signing in, and their own dashboard.

This module says who is signed in (:meth:`AccountPages.signed_in`); the consent page and ``/activate`` ask it.
The dashboard under ``/account/devices`` is an :class:`~.dashboard.OwnerDashboard` made for one account, which
sees that account's devices, assistants, copies and calls only. The admin does not sign in here.

The session cookie is ``SameSite=Strict``. Coming back from Google is a cross-site navigation, where the
browser withholds such a cookie, so (a) a short-lived ``Lax`` cookie ties the answer to the browser that
left, and (b) the answer is a page on this site that moves on to ``/account`` by itself, not a redirect.
"""

from __future__ import annotations

import logging
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import anyio.to_thread
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from ..computer.audit import AuditError, ComputerAuditLog
from .accounts import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    AccountError,
    Accounts,
    Attempts,
    UserSessions,
    check_new_password,
)
from .dashboard_view import STYLE, centered, esc, hidden, icon
from .google import CALLBACK_PATH, ORIGIN, Challenge, GoogleLogin, GoogleLoginError
from .store import check_passphrase, hash_passphrase, token_hash

if TYPE_CHECKING:
    from .dashboard import OwnerDashboard

FLOW_SECONDS = 600
MAX_FLOWS = 200
READY = "Your account is ready."
# Where signing in may lead back to: nothing else in ``next`` is followed.
_NEXT = re.compile(r"/consent\?request=[A-Za-z0-9_-]{10,64}&as=account|/activate\?code=[A-Za-z0-9-]{0,12}")


def safe_next(value: Any) -> str:
    return str(value) if _NEXT.fullmatch(str(value or "")) else ""


def _hide_link_tokens(record: logging.LogRecord) -> bool:
    """Invite and reset links work for whoever holds them, so the web server's access log must not keep them."""
    if isinstance(record.args, tuple):
        record.args = tuple(
            re.sub(r"(/account/(?:invite|reset)\?).*", r"\1[hidden]", a) if isinstance(a, str) else a
            for a in record.args
        )
    return True


@dataclass
class _Flow:
    browser: str
    challenge: Challenge
    invite: str | None = None  # the invite's hash, when creating an account
    next: str = ""  # see safe_next
    link: tuple[str, str, int] | None = None  # (connect or password, account id, its epoch): not a sign-in
    expires_at: float = field(default_factory=lambda: time.time() + FLOW_SECONDS)


def notice(retention_days: int) -> str:
    """The privacy notice. Raise ``accounts.NOTICE_VERSION`` with any change to what it says."""
    return f"""
<div class="note stack gap4"><p class="strong">Before you continue</p>
<p>This ContextBridge gateway is run by the person who invited you (the operator). It is not run by Google, by an AI
company or by the makers of ContextBridge.</p>
<p><b>What passes through it.</b> The commands and file contents you or your assistants send
to them pass through the operator's server and through Cloudflare, if the operator uses it.</p>
<p><b>What it stores about you.</b> Your email address; your permanent Google id, a scrambled form of your password, or both;
when you signed in and the network address you failed to sign in from; your devices' names and system
information, the assistants you approve and the changes you make to that, daily call counts, and a log of every call:
the tool, device, time, and paths or commands as sent, but file contents only as a size and a hash. Log entries are
deleted after about {retention_days} days.</p>
<p><b>What the operator can see and do.</b> They see your account, your devices' names and when they were
online, the assistants you approved, and your call counts. They can open a time-limited session to see, or also change,
the files your devices share, for example to fix a problem. You see each session and its reason on your page, can end it,
and can require your approval first. They can also make a link that resets your password, in case you forget it. Whoever
opens that link can sign in as you, without your approval. Your Settings page lists every such link, and all your pages
say so for 30 days after one is used.</p>
<p><b>If your account is removed.</b> Your email address, sign-in details and approved assistants are deleted at once. Log
entries and daily counts stay, under a number instead of your name, the log for the time above. Your devices refuse every
call, but stay enrolled until the operator deletes them or gives them to another account, which could then reach them.
Uninstall ContextBridge from a computer that is yours to rule that out.</p>
<p><b>What no setting can prevent.</b> Whoever controls the server itself is not bound by these controls and could read
or alter its data and logs.</p></div>"""


class AccountPages:
    def __init__(
        self,
        accounts: Accounts,
        *,
        public_url: str,
        retention_days: int,
        audit: ComputerAuditLog,
        client_address: Callable[[Request], str | None],
        page: Callable[..., Response],
        google: GoogleLogin | None = None,
    ) -> None:
        self.accounts = accounts
        self.sessions = UserSessions(accounts)
        self.retention_days = retention_days
        self.audit = audit
        self.google = google
        self._client_address = client_address
        self._page = page
        self._secure = urlsplit(public_url).scheme == "https"
        prefix = "__Host-" if self._secure else ""
        self.cookie, self.flow_cookie = prefix + "cb_user", prefix + "cb_google"
        self._flows: dict[str, _Flow] = {}
        # Makes the dashboard of one account; set when the gateway has devices (see serve_dashboards).
        self._dashboard: Callable[[dict[str, Any]], OwnerDashboard] | None = None
        self._by_email, self._by_address = Attempts(), Attempts()
        logging.getLogger("uvicorn.access").addFilter(_hide_link_tokens)

    def routes(self) -> list[Route]:
        return [
            Route("/account", self._home, methods=["GET"]),
            Route("/account/login", self._login, methods=["POST"]),
            Route("/account/google", self._google_login, methods=["POST"]),
            Route(CALLBACK_PATH, self._google_callback, methods=["GET"]),
            Route("/account/logout", self._logout, methods=["POST"]),
            Route("/account/logout-everywhere", self._logout_everywhere, methods=["POST"]),
            Route("/account/password", self._password, methods=["POST"]),
            Route("/account/methods", self._methods, methods=["POST"]),
            Route("/account/notice", self._accept_notice, methods=["POST"]),
            Route("/account/invite", self._invite, methods=["GET", "POST"]),
            Route("/account/reset", self._reset, methods=["GET", "POST"]),
        ]

    def serve_dashboards(self, make: Callable[[dict[str, Any]], OwnerDashboard]) -> list[Route]:
        """The routes of each user's own dashboard. ``make`` builds it for one account, on every request."""
        self._dashboard = make

        def page(name: str) -> Callable[[Request], Any]:
            async def serve(request: Request) -> Response:
                found = self.signed_in(request)
                # Signed out, the dashboard of no account answers: it has no session, so it shows nothing.
                return await getattr(make(found[1] if found else {"id": "", "email": ""}), name)(request)

            return serve

        return [Route(path, page(name), methods=methods) for path, name, methods in make({"id": "", "email": ""}).user_routes()]

    # ------------------------------------------------------------- helpers

    def signed_in(self, request: Request) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """(session, account) of the user this browser is signed in as, once they accepted today's notice."""
        found = self.sessions.find(request.cookies.get(self.cookie, ""))
        return found if found and self.accounts.notice_current(found[1], self.retention_days) else None

    def _log(self, event: str, **fields: Any) -> None:
        try:
            self.audit.record(event, **fields)
        except AuditError:
            pass  # bookkeeping events are best effort, as on the admin's pages

    def _card(self, title: str, content: str, *, error: str = "", status: int = 200, google: bool = False) -> Response:
        flash = f'<div class="note note-warn" role="alert">{esc(error)}</div>' if error else ""
        body = centered(f"""
<div class="brand" style="padding:0"><div class="brand-mark">{icon("bridge")}</div>
<div><b>ContextBridge</b><span>Your account</span></div></div><div><h5>{esc(title)}</h5></div>{flash}{content}""")
        # The form that leads to Google answers with a redirect there, which form-action must allow.
        return self._page(
            body, status=status, raw=True, style=STYLE, title=f"{esc(title)} · ContextBridge",
            html_attrs='data-theme="dark"', form_action=ORIGIN if google else "",
        )

    def _set_cookie(self, response: Response, name: str, value: str, *, samesite: Any, max_age: int | None) -> None:
        response.set_cookie(
            name, value, path="/", secure=self._secure, httponly=True, samesite=samesite, max_age=max_age
        )

    def _start_session(self, response: Response, account: dict[str, Any], method: str) -> Response:
        self.accounts.signed_in(account["id"])
        self._set_cookie(response, self.cookie, self.sessions.start(account), samesite="strict", max_age=None)
        self._log("account_signed_in", account=account["id"], method=method)
        return response

    async def _authorized(self, request: Request) -> tuple[dict[str, Any], dict[str, Any], Any] | None:
        """(session, account, form) of a POST that carries its session's CSRF token."""
        form = await request.form()
        found = self.sessions.find(request.cookies.get(self.cookie, ""))
        if found is None or not secrets.compare_digest(
            str(form.get("csrf", "")).encode(), found[0]["csrf"].encode()
        ):
            return None
        return (*found, form)

    @staticmethod
    def _signed_out() -> Response:
        return RedirectResponse("/account", status_code=303)

    @staticmethod
    def _password_field(name: str, label: str, *, new: bool, field_id: str = "") -> str:
        rule = f'minlength="{MIN_PASSWORD_LENGTH}" ' if new else ""
        return f"""<div class="field"><label for="{field_id or name}">{label}</label>
<input class="input" id="{field_id or name}" type="password" name="{name}" {rule}maxlength="{MAX_PASSWORD_LENGTH}"
 autocomplete="{'new' if new else 'current'}-password" required></div>"""

    def _new_password_fields(self) -> str:
        return self._password_field("new", f"Password ({MIN_PASSWORD_LENGTH}+ characters)", new=True) + (
            self._password_field("repeat", "Repeat it", new=True)
        )

    @staticmethod
    async def _hash_new(form: Any, email: str) -> str:
        new = str(form.get("new", ""))
        check_new_password(new, email)
        if new != str(form.get("repeat", "")):
            raise AccountError("the passwords do not match")
        return await anyio.to_thread.run_sync(hash_passphrase, new)

    # --------------------------------------------------- the account page

    async def _home(self, request: Request) -> Response:
        found = self.sessions.find(request.cookies.get(self.cookie, ""))
        after = safe_next(request.query_params.get("next"))
        if found is None:
            return self._sign_in_form(after=after)
        if self.signed_in(request) and (after or self._dashboard is not None):
            return RedirectResponse(after or "/account/devices", status_code=303)
        return self._account(request, *found, after=after)

    def _sign_in_form(self, *, error: str = "", status: int = 200, after: str = "") -> Response:
        back = hidden("next", after) if after else ""
        google = f"""<form method="post" action="/account/google">{back}<button class="btn btn-secondary">Continue with Google
</button></form>""" if self.google else ""
        return self._card("Sign in", f"""{google}
<form method="post" action="/account/login" class="stack gap4">{back}
<div class="field"><label for="email">Email</label>
<input class="input" id="email" type="email" name="email" autocomplete="username" maxlength="254" required></div>
{self._password_field("password", "Password", new=False)}
<button class="btn btn-primary">Sign in</button></form>
<p class="small faint">Accounts are by invitation. If you forgot your password, ask the person who invited you for a
reset link.</p>""", error=error, status=status, google=True)

    def _account(
        self, request: Request, session: dict[str, Any], account: dict[str, Any], *, error: str = "", status: int = 200,
        after: str = "",
    ) -> Response:
        csrf = hidden("csrf", session["csrf"])
        sign_out = f"""<div class="actions">
<form method="post" action="/account/logout-everywhere">{csrf}<button class="btn btn-quiet">Sign out everywhere</button></form>
<form method="post" action="/account/logout">{csrf}<button class="btn btn-secondary">Sign out</button></form></div>"""
        if not self.accounts.notice_current(account, self.retention_days):
            return self._card("The privacy notice has changed", f"""{notice(self.retention_days)}
<form method="post" action="/account/notice">{csrf}{hidden("next", after) if after else ""}<button class="btn btn-primary">I accept</button></form>{sign_out}""")
        if self._dashboard is not None:
            return self._dashboard(account).user_settings(request, session, error=error, status=status)
        return self._card("Your account", f"""<p>{READY}</p>{self.settings(session, account)}""", error=error, status=status)

    def settings(self, session: dict[str, Any], account: dict[str, Any]) -> str:
        """Who is signed in, the ways to sign out, and changing the password."""
        csrf = hidden("csrf", session["csrf"])
        method = " or ".join(filter(None, ["Google" if account["google_sub"] else "", "email and password" if account["password"] else ""]))
        google = self._google_panel(csrf, account)
        password = f"""<details class="panel"><summary class="row pad"><div class="grow stack" style="gap:2px">
<span class="strong" style="font-size:14px">Password</span><span class="sm muted">Changing it signs you out everywhere else.</span></div>
<span class="btn btn-secondary">Change password</span></summary>
<form method="post" action="/account/password" class="stack gap4" style="padding:0 var(--space-6) var(--space-6)">{csrf}
{self._password_field("current", "Current password", new=False)}{self._new_password_fields()}
<button class="btn btn-primary">Change password</button></form></details>""" if account["password"] else ""
        return f"""<div class="panel pad row wrap"><span class="avatar lg">{icon("user")}</span>
<div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px;overflow-wrap:anywhere">{esc(account["email"])}</span>
<span class="small faint">Signs in with {method} · signed out after 15 idle minutes</span></div>
<form method="post" action="/account/logout-everywhere">{csrf}<button class="btn btn-quiet">Sign out everywhere</button></form>
<form method="post" action="/account/logout">{csrf}<button class="btn btn-secondary">Sign out</button></form></div>{password}{google}"""

    def _google_panel(self, csrf: str, account: dict[str, Any]) -> str:
        """Settings: connect or disconnect Google, and add or remove a password."""

        def panel(title: str, text: str, action: str, label: str, *, ask: bool = True) -> str:
            field = self._password_field("current", "Current password", new=False, field_id=f"current-{action}") if ask else ""
            head = f"""<div class="grow stack" style="gap:2px"><span class="strong" style="font-size:14px">{title}</span>
<span class="sm muted">{text}</span></div>"""
            if not ask:
                return f"""<form method="post" action="/account/methods" class="panel pad row wrap">{csrf}{hidden("action", action)}
{head}<button class="btn btn-secondary">{label}</button></form>"""
            return f"""<details class="panel"><summary class="row pad">{head}<span class="btn btn-secondary">{label}</span></summary>
<form method="post" action="/account/methods" class="stack gap4" style="padding:0 var(--space-6) var(--space-6)">{csrf}
{hidden("action", action)}{field}<button class="btn btn-primary">{label}</button></form></details>"""

        if account["google_sub"] and account["password"]:
            return panel("Google", "You can sign in with Google or your password.", "disconnect", "Disconnect Google") + (
                panel("Google only", "Stop signing in with a password.", "drop_password", "Remove password")
            )
        if self.google is None:
            return ""
        if account["password"]:
            return panel("Google", f"Also sign in with the Google account for {esc(account['email'])}.", "connect", "Connect Google")
        return panel("Password", "Also sign in without Google. You confirm with Google first.", "add_password", "Add a password", ask=False)

    async def _methods(self, request: Request) -> Response:
        """Add or remove a way to sign in. Being signed in is not enough: it takes the password, or Google again."""
        found = await self._authorized(request)
        if found is None:
            return self._signed_out()
        session, account, form = found
        action = str(form.get("action", ""))
        try:
            if action == "add_password":
                if account["password"] or not account["google_sub"] or self.google is None:
                    raise AccountError("your account already has a password")
                return self._to_google(login_hint=account["email"], link=("password", account["id"], account["epoch"]))
            if action not in ("connect", "disconnect", "drop_password") or not account["password"]:
                raise AccountError("unknown action")
            if action == "connect" and (self.google is None or account["google_sub"]):
                raise AccountError("Google is already connected")
            stored = await self._confirm_password(request, account, form)
            if action == "connect":
                return self._to_google(login_hint=account["email"], link=("connect", account["id"], account["epoch"]))
            self.accounts.drop_method(account["id"], "google" if action == "disconnect" else "password", expected=stored)
        except AccountError as exc:
            return self._account(request, session, account, error=f"Not changed: {exc}.", status=400)
        self._log("account_sign_in_method_removed", account=account["id"], method="google" if action == "disconnect" else "password")
        changed = self.accounts.user(account["id"])  # as after a new password: this browser stays signed in
        return self._start_session(self._signed_out(), changed, "password") if changed else self._signed_out()

    async def _confirm_password(self, request: Request, account: dict[str, Any], form: Any) -> str:
        """Check ``current`` in ``form``, counted like a sign-in. Returns the hash it matched."""
        outcome, _, stored = await self._check_password(request, account["email"], str(form.get("current", "")))
        if outcome != "ok":
            self._failed(request, f"password_change_{outcome}", account=account["id"])
            raise AccountError(
                "too many failed attempts; try again later" if outcome == "locked" else "the current password is wrong"
            )
        return stored

    def _linked(self, flow: _Flow, email: str, sub: str) -> Response:
        """Back from Google for a change the signed-in user asked for. This is no sign-in: it starts no session."""
        assert flow.link is not None
        kind, account_id, epoch = flow.link
        settings = "/account/devices/settings" if self._dashboard is not None else "/account"
        back = f'<p><a class="btn btn-primary" href="{settings}">Back to Settings</a></p>'
        try:
            if kind == "password":
                token = self.accounts.password_link(account_id, sub, epoch=epoch)
                return self._reset_form(token, email)
            self.accounts.link_google(account_id, email, sub, epoch=epoch)
        except AccountError as exc:
            self._log("account_sign_in_method_refused", account=account_id)
            return self._card("Not changed", back, error=f"Not changed: {exc}.", status=403)
        self._log("account_sign_in_method_added", account=account_id, method="google")
        return self._card("Google is connected", "<p>You can now sign in with Google too.</p>" + back)

    async def _accept_notice(self, request: Request) -> Response:
        found = await self._authorized(request)
        if found is not None:
            self.accounts.accept_notice(found[1]["id"], self.retention_days)
            self._log("account_notice_accepted", account=found[1]["id"])
            if after := safe_next(found[2].get("next")):
                return RedirectResponse(after, status_code=303)
        return self._signed_out()

    async def _logout(self, request: Request) -> Response:
        if await self._authorized(request) is not None:
            self.sessions.end(request.cookies.get(self.cookie, ""))
        return self._signed_out()

    async def _logout_everywhere(self, request: Request) -> Response:
        found = await self._authorized(request)
        if found is not None:
            self.accounts.end_sessions(found[1]["id"])
            self._log("account_sessions_ended", account=found[1]["id"], by="user")
        return self._signed_out()

    # ------------------------------------------------- email and password

    async def _check_password(self, request: Request, email: str, password: str) -> tuple[str, str | None, str]:
        """(outcome, account id, the hash that was checked): outcome is ``ok``, ``wrong`` or ``locked``."""
        address = self._client_address(request)
        if not self._by_email.begin(email):
            return "locked", None, ""
        if address and not self._by_address.begin(address):
            return "locked", None, ""
        account_id, stored = self.accounts.password_hash_for(email)
        good = await anyio.to_thread.run_sync(check_passphrase, password[: MAX_PASSWORD_LENGTH + 1], stored)
        if not good or account_id is None:
            return "wrong", account_id, stored
        self._by_email.succeeded(email)
        if address:
            self._by_address.succeeded(address)
        return "ok", account_id, stored

    def _failed(self, request: Request, reason: str, **fields: Any) -> None:
        self._log("account_sign_in_failed", reason=reason, peer=self._client_address(request), **fields)

    async def _login(self, request: Request) -> Response:
        form = await request.form()
        after = safe_next(form.get("next"))
        email = str(form.get("email", "")).strip().lower()[:254]
        outcome, account_id, stored = await self._check_password(request, email, str(form.get("password", "")))
        if outcome == "locked":
            # The same for an address with no account, so it does not say whether one exists.
            self._failed(request, "locked")
            return self._sign_in_form(error="Too many failed attempts. Try again in about 15 minutes.", status=429, after=after)
        account = self.accounts.user(account_id) if outcome == "ok" and account_id else None
        if account is None or account["password"] != stored:
            self._failed(request, "suspended" if outcome == "ok" else "bad_credentials", account=account_id)
            return self._sign_in_form(error="Wrong email or password.", status=401, after=after)
        return self._start_session(RedirectResponse(after or "/account", status_code=303), account, "password")

    async def _password(self, request: Request) -> Response:
        found = await self._authorized(request)
        if found is None:
            return self._signed_out()
        session, account, form = found
        if not account["password"]:
            return self._account(request, session, account, error="Your account signs in with Google.", status=400)
        try:
            new = await self._hash_new(form, account["email"])
            stored = await self._confirm_password(request, account, form)
            self.accounts.set_password(account["id"], new, expected=stored)
        except AccountError as exc:
            return self._account(request, session, account, error=f"Not changed: {exc}.", status=400)
        self._log("account_password_changed", account=account["id"])
        # Every session ended with the old password; the person who changed it gets a new one.
        changed = self.accounts.user(account["id"])
        return self._start_session(self._signed_out(), changed, "password") if changed else self._signed_out()

    # ------------------------------------------------------ invite, reset

    def _bad_link(self) -> Response:
        return self._card(
            "This link does not work",
            "<p>It has expired, was already used, or was replaced by a newer one. Ask for a new link.</p>", status=404,
        )

    def _invite_form(self, token: str, invite: dict[str, Any], *, error: str = "", status: int = 200) -> Response:
        accept = f"""{hidden("token", token)}<label class="row sm"><input type="checkbox" name="accept" value="yes" required>
 <span>I have read this and accept it</span></label>"""
        google = f"""<form method="post" action="/account/invite" class="stack gap2">{accept}
<button class="btn btn-secondary" name="with" value="google">Continue with Google</button>
<p class="small faint">Use the Google account for {esc(invite["email"])}.</p></form><p class="sm muted">Or choose a password:</p>
""" if self.google else ""
        return self._card("Create your account", f"""<p>For <b>{esc(invite["email"])}</b></p>{notice(self.retention_days)}{google}
<form method="post" action="/account/invite" class="stack gap4">{accept}{self._new_password_fields()}
<button class="btn btn-primary" name="with" value="password">Create account</button></form>""",
            error=error, status=status, google=True)

    async def _invite(self, request: Request) -> Response:
        if request.method == "GET":
            token = request.query_params.get("token", "")
            invite = self.accounts.find_link(token, "invite")
            return self._invite_form(token, invite) if invite else self._bad_link()
        form = await request.form()
        token = str(form.get("token", ""))
        invite = self.accounts.find_link(token, "invite")
        if invite is None:
            return self._bad_link()
        if form.get("accept") != "yes":
            return self._invite_form(token, invite, error="Accept the notice to create an account.", status=400)
        if form.get("with") == "google" and self.google:
            return self._to_google(invite=token_hash(token), login_hint=invite["email"])
        try:
            hashed = await self._hash_new(form, invite["email"])
            account = self.accounts.create_with_password(token, hashed, retention_days=self.retention_days)
        except AccountError as exc:
            return self._invite_form(token, invite, error=f"Not created: {exc}.", status=400)
        self._log("account_created", account=account["id"], method="password", email_verified=False)
        return self._start_session(self._signed_out(), account, "password")

    def _reset_form(self, token: str, email: str, *, error: str = "", status: int = 200) -> Response:
        return self._card("Choose a new password", f"""<p>For <b>{esc(email)}</b></p>
<form method="post" action="/account/reset" class="stack gap4">{hidden("token", token)}{self._new_password_fields()}
<button class="btn btn-primary">Set password</button></form>""", error=error, status=status)

    async def _reset(self, request: Request) -> Response:
        form = await request.form() if request.method == "POST" else None
        token = str((form if form is not None else request.query_params).get("token", ""))
        link = self.accounts.find_link(token, "reset")
        if link is None:
            return self._bad_link()
        if form is None:
            return self._reset_form(token, link["email"])
        try:
            account_id = self.accounts.reset_password(token, await self._hash_new(form, link["email"]))
        except AccountError as exc:
            return self._reset_form(token, link["email"], error=f"Not changed: {exc}.", status=400)
        self._log("account_password_changed", account=account_id, via="reset_link")
        return self._signed_out()  # signs in with the new password, so a suspended account stays out

    # -------------------------------------------------------------- Google

    async def _google_login(self, request: Request) -> Response:
        form = await request.form()
        return self._to_google(after=safe_next(form.get("next"))) if self.google else self._signed_out()

    def _to_google(self, *, invite: str | None = None, login_hint: str = "", after: str = "",
                   link: tuple[str, str, int] | None = None) -> Response:
        assert self.google is not None
        now = time.time()
        self._flows = {k: f for k, f in self._flows.items() if f.expires_at > now}
        while len(self._flows) >= MAX_FLOWS:
            del self._flows[next(iter(self._flows))]
        flow = _Flow(secrets.token_urlsafe(32), Challenge(), invite, after, link)
        self._flows[flow.challenge.state] = flow
        url = self.google.authorization_url(flow.challenge, login_hint=login_hint)
        response: Response = RedirectResponse(url, status_code=303)
        if link is not None:
            # From Settings, whose own form may not lead off this site (form-action), so this page goes there.
            response = self._card("Continue to Google", f'<p><a class="btn btn-primary" href="{esc(url)}">Continue</a></p>')
            response.headers["Refresh"] = f"0; url={url}"
        self._set_cookie(response, self.flow_cookie, flow.browser, samesite="lax", max_age=FLOW_SECONDS)
        return response

    async def _google_callback(self, request: Request) -> Response:
        flow = self._flows.pop(request.query_params.get("state", ""), None)
        browser = request.cookies.get(self.flow_cookie, "")
        if (
            self.google is None or flow is None or flow.expires_at <= time.time()
            or not secrets.compare_digest(flow.browser.encode(), browser.encode())
        ):
            return self._sign_in_form(error="That sign-in expired or began in another browser. Try again.", status=400)
        code = request.query_params.get("code", "")
        if not code:
            return self._sign_in_form(error="Google sign-in was cancelled.", status=400)
        try:
            email, sub = await self.google.identify(code, flow.challenge)
        except GoogleLoginError as exc:
            self._failed(request, exc.reason)
            return self._sign_in_form(error="Google sign-in did not work. Try again.", status=502)
        if flow.link is not None:
            response = self._linked(flow, email, sub)
            response.delete_cookie(self.flow_cookie, path="/", secure=self._secure, httponly=True, samesite="lax")
            return response
        if flow.invite is not None:
            try:
                account = self.accounts.create_with_google(flow.invite, email, sub, retention_days=self.retention_days)
            except AccountError as exc:
                self._failed(request, "invite_refused")
                return self._sign_in_form(error=f"Not created: {exc}.", status=403)
            self._log("account_created", account=account["id"], method="google", email_verified=True)
        else:
            known = self.accounts.by_google(sub)
            account = self.accounts.user(known["id"]) if known else None
            if account is None:
                self._failed(request, "suspended" if known else "no_account", account=known["id"] if known else None)
                return self._sign_in_form(error="That Google account cannot sign in here.", status=403)
        after = flow.next or "/account"
        response = self._card("Signed in", f'<p><a class="btn btn-primary" href="{esc(after)}">Continue</a></p>')
        response.headers["Refresh"] = f"0; url={after}"
        response.delete_cookie(self.flow_cookie, path="/", secure=self._secure, httponly=True, samesite="lax")
        return self._start_session(response, account, "google")
