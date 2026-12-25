"""Accounts: the site admin and invited users (docs/accounts-plan.md, PR 1).

Kept in the OAuth state file (version 2) and changed under its lock:

* ``accounts``: id, kind (``admin`` or ``user``), email and whether it was proven, how it signs in
  (Google's permanent ``sub``, or a password hash), the privacy notice it accepted, and ``epoch``.
  The admin's passphrase and authenticator stay in ``owner``, checked by ``verify_owner`` as before.
* ``invites``: single-use links, stored as hashes. A newer link for the same purpose replaces the older.

**A user account reaches its own devices only.** This module says who someone is; which devices are theirs is
decided where the devices are looked up (``ownership.py``), so nothing here grants access to one.

Raising ``epoch`` ends an account's sessions: a session remembers the epoch it began in, and
:class:`UserSessions` compares it on every request, so changes made by any path take effect at once.
"""

from __future__ import annotations

import re
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Any

from .admin_records import end_all as end_admin_sessions
from .store import OAuthStore, hash_passphrase, new_token, token_hash

INVITE_SECONDS = 7 * 86400
RESET_SECONDS = 3600
MAX_ACCOUNTS = 100
MAX_INVITES = 100
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
MAX_RESETS = 20  # reset links remembered per account, for its Settings page
NOTICE_VERSION = 2
"""Raise this when the privacy notice's text changes; users then accept it again at their next visit."""

IDLE_SECONDS = 15 * 60
SESSION_SECONDS = 12 * 3600
MAX_SESSIONS_PER_ACCOUNT = 5
ATTEMPTS = 5
ATTEMPT_WINDOW_SECONDS = 15 * 60
MAX_ATTEMPT_KEYS = 10_000

_EMAIL = re.compile(r"[^\s@<>\"'(),:;\\\[\]]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
# Common passwords long enough to pass the length rule, compared without case, spaces or punctuation.
_COMMON = frozenset(
    """
    123456789012 1234567890123 12345678901234 123456789123 012345678901 098765432109 987654321098
    1q2w3e4r5t6y 1qaz2wsx3edc qwertyuiop12 qwertyuiop123 qwertyuiop1234 qwerty123456 qwerty12345678
    qwertyuiopas qwertyuiopasdfghjkl asdfghjkl123 zxcvbnm12345 abcdefghijkl abcdefghijklm abc123456789
    password1234 password12345 password123456 passwordpassword password123password mypassword123
    letmein12345 letmeinletmein iloveyou1234 iloveyouiloveyou welcome12345 welcome123456 administrator
    administrator1 admin1234567 adminadminadmin changeme1234 changemechangeme correcthorsebatterystaple
    trustno1trustno1 sunshine1234 princess1234 football1234 baseball1234 superman1234 dragon123456
    monkey123456 master123456 shadow123456 michael12345 contextbridge contextbridge1 contextbridge123
    """.split()
)


class AccountError(ValueError):
    """An account change that is refused; the message is shown to the person."""


def normalize_email(value: str) -> str:
    email = str(value).strip().lower()
    if len(email) > 254 or not _EMAIL.fullmatch(email) or ".." in email:
        raise AccountError("that is not a valid email address")
    return email


def check_new_password(password: str, email: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AccountError(f"the password must be at least {MIN_PASSWORD_LENGTH} characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AccountError(f"the password must be at most {MAX_PASSWORD_LENGTH} characters")
    plain = re.sub(r"[\W_]", "", password.lower())
    if plain in _COMMON or len(set(password.lower())) < 5 or password.strip().lower() == email:
        raise AccountError("that password is too easy to guess; choose another")


def _account(kind: str, email: str | None) -> dict[str, Any]:
    return {
        "id": "acct_" + secrets.token_hex(8), "kind": kind, "email": email, "email_verified": False,
        "google_sub": None, "password": None, "created_at": time.time(), "last_sign_in": None,
        "suspended_at": None, "notice": None, "epoch": 0,
    }


def new_admin_account() -> dict[str, Any]:
    return _account("admin", None)


# Compared against when no such account exists, so both cases take as long.
_NO_PASSWORD = hash_passphrase(secrets.token_urlsafe(24))


class Accounts:
    def __init__(self, store: OAuthStore) -> None:
        self.store = store

    # ------------------------------------------------------------- reading

    def all(self) -> list[dict[str, Any]]:
        return sorted(self.store.state.get("accounts", {}).values(), key=lambda a: (a["kind"], a["created_at"]))

    def get(self, account_id: str) -> dict[str, Any] | None:
        return self.store.state.get("accounts", {}).get(account_id)

    def user(self, account_id: str) -> dict[str, Any] | None:
        """The account if it is a user who may be signed in now. The admin never is, through this path."""
        found = self.get(account_id)
        return found if found and found["kind"] == "user" and found["suspended_at"] is None else None

    @staticmethod
    def _by(state: dict[str, Any], key: str, value: str) -> dict[str, Any] | None:
        return next((a for a in state["accounts"].values() if a["kind"] == "user" and a[key] == value), None)

    @staticmethod
    def _user(state: dict[str, Any], account_id: str) -> dict[str, Any]:
        found = state["accounts"].get(account_id)
        if found is None or found["kind"] != "user":
            raise AccountError("there is no such user account")
        return found

    def pending_invites(self) -> list[dict[str, Any]]:
        now = time.time()
        rows = [
            {"key": k, **v} for k, v in self.store.state.get("invites", {}).items()
            if v["purpose"] == "invite" and v["expires_at"] > now
        ]
        return sorted(rows, key=lambda r: r["expires_at"])

    # ------------------------------------------------------ links (admin)

    @staticmethod
    def _issue(state: dict[str, Any], record: dict[str, Any], same: Callable[[dict[str, Any]], bool]) -> str:
        now = time.time()
        invites = {k: v for k, v in state["invites"].items() if v["expires_at"] > now and not same(v)}
        if len(invites) >= MAX_INVITES:
            raise AccountError("too many links are waiting to be used; cancel some first")
        token = new_token()
        invites[token_hash(token)] = record
        state["invites"] = invites
        return token

    def invite(self, email: str) -> str:
        """A single-use link token for ``email``; it replaces any earlier invite for that address."""
        email = normalize_email(email)
        with self.store.update() as state:
            if self._by(state, "email", email):
                raise AccountError("an account with that email already exists")
            if sum(a["kind"] == "user" for a in state["accounts"].values()) >= MAX_ACCOUNTS:
                raise AccountError(f"this gateway already has {MAX_ACCOUNTS} user accounts")
            record = {"purpose": "invite", "email": email, "expires_at": time.time() + INVITE_SECONDS}
            return self._issue(state, record, lambda v: v["purpose"] == "invite" and v["email"] == email)

    def reset_link(self, account_id: str) -> str:
        """A single-use link token that sets a new password for an account that signs in with one.

        Whoever opens it can sign in as the user, so the account remembers each one and its pages show it."""
        with self.store.update() as state:
            found = self._user(state, account_id)
            if not found["password"]:
                raise AccountError("that account signs in with Google and has no password")
            record = {
                "purpose": "reset", "account": account_id, "email": found["email"],
                "expires_at": time.time() + RESET_SECONDS,
            }
            token = self._issue(state, record, lambda v: v["purpose"] == "reset" and v["account"] == account_id)
            found["resets"] = [{"made_at": time.time(), "used_at": None}, *found.get("resets", [])][:MAX_RESETS]
            return token

    def cancel_invite(self, key: str) -> bool:
        with self.store.update() as state:
            return state["invites"].pop(key, None) is not None

    def find_link(self, token: str, purpose: str) -> dict[str, Any] | None:
        found = self.store.state.get("invites", {}).get(token_hash(token))
        return found if found and found["purpose"] == purpose and found["expires_at"] > time.time() else None

    @staticmethod
    def _take(state: dict[str, Any], hashed: str, purpose: str) -> dict[str, Any]:
        found = state["invites"].get(hashed)
        if not found or found["purpose"] != purpose or found["expires_at"] <= time.time():
            raise AccountError("this link has expired or was already used; ask for a new one")
        del state["invites"][hashed]
        return found

    # ------------------------------------------------------------ creation

    def _create(self, hashed: str, retention_days: int, check: Callable[[str], None], **fields: Any) -> dict[str, Any]:
        with self.store.update() as state:
            email = self._take(state, hashed, "invite")["email"]
            check(email)
            if self._by(state, "email", email):
                raise AccountError("an account with that email already exists")
            if fields.get("google_sub") and self._by(state, "google_sub", fields["google_sub"]):
                raise AccountError("that Google account already has an account here")
            account = {**_account("user", email), **fields, "notice": self._notice(retention_days)}
            state["accounts"][account["id"]] = account
        return dict(account)

    def create_with_password(self, token: str, password_hash: str, *, retention_days: int) -> dict[str, Any]:
        """Use up an invite. The link does not prove the address, so the email stays unverified."""
        return self._create(token_hash(token), retention_days, lambda email: None, password=password_hash)

    def create_with_google(self, invite: str, email: str, sub: str, *, retention_days: int) -> dict[str, Any]:
        """Use up the invite (given by its hash) if ``email``, verified by Google, is the invited one."""

        def check(invited: str) -> None:
            if invited != email.strip().lower():
                raise AccountError("that Google account's email is not the one that was invited")

        return self._create(invite, retention_days, check, google_sub=sub, email_verified=True)

    # ------------------------------------------------------------- sign-in

    def password_hash_for(self, email: str) -> tuple[str | None, str]:
        """(account id or None, the hash to check). An unknown address gets one nothing matches."""
        found = next((a for a in self.all() if a["kind"] == "user" and a["email"] == email and a["password"]), None)
        return (found["id"], found["password"]) if found else (None, _NO_PASSWORD)

    def by_google(self, sub: str) -> dict[str, Any] | None:
        """Matched on Google's permanent id only: an email can change hands."""
        return next((a for a in self.all() if a["kind"] == "user" and a["google_sub"] == sub), None)

    def signed_in(self, account_id: str) -> None:
        with self.store.update() as state:
            self._user(state, account_id)["last_sign_in"] = time.time()

    # ------------------------------------------------------------- changes

    @staticmethod
    def _notice(retention_days: int) -> dict[str, Any]:
        return {"version": NOTICE_VERSION, "retention_days": retention_days, "accepted_at": time.time()}

    @staticmethod
    def notice_current(account: dict[str, Any], retention_days: int) -> bool:
        """Whether the account accepted today's notice, including at least today's retention."""
        notice = account.get("notice") or {}
        return notice.get("version") == NOTICE_VERSION and notice.get("retention_days", 0) >= retention_days

    def accept_notice(self, account_id: str, retention_days: int) -> None:
        with self.store.update() as state:
            self._user(state, account_id)["notice"] = self._notice(retention_days)

    def set_password(self, account_id: str, password_hash: str, *, expected: str) -> None:
        """Change a password and end the account's sessions, unless it changed since ``expected``."""
        with self.store.update() as state:
            found = self._user(state, account_id)
            if not found["password"] or found["password"] != expected:
                raise AccountError("the password was changed meanwhile")
            found["password"] = password_hash
            found["epoch"] += 1

    def reset_password(self, token: str, password_hash: str) -> str:
        with self.store.update() as state:
            link = self._take(state, token_hash(token), "reset")
            found = self._user(state, link["account"])
            found["password"] = password_hash
            found["epoch"] += 1
            if link.get("by") != "user":  # not the user adding a password to their Google account
                resets = found.setdefault("resets", [])
                if not resets or resets[0]["used_at"] is not None:  # a link from before they were remembered
                    resets.insert(0, {"made_at": None, "used_at": None})
                resets[0]["used_at"] = time.time()
            return found["id"]

    def link_google(self, account_id: str, email: str, sub: str, *, epoch: int) -> None:
        """Let a password account sign in with Google too. ``epoch`` is the account's when the user asked.

        Only the Google account of the same address: that also proves the address, and whoever holds another
        Google account cannot be attached by mistake.
        """
        with self.store.update() as state:
            found = self._user(state, account_id)
            if found["suspended_at"] is not None or found["epoch"] != epoch:
                raise AccountError("you were signed out meanwhile; sign in and try again")
            if email.strip().lower() != found["email"]:
                raise AccountError("that Google account has another email address than this account")
            other = self._by(state, "google_sub", sub)
            if found["google_sub"] or (other is not None and other["id"] != account_id):
                raise AccountError("that Google account or this one is already connected")
            found["google_sub"], found["email_verified"] = sub, True

    def password_link(self, account_id: str, sub: str, *, epoch: int) -> str:
        """A single-use link token to add a password to a Google account that just signed in with Google again."""
        with self.store.update() as state:
            found = self._user(state, account_id)
            if found["suspended_at"] is not None or found["epoch"] != epoch:
                raise AccountError("you were signed out meanwhile; sign in and try again")
            if found["google_sub"] != sub:
                raise AccountError("that is not the Google account you sign in with")
            record = {
                "purpose": "reset", "by": "user", "account": account_id, "email": found["email"],
                "expires_at": time.time() + RESET_SECONDS,
            }
            return self._issue(state, record, lambda v: v["purpose"] == "reset" and v["account"] == account_id)

    def drop_method(self, account_id: str, method: str, *, expected: str) -> None:
        """Remove ``google`` or ``password`` as a way to sign in, never the last one, and end the sessions.
        ``expected`` is the password hash that was just checked."""
        with self.store.update() as state:
            found = self._user(state, account_id)
            if not found["password"] or found["password"] != expected:
                raise AccountError("the password was changed meanwhile")
            if method not in ("google", "password") or not found["google_sub"]:
                raise AccountError("an account needs a way to sign in")
            found["google_sub" if method == "google" else "password"] = None
            found["epoch"] += 1
            # A reset link would bring the password back.
            state["invites"] = {k: v for k, v in state["invites"].items() if v.get("account") != account_id}

    def end_sessions(self, account_id: str) -> None:
        with self.store.update() as state:
            self._user(state, account_id)["epoch"] += 1

    def set_suspended(self, account_id: str, suspended: bool) -> None:
        with self.store.update() as state:
            found = self._user(state, account_id)
            found["suspended_at"] = time.time() if suspended else None
            found["epoch"] += 1
            if suspended:
                end_admin_sessions(state, account_id, by="suspended")


class Attempts:
    """Sign-in failures per key (an email, an address), apart from the admin's lockout.

    An attempt counts when it starts and is taken back if it succeeds, so attempts running at once
    cannot exceed the limit. Kept in memory: a restart forgets them.
    """

    def __init__(self, limit: int = ATTEMPTS, window: float = ATTEMPT_WINDOW_SECONDS) -> None:
        self.limit, self.window = limit, window
        self._at: OrderedDict[str, list[float]] = OrderedDict()

    def _recent(self, key: str) -> list[float]:
        now = time.monotonic()
        return [t for t in self._at.get(key, []) if now - t < self.window]

    def begin(self, *keys: str) -> bool:
        """Count an attempt against every key, or return False, counting nothing, if any is at its limit."""
        recent = {key: self._recent(key) for key in keys}
        if any(len(times) >= self.limit for times in recent.values()):
            return False
        for key, times in recent.items():
            self._at[key] = [*times, time.monotonic()]
            self._at.move_to_end(key)
        while len(self._at) > MAX_ATTEMPT_KEYS:
            self._at.popitem(last=False)
        return True

    def succeeded(self, *keys: str) -> None:
        for key in keys:
            if times := self._recent(key)[:-1]:
                self._at[key] = times
            else:
                self._at.pop(key, None)


class UserSessions:
    """Signed-in users, in memory: 15 idle minutes, 12 hours at most, a few per account.

    Apart from the admin's dashboard sessions: a different cookie, a different table and separate limits.
    """

    def __init__(self, accounts: Accounts) -> None:
        self.accounts = accounts
        self._sessions: dict[str, dict[str, Any]] = {}

    def start(self, account: dict[str, Any]) -> str:
        now = time.time()
        mine = [k for k, s in self._sessions.items() if s["account"] == account["id"]]
        mine.sort(key=lambda k: self._sessions[k]["seen"])
        for key in mine[: max(0, len(mine) - MAX_SESSIONS_PER_ACCOUNT + 1)]:
            del self._sessions[key]
        session_id = secrets.token_urlsafe(32)
        self._sessions[session_id] = {
            "account": account["id"], "epoch": account["epoch"], "csrf": secrets.token_urlsafe(24),
            "started": now, "seen": now,
        }
        return session_id

    def find(self, session_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """(session, account) if both are still good. Checked against the account on every request."""
        now = time.time()
        self._sessions = {
            k: s for k, s in self._sessions.items()
            if now - s["seen"] < IDLE_SECONDS and now - s["started"] < SESSION_SECONDS
        }
        session = self._sessions.get(session_id)
        if session is None:
            return None
        account = self.accounts.user(session["account"])
        if account is None or account["epoch"] != session["epoch"]:
            del self._sessions[session_id]
            return None
        session["seen"] = now
        return session, account

    def end(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)

