"""**Open as admin**: the records of the site admin's sessions on users' devices.

Being site admin reaches no user's device. To help with one, the admin opens a session: with the passphrase and
a fresh authenticator code, for named devices of one account, with a reason, for at most four hours. The user
sees it on their dashboard and can end it, and can ask to approve each one first. No assistant can use it.

The records are kept in the OAuth state file, under its lock, so they outlive a restart and the user can look
back at them. A session is live while it is open, unexpired and not ended, and its account is active; its pages
(``admin_access.py``) and every single call they make ask again (:meth:`AdminSessions.live`).
"""

from __future__ import annotations

import secrets
import time
from typing import Any

from .dashboard_view import esc
from .store import OAuthStateError, OAuthStore, new_token, token_hash

MINUTES = (15, 30, 60, 120, 240)
DEFAULT_MINUTES = 30
WAIT_SECONDS = 24 * 3600  # how long a request waits for the user's approval
MAX_REASON = 200
MAX_KEPT = 30  # records kept per account, the oldest dropped first


class AdminAccessError(OAuthStateError):
    """An admin session that cannot be opened or changed; the message is shown."""


def clean_reason(value: Any) -> str:
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in str(value or "")).split())
    if not text:
        raise AdminAccessError("give a reason; the user sees it")
    return text[:MAX_REASON]


def state_of(record: dict[str, Any], now: float | None = None) -> str:
    """``waiting`` (for the user), ``open``, or ``over``."""
    now = time.time() if now is None else now
    if record["ended_at"] is not None:
        return "over"
    if record["opened_at"] is None:
        return "waiting" if now < record["requested_at"] + WAIT_SECONDS else "over"
    return "open" if now < record["expires_at"] else "over"


class AdminSessions:
    def __init__(self, store: OAuthStore) -> None:
        self.store = store

    # ------------------------------------------------------------- reading

    def of(self, account: str) -> list[dict[str, Any]]:
        """``account``'s sessions, newest first."""
        found = [{"id": k, **v} for k, v in self.store.state.get("admin_sessions", {}).items() if v["account"] == account]
        return sorted(found, key=lambda r: r["requested_at"], reverse=True)

    def find(self, secret: str) -> dict[str, Any] | None:
        """The session this browser's cookie names, whatever its state."""
        if not secret:
            return None
        hashed = token_hash(secret)
        return next(
            ({"id": k, **v} for k, v in self.store.state.get("admin_sessions", {}).items()
             if secrets.compare_digest(v["secret"], hashed)), None,
        )

    def live(self, session_id: str) -> dict[str, Any] | None:
        """The session, if it may be used at this moment."""
        state = self.store.state
        record = state.get("admin_sessions", {}).get(session_id)
        if record is None or state_of(record) != "open" or not self.store.account_active(state, record["account"]):
            return None
        return {"id": session_id, **record}

    # ------------------------------------------------------------- changes

    def request(
        self, account: str, devices: dict[str, str], *, reason: str, minutes: int, write: bool,
    ) -> tuple[dict[str, Any], str]:
        """Open a session on ``devices`` (``{id: name}``), or ask first if the user wants that. The caller has
        checked the admin's passphrase and code. Returns (the session, its browser's secret)."""
        reason = clean_reason(reason)
        if not devices:
            raise AdminAccessError("choose at least one device")
        if minutes not in MINUTES:
            raise AdminAccessError("choose how long the session may last")
        secret, session_id, now = new_token(), "adm_" + secrets.token_hex(8), time.time()
        with self.store.update() as state:
            user = state.get("accounts", {}).get(account)
            if not user or user["kind"] != "user" or not self.store.account_active(state, account):
                raise AdminAccessError("there is no such active user account")
            wait = bool(user.get("admin_approval"))
            record = {
                "account": account, "devices": dict(devices), "reason": reason, "minutes": minutes, "write": bool(write),
                "secret": token_hash(secret), "requested_at": now, "opened_at": None if wait else now,
                "expires_at": None if wait else now + minutes * 60, "approval": wait, "ended_at": None, "ended_by": None,
            }
            sessions = state.setdefault("admin_sessions", {})
            sessions[session_id] = record
            mine = sorted((k for k, v in sessions.items() if v["account"] == account), key=lambda k: sessions[k]["requested_at"])
            for old in [k for k in mine if state_of(sessions[k]) == "over"][: max(0, len(mine) - MAX_KEPT)]:
                del sessions[old]
        return {"id": session_id, **record}, secret

    def approve(self, session_id: str, account: str) -> dict[str, Any]:
        """The user lets a waiting session begin; its time starts now."""
        with self.store.update() as state:
            record = self._own(state, session_id, account)
            if state_of(record) != "waiting":
                raise AdminAccessError("that request is no longer waiting")
            record["opened_at"] = now = time.time()
            record["expires_at"] = now + record["minutes"] * 60
        return {"id": session_id, **record}

    def end(self, session_id: str, *, by: str, account: str | None = None) -> dict[str, Any]:
        """End or withdraw a session. ``account`` limits it to that user's; None is the admin."""
        with self.store.update() as state:
            record = self._own(state, session_id, account)
            if state_of(record) == "over":
                raise AdminAccessError("that session is already over")
            record["ended_at"], record["ended_by"] = time.time(), by
        return {"id": session_id, **record}

    @staticmethod
    def _own(state: dict[str, Any], session_id: str, account: str | None) -> dict[str, Any]:
        record = state.get("admin_sessions", {}).get(session_id)
        if record is None or (account is not None and record["account"] != account):
            raise AdminAccessError("there is no such session")
        return record

    def set_approval(self, account: str, needed: bool) -> None:
        with self.store.update() as state:
            user = state.get("accounts", {}).get(account)
            if not user or user["kind"] != "user":
                raise AdminAccessError("there is no such user account")
            user["admin_approval"] = bool(needed)


def end_all(state: dict[str, Any], account: str, *, by: str) -> None:
    """End every session on ``account``'s devices, inside a store update (it is being suspended)."""
    for record in state.get("admin_sessions", {}).values():
        if record["account"] == account and state_of(record) != "over":
            record["ended_at"], record["ended_by"] = time.time(), by


def describe(record: dict[str, Any]) -> str:
    """'raven, tablet (view only): the reason' as HTML text."""
    names = ", ".join(sorted(record["devices"].values()))
    return f"{esc(names)} ({'view and change files' if record['write'] else 'view files only'}): {esc(record['reason'])}"
