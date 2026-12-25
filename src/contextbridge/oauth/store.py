"""Persistent OAuth state: owner credentials, clients, authorization codes, and grants.

One JSON file (mode 0600), read-modify-written under an exclusive lock so the
gateway and the admin CLI can both change it; the gateway reloads it when it
changes, so a revocation from the CLI applies to the next request. Writes go
through a fixed ``<name>.tmp`` file (safe under the lock) so the gateway can
hide all three paths -- state, ``.lock``, ``.tmp`` -- from the file tools.

The owner passphrase is an scrypt hash, and authorization codes, access tokens,
and refresh tokens are SHA-256 hashes. The TOTP secret and any client secrets
issued at registration are kept as issued (verifying them needs the original);
a client secret alone grants nothing without a code or refresh token.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..computer.scopes import SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST
from ..ownership import ADMIN, Devices
from . import totp

try:
    import fcntl
except ImportError:  # the gateway runs on Linux
    fcntl = None  # type: ignore[assignment]

# 2 adds accounts and invites (oauth/accounts.py); 3 gives every grant its account, and names devices in grants
# by their permanent ids instead of their names. See oauth/migrate.py.
STATE_VERSION = 3
READABLE_VERSIONS = (1, 2, STATE_VERSION)
LOCKOUT_FAILURES = 5
LOCKOUT_WINDOW_SECONDS = 15 * 60
LOCKOUT_SECONDS = 15 * 60
MIN_PASSPHRASE_LENGTH = 12
UNUSED_CLIENT_SECONDS = 24 * 3600
MAX_LOCKOUT_ADDRESSES = 1000
MAX_CLIENTS = 50  # the admin's, and those nobody has approved yet
MAX_USER_CLIENTS = 10  # each user account's own, apart from those, so no account can use up another's
MAX_HISTORY = 50  # change-history entries kept per grant
MAX_ENDED_GRANTS = 5  # ended-grant records kept per client, for the dashboard only
ENDED_HISTORY = 10  # history entries kept in each ended-grant record
MAX_EVICTED = 20  # records kept of approved clients evicted to make room
# What an eviction record keeps of a client's registration: descriptive metadata, never client_secret.
EVICTED_METADATA = ("redirect_uris", "software_id", "software_version", "client_uri")
_SCRYPT = {"n": 2**14, "r": 8, "p": 1}


class OAuthStateError(ValueError):
    """Raised when the OAuth state is missing, unreadable, or misused."""


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def scope_name(scope: str) -> str:
    """A permission in words, matching the dashboard's columns. Scopes that share a verb stay distinct:
    ``desktop:observe`` is "desktop" and ``browser:observe`` is "browser view"."""
    known = {"desktop:observe": "desktop", "media:discover": "media", "browser:observe": "browser view"}
    return known.get(scope) or scope.removeprefix("computer:").replace(":", " ")


def _describe_access(device_scopes: dict[str, list[str]]) -> str:
    """'read, write on friday; read on hermes' -- permissions as ``scope_name`` words them."""
    groups: dict[tuple[str, ...], list[str]] = {}
    for device, scopes in sorted(device_scopes.items()):
        groups.setdefault(tuple(scope_name(s) for s in scopes), []).append(device)
    return "; ".join(f"{', '.join(k) or 'nothing'} on {', '.join(v)}" for k, v in groups.items()) or "no devices"


def assistant_key(client: dict[str, Any]) -> tuple[str, tuple[str, ...]]:
    """Which assistant a registered client is: its name and the hosts it is sent back to.

    ChatGPT and Claude register a new client each time a connector is added again, so the client id
    alone does not identify the assistant; its name and redirect hosts do.
    """
    hosts = sorted({urlsplit(u).netloc.lower() for u in client.get("redirect_uris", []) if "://" in str(u)})
    return (str(client.get("client_name") or "").strip().lower(), tuple(hosts))


def grant_account(record: dict[str, Any]) -> str:
    """Whose grant, authorization code or client ``record`` is. One from before accounts is the admin's."""
    return str(record.get("account") or ADMIN)


MAX_LABEL = 60
MAX_PROFILES = 200  # display names kept for gateway profiles


def clean_label(label: Any) -> str:
    """An owner-chosen connection name: one line, at most MAX_LABEL characters."""
    return " ".join(str(label or "").split())[:MAX_LABEL]


def grant_label(grant: dict[str, Any], client: dict[str, Any] | None) -> str:
    """What the owner calls this connection: its label, else the client's name."""
    return clean_label(grant.get("label")) or clean_label((client or {}).get("client_name")) or "Unnamed client"


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_passphrase(passphrase: str) -> str:
    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        raise OAuthStateError(f"the passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, dklen=32, **_SCRYPT)
    params = f"{_SCRYPT['n']}${_SCRYPT['r']}${_SCRYPT['p']}"
    return f"scrypt${params}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def check_passphrase(passphrase: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        actual = hashlib.scrypt(
            passphrase.encode("utf-8"), salt=base64.b64decode(salt), dklen=32, n=int(n), r=int(r), p=int(p)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, base64.b64decode(digest))


_ACCESS_SCOPES = frozenset({SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST})


class GrantWatcher:
    """Reports grants that ended since the last :meth:`poll`, including through another process's change to
    the state file (``contextbridge-admin``)."""

    def __init__(self, store: OAuthStore, on_revoked: Callable[[list[tuple[str, str, int]]], None]) -> None:
        self._store = store
        self._on_revoked = on_revoked
        self._stamp: tuple[int, int, int] | None = None
        self._active: set[tuple[str, str, int]] = set()
        with contextlib.suppress(OAuthStateError, OSError):
            self._stamp = store._file_stamp()
            self._active = store.active_grant_owners()

    def poll(self) -> None:
        stamp = self._store._file_stamp()
        if stamp == self._stamp:
            return
        current = self._store.active_grant_owners()
        # Only now: a read that failed is tried again on the next poll.
        self._stamp = stamp
        ended = sorted(self._active - current)
        self._active = current
        if ended:
            self._on_revoked(ended)


class OAuthStore:
    """The OAuth state file.

    On disk a grant, and an authorization code before it, names devices by permanent id. Callers use names:
    what they pass in is resolved among the grant's account's devices as it is stored, and :meth:`view` and
    :meth:`clients` resolve ids back as they are now, leaving out any device the account no longer has. That
    needs ``devices``, the registry's names; without it (a tool that only revokes grants, say) ids stay ids.
    """

    def __init__(self, path: str | Path, devices: Devices | None = None) -> None:
        self.path = Path(path)
        self.devices = devices
        self._state: dict[str, Any] | None = None
        self._stamp: tuple[int, int, int] | None = None
        self._revoke_listeners: list[Callable[[list[tuple[str, str, int]]], None]] = []

    @staticmethod
    def grant_revision(grant: dict[str, Any]) -> int:
        """Monotonic grant revision (0 for legacy grants without one); incremented when browser or desktop access is narrowed."""
        raw = grant.get("revision", 0)
        return raw if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0 else 0

    def add_revoke_listener(self, listener: Callable[[list[tuple[str, str, int]]], None]) -> None:
        """Called with ``[(client_id, grant_id, revision), ...]`` after grants are revoked or narrowed."""
        self._revoke_listeners.append(listener)

    def _notify_revoked(self, triples: list[tuple[str, str, int]]) -> None:
        if not triples:
            return
        for listener in list(self._revoke_listeners):
            with contextlib.suppress(Exception):
                listener(triples)

    def active_grant_owners(self) -> set[tuple[str, str, int]]:
        """All ``(client_id, grant_id, revision)`` triples currently holding an active, unrevoked grant."""
        now = time.time()
        return {
            (str(g["client_id"]), str(gid), self.grant_revision(g))
            for gid, g in self.state["grants"].items()
            if g.get("revoked_at") is None and g.get("refresh_expires_at", 0) > now
        }

    # -------------------------------------------------------------- storage

    @staticmethod
    def _empty() -> dict[str, Any]:
        return {
            "version": STATE_VERSION,
            "owner": None,
            "lockout": {"failures": [], "locked_until": 0},
            "clients": {},
            "codes": {},
            "grants": {},
            "accounts": {},
            "invites": {},
        }

    def _file_stamp(self) -> tuple[int, int, int] | None:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return self._empty()
        try:
            state = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise OAuthStateError(f"cannot read OAuth state {self.path}: {exc}") from None
        if not isinstance(state, dict) or state.get("version") not in READABLE_VERSIONS:
            # An older file keeps its version until the gateway upgrades it at startup, so the admin CLI can
            # still work on it beside a gateway that has not been restarted yet.
            raise OAuthStateError(f"{self.path} is not a version {STATE_VERSION} OAuth state file")
        return state

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(self.path.name + ".lock")

    @property
    def temp_path(self) -> Path:
        return self.path.with_name(self.path.name + ".tmp")

    def _write(self, state: dict[str, Any]) -> None:
        tmp = self.temp_path
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=1, sort_keys=True)
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        self._state = state
        self._stamp = self._file_stamp()

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """Hold the file's lock, shared with other processes, without reading or writing it."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.lock_path, "a") as lock:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    @contextlib.contextmanager
    def update(self) -> Iterator[dict[str, Any]]:
        """Read-modify-write under an exclusive lock shared with other processes."""
        with self.locked():
            state = self._read()
            self._prune(state)
            yield state
            self._write(state)

    def refresh(self) -> None:
        stamp = self._file_stamp()
        if self._state is None or stamp != self._stamp:
            self._state = self._read()
            self._stamp = stamp

    @property
    def state(self) -> dict[str, Any]:
        self.refresh()
        assert self._state is not None
        return self._state

    @staticmethod
    def _prune(state: dict[str, Any]) -> None:
        now = time.time()
        state["codes"] = {k: v for k, v in state["codes"].items() if v["expires_at"] > now}
        for grant in state["grants"].values():
            grant["access"] = {k: exp for k, exp in grant["access"].items() if exp > now}
            if "access_scopes" in grant:
                grant["access_scopes"] = {k: v for k, v in grant["access_scopes"].items() if k in grant["access"]}
        ended = {
            gid: g for gid, g in state["grants"].items() if g["revoked_at"] is not None or g["refresh_expires_at"] <= now
        }
        for gid, grant in ended.items():
            OAuthStore._keep_ended(state["clients"].get(grant["client_id"]), gid, grant, now)
        state["grants"] = {gid: g for gid, g in state["grants"].items() if gid not in ended}
        # Per-address lockouts: forget an address once its lock and its counted failures have lapsed.
        lockouts = {
            address: lock
            for address, lock in state.get("lockouts", {}).items()
            if lock.get("locked_until", 0) > now
            or any(now - t < LOCKOUT_WINDOW_SECONDS for t in lock.get("failures", []))
        }
        if lockouts or "lockouts" in state:
            state["lockouts"] = lockouts
        authorized = {g["client_id"] for g in state["grants"].values()}
        state["clients"] = {
            cid: c
            for cid, c in state["clients"].items()
            if cid in authorized or c.get("authorized") or now - c["registered_at"] < UNUSED_CLIENT_SECONDS
        }

    @staticmethod
    def _keep_ended(client: dict[str, Any] | None, grant_id: str, grant: dict[str, Any], now: float) -> None:
        """Remember a grant that is being dropped, on its client, so the dashboard can still show it.

        Informational only: nothing on the authorization path reads these records, and they hold no
        token or token hash -- just when, why, by whom, devices, scopes and recent history.
        """
        if client is None:
            return
        if grant.get("superseded_by") or grant.get("replaced"):  # "replaced": a reconnect replaced it (PR #91)
            reason = "superseded"
        elif grant["revoked_at"] is not None:
            reason = "revoked"
        else:
            reason = "expired"
        ended_at = grant["revoked_at"] if grant["revoked_at"] is not None else grant["refresh_expires_at"]
        history = [dict(h) for h in grant.get("history", [])[:ENDED_HISTORY]]
        if reason != "expired":
            text = "Replaced by a re-authorization" if reason == "superseded" else "Revoked"
            history.insert(0, {"at": ended_at, "by": grant.get("revoked_by") or "", "text": text})
        record = {
            "grant_id": grant_id,
            "created_at": grant.get("created_at"),
            "ended_at": ended_at,
            "reason": reason,
            "by": grant.get("revoked_by"),
            "superseded_by": grant.get("superseded_by"),
            "scopes": list(grant.get("scopes", [])),
            "devices": list(grant.get("devices", [])),
            "device_scopes": OAuthStore.device_scopes(grant),
            "history": history[:ENDED_HISTORY],
        }
        kept = [r for r in client.get("ended_grants", []) if r.get("grant_id") != grant_id]
        client["ended_grants"] = sorted(kept + [record], key=lambda r: r.get("ended_at") or 0, reverse=True)[
            :MAX_ENDED_GRANTS
        ]

    # -------------------------------------------------------------- devices

    def _ids(self, device_scopes: dict[str, list[str]], account: str) -> dict[str, list[str]]:
        """``{name: scopes}`` as ``{device id: scopes}``; a name that is not ``account``'s device is left out."""
        if self.devices is None:
            return {d: list(s) for d, s in device_scopes.items()}
        ids = self.devices.ids(device_scopes, account)
        return {ids[d]: list(s) for d, s in device_scopes.items() if d in ids}

    def _names(self, device_scopes: dict[str, list[str]], account: str) -> dict[str, list[str]]:
        """``{device id: scopes}`` as ``{name: scopes}``; a device ``account`` no longer has is left out."""
        if self.devices is None:
            return {d: list(s) for d, s in device_scopes.items()}
        names = self.devices.names(device_scopes, account)
        return {names[d]: list(s) for d, s in device_scopes.items() if d in names}

    def label(self, device_id: str) -> str:
        """What to call a device in a log or a record of the past."""
        return self.devices.label(device_id) if self.devices is not None else device_id

    def view(self, grant: dict[str, Any]) -> dict[str, Any]:
        """A copy of a stored grant with its devices under their current names. Access is decided from this."""
        account = grant_account(grant)
        per_device = self._names(self.device_scopes(grant), account)
        shown = {**grant, "account": account, "devices": list(per_device), "device_scopes": per_device}
        if isinstance(grant.get("reauth_wanted"), dict):
            shown["reauth_wanted"] = self._names(grant["reauth_wanted"], account)
        return shown

    def _ended_view(self, client: dict[str, Any]) -> dict[str, Any]:
        """``client`` with the devices of its ended grants under a readable name; a record of the past only."""
        ended = client.get("ended_grants")
        if not ended:
            return dict(client)
        return {**client, "ended_grants": [
            {**r, "devices": [self.label(d) for d in r.get("devices", [])],
             "device_scopes": {self.label(d): list(s) for d, s in (r.get("device_scopes") or {}).items()}}
            for r in ended
        ]}

    @staticmethod
    def account_active(state: dict[str, Any], account: str) -> bool:
        """Whether ``account`` may use its grants: the admin always, a user while it exists and is not suspended."""
        if account == ADMIN:
            return True
        user = state.get("accounts", {}).get(account)
        return user is not None and not user.get("suspended_at")

    # ---------------------------------------------------------------- owner

    def owner_initialized(self) -> bool:
        owner = self.state.get("owner")
        return bool(owner and owner.get("passphrase") and owner.get("totp_secret"))

    def change_passphrase(self, passphrase: str) -> None:
        """Replace the owner passphrase, keeping the authenticator. Verify the old one first."""
        hashed = hash_passphrase(passphrase)
        with self.update() as state:
            owner = state.get("owner")
            if not owner:
                raise OAuthStateError("no owner credentials exist")
            owner["passphrase"] = hashed

    def set_owner(self, passphrase: str, totp_secret: str) -> None:
        hashed = hash_passphrase(passphrase)
        with self.update() as state:
            state["owner"] = {"passphrase": hashed, "totp_secret": totp_secret, "totp_last_counter": 0}
            state["lockout"] = {"failures": [], "locked_until": 0}
            state.pop("lockouts", None)
            if state["version"] >= 2 and not any(
                a["kind"] == "admin" for a in state["accounts"].values()
            ):
                from .accounts import new_admin_account

                admin = new_admin_account()
                state["accounts"][admin["id"]] = admin

    @staticmethod
    def _lockout(state: dict[str, Any], client: str | None) -> dict[str, Any]:
        """The lockout record failures count against: ``client``'s own, or the shared one for None."""
        if client is None:
            return state["lockout"]
        lockouts = state.setdefault("lockouts", {})
        if client not in lockouts:
            while len(lockouts) >= MAX_LOCKOUT_ADDRESSES:  # bounded: the longest-tracked address goes first
                del lockouts[next(iter(lockouts))]
            lockouts[client] = {"failures": [], "locked_until": 0}
        return lockouts[client]

    def locked_until(self, client: str | None = None) -> float:
        state = self.state
        lockout = state["lockout"] if client is None else state.get("lockouts", {}).get(client, {})
        until = float(lockout.get("locked_until", 0))
        return until if until > time.time() else 0.0

    def unlock(self) -> None:
        with self.update() as state:
            state["lockout"] = {"failures": [], "locked_until": 0}
            state.pop("lockouts", None)

    def verify_owner(self, passphrase: str, code: str, *, client: str | None = None) -> str | None:
        """Check the passphrase and TOTP code. Returns None on success, else the reason it failed.

        Failures count toward a lockout; a TOTP code is accepted only once. ``client`` is the
        caller's address when a proxy reports one: failures then lock out that address alone,
        so a stranger cannot lock the owner out. With None, one lockout covers every caller.
        """
        with self.update() as state:
            now = time.time()
            lockout = self._lockout(state, client)
            if lockout.get("locked_until", 0) > now:
                return "locked"
            owner = state.get("owner") or {}
            ok_pass = check_passphrase(passphrase or "", owner.get("passphrase", ""))
            counter = totp.verify(owner.get("totp_secret", ""), code, last_counter=owner.get("totp_last_counter", 0))
            if ok_pass and counter is not None:
                owner["totp_last_counter"] = counter
                lockout["failures"] = []
                return None
            failures = [t for t in lockout.get("failures", []) if now - t < LOCKOUT_WINDOW_SECONDS] + [now]
            lockout["failures"] = failures
            if len(failures) >= LOCKOUT_FAILURES:
                lockout["locked_until"] = now + LOCKOUT_SECONDS
                lockout["failures"] = []
                return "locked"
            return "bad_credentials"

    def verify_owner_code(self, code: str, *, client: str | None = None) -> str | None:
        """Check a fresh authenticator code alone, for an owner already signed in who asks for more.

        The same single use and the same lockout as :meth:`verify_owner`. Returns None on success, else the reason."""
        with self.update() as state:
            now = time.time()
            lockout = self._lockout(state, client)
            if lockout.get("locked_until", 0) > now:
                return "locked"
            owner = state.get("owner") or {}
            counter = totp.verify(owner.get("totp_secret", ""), code, last_counter=owner.get("totp_last_counter", 0))
            if counter is not None:
                owner["totp_last_counter"] = counter
                lockout["failures"] = []
                return None
            failures = [t for t in lockout.get("failures", []) if now - t < LOCKOUT_WINDOW_SECONDS] + [now]
            lockout["failures"] = failures
            if len(failures) >= LOCKOUT_FAILURES:
                lockout["locked_until"] = now + LOCKOUT_SECONDS
                lockout["failures"] = []
                return "locked"
            return "bad_code"

    # -------------------------------------------------------------- clients

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        return self.state["clients"].get(client_id)

    def save_client(self, client: dict[str, Any], *, protect: Iterable[str] = ()) -> list[dict[str, Any]]:
        """Store a newly registered client, making room when the table is full (see :meth:`_make_room`).

        ``protect`` names the clients with a consent request in progress (see :meth:`eviction_reason`).
        Returns the clients evicted to make room (``evicted_at``, ``reason`` added), for the audit log.
        """
        with self.update() as state:
            evicted = self._make_room(state, client["client_id"], protect=protect)
            state["clients"][client["client_id"]] = {**client, "registered_at": time.time(), "authorized": False}
        return evicted

    @staticmethod
    def eviction_reason(
        state: dict[str, Any], client: dict[str, Any], now: float, *, protect: Iterable[str] = ()
    ) -> str | None:
        """The one eviction policy: why ``client`` may give up its slot, or None if it may not.

        Every path that makes room (a registration, an approval that puts a pushed-out client back) asks
        this, with the same ``protect`` set, inside the state lock. It reads stored facts only: names,
        claimed metadata and gateway grouping play no part.

        Never evicted, approved or not:
        * a client holding a usable grant (not revoked, refresh token not expired);
        * a client with an issued, unexchanged authorization code. Codes exist only after the owner
          approved with passphrase and authenticator code, so a stranger cannot create one.

        Never evicted if the owner approved it before: a client with a consent request in progress
        (``protect``). A never-approved client is *not* protected by an open consent request: opening one
        needs no credentials, so that protection would let anyone hold every slot (review finding CB-01).
        If such a client is pushed out, the owner's approval puts it back.
        """
        cid = client.get("client_id")
        for grant in state["grants"].values():
            if grant["client_id"] == cid and grant["revoked_at"] is None and grant["refresh_expires_at"] > now:
                return None
        if any(code.get("client_id") == cid and code.get("expires_at", 0) > now for code in state["codes"].values()):
            return None
        if not client.get("authorized"):
            return "never_approved"
        if cid in set(protect):
            return None
        ended = client.get("ended_grants") or []
        if ended and ended[0].get("reason") == "superseded":
            return "superseded"
        return "all_grants_ended"

    @classmethod
    def _make_room(
        cls, state: dict[str, Any], client_id: str, *, protect: Iterable[str] = (), account: str = ADMIN
    ) -> list[dict[str, Any]]:
        """Free one slot for ``client_id`` if ``account``'s share is full, else raise. Returns what was evicted.

        Only that share's clients count and may be evicted: a user account's own, or for the admin every client
        no user account has.

        Candidates are the clients :meth:`eviction_reason` allows, in this order and oldest registration first
        within each: (1) never approved; (2) approved, whose newest ended grant was superseded (re-authorized
        or replaced); (3) any other approved client with nothing usable. The order only ranks eligible
        clients; it grants nothing. Runs under the store lock, so a concurrent approval, code exchange,
        refresh or revocation is seen as it is now.
        """
        clients = {cid: c for cid, c in state["clients"].items() if grant_account(c) == account}
        limit = MAX_CLIENTS if account == ADMIN else MAX_USER_CLIENTS
        if client_id in clients or len(clients) < limit:
            return []
        now = time.time()
        protected = frozenset(protect)
        order = {"never_approved": 0, "superseded": 1, "all_grants_ended": 2}
        candidates = []
        for cid, client in clients.items():
            reason = cls.eviction_reason(state, client, now, protect=protected)
            if reason is not None:
                candidates.append((order[reason], client.get("registered_at", 0), cid, reason))
        if not candidates:
            raise OAuthStateError(f"too many registered clients (limit {limit}); revoke some first")
        _, _, cid, reason = min(candidates)
        client = state["clients"].pop(cid)
        evicted = {
            "client_id": cid, "client_name": client.get("client_name"), "reason": reason, "evicted_at": now,
            "registered_at": client.get("registered_at"), "authorized": bool(client.get("authorized")),
            "account": grant_account(client),
            # Registration metadata for the dashboard's record, never a secret.
            **{k: client[k] for k in EVICTED_METADATA if k in client},
            "ended_grants": list(client.get("ended_grants") or []),
        }
        if reason != "never_approved":  # never-approved clients never held access: nothing to remember
            kept = state.setdefault("evicted_clients", [])
            kept.insert(0, evicted)
            for old in [e for e in kept if grant_account(e) == account][MAX_EVICTED:]:
                kept.remove(old)
        return [evicted]

    def clients(self, account: str | None = None) -> list[dict[str, Any]]:
        """The clients ``account`` approved, or every client for None. The admin's include those nobody has."""
        return self._clients_view(self.state, account)

    def _clients_view(self, state: dict[str, Any], account: str | None = None) -> list[dict[str, Any]]:
        """Each client with its grants (see :meth:`view`), as :meth:`clients` returns them."""
        grants = state["grants"]
        rows = []
        for client in state["clients"].values():
            if account is not None and grant_account(client) != account:
                continue
            mine = [{"grant_id": gid, **self.view(g)} for gid, g in grants.items() if g["client_id"] == client["client_id"]]
            rows.append({**self._ended_view(client), "grants": mine})
        return rows

    def revoke_selected(
        self, select: Callable[[list[dict[str, Any]]], list[str] | None], *, by: str | None = None,
        account: str | None = None,
    ) -> list[tuple[str, str]]:
        """Revoke a set of grants in one transaction, or none.

        ``select`` sees the clients (as :meth:`clients` returns them) inside the state lock and returns the
        grant ids to revoke, or None to refuse, for example because the set is no longer the one the owner
        confirmed. Nothing can change between that decision and the revocations. Returns (grant id, client id)
        for each grant revoked; raises :class:`OAuthStateError` if ``select`` refused.
        """
        with self.update() as state:
            chosen = select(self._clients_view(state, account))
            if chosen is None:
                raise OAuthStateError("changed since it was confirmed")
            now = time.time()
            revoked = []
            revoked_triples: list[tuple[str, str, int]] = []
            for grant_id in chosen:
                grant = state["grants"].get(grant_id)
                if grant is None or grant["revoked_at"] is not None:
                    raise OAuthStateError("changed since it was confirmed")
                grant["revoked_at"] = now
                if by:
                    grant["revoked_by"] = by
                revoked.append((grant_id, grant["client_id"]))
                revoked_triples.append((str(grant["client_id"]), str(grant_id), self.grant_revision(grant)))
        self._notify_revoked(revoked_triples)
        return revoked

    # ---------------------------------------------------------------- codes

    def save_code(
        self, code: str, record: dict[str, Any], *, client: dict[str, Any] | None = None, protect: Iterable[str] = (),
    ) -> list[dict[str, Any]]:
        """Store an authorization code the owner just approved, and mark its client approved.

        ``client`` is the client as it was registered. Anyone can register clients, and a full
        table drops its oldest never-approved one, so the client being approved may be gone by
        now; the owner's approval puts it back, at the expense of another client :meth:`_make_room`
        may evict under the same rule as registration (``protect``: clients with a consent request in
        progress). Returns the clients evicted for it.

        The first account to approve a client keeps it (``record["account"]``, the admin by default): another
        account's approval is refused, so that it can never replace the first one's grants.
        """
        evicted: list[dict[str, Any]] = []
        account = grant_account(record)
        per_device = self._ids(
            {d: record.get("device_scopes", {}).get(d, record.get("scopes", [])) for d in record.get("devices", [])},
            account,
        )
        record = {**record, "account": account, "devices": list(per_device), "device_scopes": per_device}
        with self.update() as state:
            stored = state["clients"].get(record["client_id"])
            if stored is not None and stored.get("account", account) != account:
                raise OAuthStateError("this client belongs to another account; connect it again to register a new one")
            if stored is None and client and client.get("client_id") == record["client_id"]:
                evicted = self._make_room(state, record["client_id"], protect=protect, account=account)
                stored = state["clients"][record["client_id"]] = {**client, "registered_at": time.time()}
            elif stored is not None and "account" not in stored:  # it moves to this account's share
                evicted = self._make_room(state, record["client_id"], protect=protect, account=account)
            state["codes"][token_hash(code)] = record
            if stored is not None:
                stored["authorized"] = True
                stored["account"] = account
        return evicted

    def evicted_clients(self, account: str | None = None) -> list[dict[str, Any]]:
        """Approved clients evicted to make room, newest first: what they were and how their grants ended."""
        return [self._ended_view(c) for c in self.state.get("evicted_clients", [])
                if account is None or grant_account(c) == account]

    def get_code(self, code: str) -> dict[str, Any] | None:
        record = self.state["codes"].get(token_hash(code))
        if record is None or record["expires_at"] <= time.time():
            return None
        return record

    # --------------------------------------------------------------- grants

    def create_grant(
        self, *, client_id: str, scopes: list[str], devices: list[str], resource: str | None,
        code: str, access_seconds: int, refresh_seconds: int,
        device_scopes: dict[str, list[str]] | None = None, supersedes: str | None = None,
        label: str | None = None, approved_from: str | None = None, account: str = ADMIN,
        device_ids: bool = False,
    ) -> tuple[str, str, str]:
        """Consume ``code`` and create a grant. Returns (grant_id, access_token, refresh_token).

        ``device_scopes`` narrows the scopes per device (each within ``scopes``); by default every
        device gets all of ``scopes``. ``supersedes`` names the grant this re-authorization replaces:
        it is revoked, and its change history carries over.

        ``account`` is who approved it, and whose devices ``devices`` names. With ``device_ids``, ``devices`` and
        ``device_scopes`` hold permanent ids, as :meth:`get_code` returns them, not names.

        ``label`` is what the owner calls the connection (for example "ChatGPT (Chris)"); the consent page
        asks, because an assistant does not say which of its accounts is connecting. Any other active grant
        of the same assistant (see :func:`assistant_key`) with the same label is revoked: when a connection
        authorizes again, the access it held before ends at once rather than lingering until its refresh
        token expires. Connections with other labels, such as a second account, are left alone.
        """
        access, refresh = new_token(), new_token()
        now = time.time()
        per_device = {
            d: [s for s in scopes if s in (device_scopes.get(d, scopes) if device_scopes else scopes)]
            for d in devices
        }
        if not device_ids:
            per_device = self._ids(per_device, account)
        superseded: list[tuple[str, str, int]] = []
        with self.update() as state:
            if state["codes"].pop(token_hash(code), None) is None:
                raise OAuthStateError("authorization code already used or expired")
            grant_id = "grant_" + secrets.token_hex(8)
            history: list[dict[str, Any]] = []
            old = state["grants"].get(supersedes) if supersedes else None
            if not self.account_active(state, account):
                raise OAuthStateError("this account is not active")
            if state["clients"].get(client_id, {}).get("account", account) != account:
                raise OAuthStateError("this client belongs to another account")
            if (
                old is not None and old["client_id"] == client_id and old["revoked_at"] is None
                and grant_account(old) == account
            ):
                old["revoked_at"] = now
                old["superseded_by"] = grant_id
                superseded.append((str(client_id), str(supersedes), self.grant_revision(old)))
                history = list(old.get("history", []))
                event = "Re-authorized"
            else:
                event = "Paired"
            client = state["clients"].get(client_id)
            name = clean_label(label) or (grant_label(old, client) if old is not None else grant_label({}, client))
            replaced = self._replace_earlier(state, client_id, name, grant_id, now, account)
            superseded += [(str(g["client_id"]), str(gid), self.grant_revision(g)) for gid, g in replaced]
            if replaced and not history:
                history = list(replaced[0][1].get("history", []))
            note = f" · replaced {len(replaced)} earlier connection{'s' if len(replaced) != 1 else ''}" if replaced else ""
            history.insert(0, {"at": now, "by": "consent", "text": f"{event} · {_describe_access({self.label(d): s for d, s in per_device.items()})}{note}"})
            state["grants"][grant_id] = {
                "client_id": client_id,
                "account": account,
                "scopes": scopes,
                "devices": list(per_device),
                "device_scopes": per_device,
                "resource": resource,
                "created_at": now,
                "last_issued_at": now,
                "refresh_hash": token_hash(refresh),
                "refresh_expires_at": now + refresh_seconds,
                "used_refresh": [],
                "access": {token_hash(access): now + access_seconds},
                "revoked_at": None,
                "revision": 0,
                "history": history[:MAX_HISTORY],
                "label": name,
                **({"approved_from": clean_label(approved_from)} if approved_from else {}),
            }
        if superseded:
            self._notify_revoked(superseded)
        return grant_id, access, refresh

    @staticmethod
    def _replace_earlier(
        state: dict[str, Any], client_id: str, label: str, grant_id: str, now: float, account: str
    ) -> list[tuple[str, dict[str, Any]]]:
        """Revoke ``account``'s active grants of the same assistant and connection name, for the new ``grant_id``.

        Returns (grant id, grant), newest first; the caller tells the revoke listeners once it is saved.
        """
        client = state["clients"].get(client_id)
        key = assistant_key(client) if client else None
        replaced = []
        for gid, grant in state["grants"].items():
            if grant["revoked_at"] is not None or grant_account(grant) != account:
                continue
            other = state["clients"].get(grant["client_id"])
            same = grant["client_id"] == client_id or (key is not None and other is not None and assistant_key(other) == key)
            if same and grant_label(grant, other).lower() == label.lower():
                grant["revoked_at"] = now
                grant["replaced"] = True
                grant["superseded_by"] = grant_id
                replaced.append((gid, grant))
        return sorted(
            replaced, key=lambda r: r[1].get("last_issued_at") or r[1].get("created_at") or 0, reverse=True
        )

    @staticmethod
    def device_scopes(grant: dict[str, Any]) -> dict[str, list[str]]:
        """Scopes per device for ``grant``. Grants from before per-device scopes get all their scopes everywhere."""
        stored = grant.get("device_scopes")
        if isinstance(stored, dict):
            return {d: list(stored.get(d, [])) for d in grant["devices"]}
        return {d: list(grant["scopes"]) for d in grant["devices"]}

    def set_device_scopes(
        self, grant_id: str, device_scopes: dict[str, list[str]], *, changes: list[str], by: str = "owner"
    ) -> None:
        """Replace a grant's per-device scopes, recording ``changes`` in its history.

        A device with no scopes leaves the grant. Scopes beyond the grant's token scopes may be stored
        (the owner asked for them) but are never enforced: the token scopes stay the ceiling.
        """
        now = time.time()
        superseded_revision: list[tuple[str, str, int]] = []
        with self.update() as state:
            grant = state["grants"].get(grant_id)
            if grant is None or grant["revoked_at"] is not None:
                raise OAuthStateError("that access was already revoked")
            previous = self.device_scopes(grant)
            kept = self._ids({d: s for d, s in device_scopes.items() if s}, grant_account(grant))
            # Bump grant revision and permanently fence the old revision if any device lost a scope that keeps
            # something running there: a managed browser, or an access session someone granted.
            for device, old_scopes in previous.items():
                lost = set(old_scopes) - set(kept.get(device, ()))
                if any(s.startswith("browser:") or s in _ACCESS_SCOPES for s in lost):
                    old_rev = self.grant_revision(grant)
                    grant["revision"] = old_rev + 1
                    superseded_revision = [(str(grant["client_id"]), str(grant_id), old_rev)]
                    break
            grant["device_scopes"] = kept
            grant["devices"] = sorted(kept)
            history = grant.setdefault("history", [])
            for text in reversed(changes):
                history.insert(0, {"at": now, "by": by, "text": text})
            del history[MAX_HISTORY:]
        if superseded_revision:
            self._notify_revoked(superseded_revision)

    def drop_device(self, device_id: str, account: str) -> int:
        """Take a device that is leaving ``account`` out of everything it approved. Returns how many grants had it.

        The grants stay valid for their other devices. Without this an id would come back to life in them if
        the device ever returned to the account.
        """
        now, dropped = time.time(), 0
        superseded: list[tuple[str, str, int]] = []
        with self.update() as state:
            for record in state["codes"].values():
                if grant_account(record) == account and device_id in record.get("devices", []):
                    record["devices"] = [d for d in record["devices"] if d != device_id]
                    record.get("device_scopes", {}).pop(device_id, None)
            for grant_id, grant in state["grants"].items():
                if grant["revoked_at"] is not None or grant_account(grant) != account:
                    continue
                grant.get("reauth_wanted", {}).pop(device_id, None)
                per_device = self.device_scopes(grant)
                if device_id not in per_device:
                    continue
                dropped += 1
                lost = per_device.pop(device_id)
                if any(s.startswith("browser:") or s in _ACCESS_SCOPES for s in lost):
                    revision = self.grant_revision(grant)
                    grant["revision"] = revision + 1
                    superseded.append((str(grant["client_id"]), str(grant_id), revision))
                grant["device_scopes"], grant["devices"] = per_device, sorted(per_device)
                history = grant.setdefault("history", [])
                history.insert(0, {
                    "at": now, "by": "owner", "text": f"removed {self.label(device_id)}: transferred to another account",
                })
                del history[MAX_HISTORY:]
        self._notify_revoked(superseded)
        return dropped

    def remove_account(self, account: str) -> int:
        """Delete a user account and everything it approved, in one write. Returns how many grants worked until now.

        Its tokens, codes, assistants, their history and its links are gone, so nothing can bring them back, not
        even inviting the same person again: that makes a new account with a new id.
        """
        if account == ADMIN:
            raise OAuthStateError("the site admin's account cannot be removed")
        with self.update() as state:
            if state.get("accounts", {}).get(account, {}).get("kind") != "user":
                raise OAuthStateError("there is no such user account")
            del state["accounts"][account]
            gone = {gid: g for gid, g in state["grants"].items() if grant_account(g) == account}
            state["grants"] = {gid: g for gid, g in state["grants"].items() if gid not in gone}
            for kept in ("codes", "clients", "gateway_profiles", "admin_sessions"):
                if kept in state:
                    state[kept] = {k: v for k, v in state[kept].items() if grant_account(v) != account}
            if "evicted_clients" in state:
                state["evicted_clients"] = [c for c in state["evicted_clients"] if grant_account(c) != account]
            state["invites"] = {k: v for k, v in state.get("invites", {}).items() if v.get("account") != account}
        ended = [(str(g["client_id"]), str(gid), self.grant_revision(g)) for gid, g in gone.items() if g["revoked_at"] is None]
        self._notify_revoked(ended)
        return len(ended)

    def request_reauth(self, grant_id: str, scopes: list[str], wanted: dict[str, list[str]] | None = None) -> None:
        """Ask the client to authorize again for ``scopes``.

        The grant keeps working until its current access token expires; then refreshing it fails, so the
        client starts a new authorization and the consent page offers what the owner asked for.
        """
        now = time.time()
        with self.update() as state:
            grant = state["grants"].get(grant_id)
            if grant is None or grant["revoked_at"] is not None:
                raise OAuthStateError("that access was already revoked")
            grant["reauth_requested_at"] = now
            if wanted is not None:
                grant["reauth_wanted"] = self._ids({d: v for d, v in wanted.items() if v}, grant_account(grant))
            grant.setdefault("history", []).insert(
                0, {"at": now, "by": "owner", "text": "Requested re-authorization for " + ", ".join(scopes)}
            )
            del grant["history"][MAX_HISTORY:]

    def connections(
        self, client_id: str, *, client: dict[str, Any] | None = None, account: str = ADMIN
    ) -> list[dict[str, Any]]:
        """The named connections of ``account`` that the assistant ``client_id`` belongs to already holds, most recently used first.

        ``client`` is its registration, for one the full table has dropped (see :meth:`save_code`).
        """
        state = self.state
        client = state["clients"].get(client_id) or client
        if client is None:
            return []
        key = assistant_key(client)
        found: dict[str, dict[str, Any]] = {}
        for grant in state["grants"].values():
            other = state["clients"].get(grant["client_id"])
            if grant["revoked_at"] is not None or other is None or assistant_key(other) != key or (
                grant_account(grant) != account
            ):
                continue
            if grant["refresh_expires_at"] <= time.time():
                continue
            name = grant_label(grant, other)
            used = grant.get("last_issued_at") or grant.get("created_at") or 0
            entry = found.setdefault(name.lower(), {"label": name, "used": 0, "devices": set(), "count": 0})
            entry["used"] = max(entry["used"], used)
            entry["devices"] |= set(self.view(grant)["devices"])
            entry["count"] += 1
        return sorted(found.values(), key=lambda e: e["used"], reverse=True)

    def set_label(self, grant_id: str, label: str) -> None:
        """Name a connection, e.g. to tell two accounts of one assistant apart."""
        name = clean_label(label)
        if not name:
            raise OAuthStateError("a connection needs a name")
        with self.update() as state:
            grant = state["grants"].get(grant_id)
            if grant is None or grant["revoked_at"] is not None:
                raise OAuthStateError("that access was already revoked")
            before = grant_label(grant, state["clients"].get(grant["client_id"]))
            grant["label"] = name
            if before != name:
                grant.setdefault("history", []).insert(
                    0, {"at": time.time(), "by": "owner", "text": f"renamed this connection from {before} to {name}"}
                )
                del grant["history"][MAX_HISTORY:]

    def profile_names(self, account: str = ADMIN) -> dict[str, str]:
        """``account``'s display names for gateway profiles, by :func:`gateways.profile_key`."""
        return {
            str(k).rpartition("/")[2]: str(v["name"]) for k, v in self.state.get("gateway_profiles", {}).items()
            if grant_account(v) == account
        }

    def set_profile_name(self, key: str, name: str, account: str = ADMIN) -> str:
        """Name a gateway profile, or go back to its own name with an empty one. Returns what was stored.

        Kept apart from grants, so it outlives re-links; display only, nothing about access reads it.
        """
        name = clean_label(name)
        key = key if account == ADMIN else f"{account}/{key}"
        with self.update() as state:
            profiles = state.setdefault("gateway_profiles", {})
            profiles.pop(key, None)
            if name:
                mine = [k for k, v in profiles.items() if grant_account(v) == account]
                if len(mine) >= MAX_PROFILES:
                    del profiles[min(mine, key=lambda k: profiles[k].get("at", 0))]
                profiles[key] = {"name": name, "at": time.time(), **({} if account == ADMIN else {"account": account})}
        return name

    def cancel_reauth(self, grant_id: str) -> None:
        """Withdraw a re-authorization request: the grant refreshes normally again, as it was."""
        now = time.time()
        with self.update() as state:
            grant = state["grants"].get(grant_id)
            if grant is None or grant["revoked_at"] is not None:
                raise OAuthStateError("that access was already revoked")
            if grant.pop("reauth_requested_at", None) is None:
                return
            grant.pop("reauth_wanted", None)
            grant.setdefault("history", []).insert(0, {"at": now, "by": "owner", "text": "Cancelled the re-authorization request"})
            del grant["history"][MAX_HISTORY:]

    def reauth_request(self, client_id: str, account: str = ADMIN) -> tuple[str, dict[str, Any]] | None:
        """``account``'s newest active grant of ``client_id`` that awaits re-authorization (see :meth:`view`), if any."""
        found = [
            (gid, g) for gid, g in self.state["grants"].items()
            if g["client_id"] == client_id and g["revoked_at"] is None and g.get("reauth_requested_at")
            and grant_account(g) == account
        ]
        if not found:
            return None
        gid, grant = max(found, key=lambda item: item[1]["reauth_requested_at"])
        return gid, self.view(grant)

    def find_access(self, token: str) -> tuple[str, dict[str, Any], float] | None:
        digest = token_hash(token)
        now = time.time()
        for grant_id, grant in self.state["grants"].items():
            expires = grant["access"].get(digest)
            if expires is not None and expires > now and grant["revoked_at"] is None:
                if not self.account_active(self.state, grant_account(grant)):
                    return None  # suspended: the token works again if the account is unsuspended in time
                return grant_id, grant, expires
        return None

    @staticmethod
    def access_scopes(grant: dict[str, Any], token: str) -> list[str]:
        """The scopes ``token`` carries: the grant's, or fewer if its refresh asked for fewer."""
        return grant.get("access_scopes", {}).get(token_hash(token), grant["scopes"])

    def find_refresh(self, token: str) -> tuple[str, dict[str, Any], bool] | None:
        """Return (grant_id, grant, reused). ``reused`` means an already-rotated token was presented."""
        digest = token_hash(token)
        now = time.time()
        for grant_id, grant in self.state["grants"].items():
            if grant["revoked_at"] is not None:
                continue
            if not self.account_active(self.state, grant_account(grant)):
                continue
            if hmac.compare_digest(grant["refresh_hash"], digest) and grant["refresh_expires_at"] > now:
                return grant_id, grant, False
            if digest in grant["used_refresh"]:
                return grant_id, grant, True
        return None

    def rotate(
        self, grant_id: str, old_refresh: str, *, scopes: list[str], access_seconds: int, refresh_seconds: int
    ) -> tuple[str, str]:
        """Swap a refresh token for a new access + refresh pair; the old refresh token stops working.

        ``scopes`` limits the new access token only. The grant keeps what the owner approved, so
        a later refresh can ask for all of it again and tokens already issued are unchanged.
        """
        access, refresh = new_token(), new_token()
        now = time.time()
        with self.update() as state:
            grant = state["grants"].get(grant_id)
            if grant is None or grant["revoked_at"] is not None:
                raise OAuthStateError("grant revoked")
            if not hmac.compare_digest(grant["refresh_hash"], token_hash(old_refresh)):
                raise OAuthStateError("refresh token already used")
            if grant.get("reauth_requested_at"):
                raise OAuthStateError("the owner asked this client to authorize again")
            grant["used_refresh"] = (grant["used_refresh"] + [grant["refresh_hash"]])[-20:]
            grant["refresh_hash"] = token_hash(refresh)
            grant["refresh_expires_at"] = now + refresh_seconds
            grant["access"][token_hash(access)] = now + access_seconds
            grant["last_issued_at"] = now  # when the client last refreshed: shows which connection is in use
            narrowed = [s for s in grant["scopes"] if s in scopes]
            if narrowed != grant["scopes"]:
                grant.setdefault("access_scopes", {})[token_hash(access)] = narrowed
        return access, refresh

    def revoke_grant(self, grant_id: str, *, by: str | None = None) -> None:
        """Revoke one grant. ``by`` (owner, client, ...) is kept for the dashboard's history only."""
        revoked: list[tuple[str, str, int]] = []
        with self.update() as state:
            grant = state["grants"].get(grant_id)
            if grant is not None:
                grant["revoked_at"] = time.time()
                if by:
                    grant["revoked_by"] = by
                revoked.append((str(grant["client_id"]), str(grant_id), self.grant_revision(grant)))
        self._notify_revoked(revoked)

    def revoke_client(self, client_id: str) -> int:
        """Revoke every grant a client holds and forget the client. Returns the number of grants revoked."""
        triples: list[tuple[str, str, int]] = []
        with self.update() as state:
            revoked = 0
            for gid, grant in state["grants"].items():
                if grant["client_id"] == client_id and grant["revoked_at"] is None:
                    grant["revoked_at"] = time.time()
                    revoked += 1
                    triples.append((str(client_id), str(gid), self.grant_revision(grant)))
            state["clients"].pop(client_id, None)
        self._notify_revoked(triples)
        return revoked
