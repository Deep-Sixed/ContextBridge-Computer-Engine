"""The gateway's side of the owner's remote desktop (milestone R1; docs/remote-desktop-design.md).

It decides who may connect, issues the ticket, renews the device's lease and writes the audit record. It never sees
a picture: video goes from the device to the viewer over Tailscale, and nothing here could accept it.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import re
import secrets
import time
from collections.abc import Callable, Container
from dataclasses import dataclass, field
from typing import Any

from websockets.exceptions import ConnectionClosed

from ..computer.audit import AuditError, ComputerAuditLog
from .hub import AgentConnection, AgentHub
from .protocol import FEATURE_DESKTOP_TRUST, FEATURE_REMOTE_DESKTOP

RENEW_SECONDS = 3.0
LOST_SECONDS = 10.0
KEEP_ENDED_SECONDS = 600.0
# The owner's browser is sent to this address with the ticket, so a device may only name a Tailscale one.
_VIEWER_URL = re.compile(r"https://[a-z0-9-]{1,63}\.[a-z0-9-]{1,63}\.ts\.net(?::[0-9]{1,5})?/")
_MACHINE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_ROUTE = re.compile(r"[a-z_]{1,16}(?::[A-Za-z0-9-]{1,16})?")


class DesktopRefused(RuntimeError):
    """A session can't open; the message is shown to the owner."""


@dataclass
class DesktopSession:
    session_id: str
    device: str
    device_id: str
    opened_by: Any  # the dashboard session, compared by identity
    trust: str | None  # the trusted computer it was opened from
    learn: bool  # the owner had just signed in: trust the machine that connects
    ticket: str
    state: str = "opening"  # opening, asking, ready, live, ended
    reason: str = ""
    url: str = ""
    started: float = field(default_factory=time.monotonic)
    changed: float = field(default_factory=time.monotonic)
    heard: float = field(default_factory=time.monotonic)
    facts: dict[str, Any] = field(default_factory=dict)
    peer: str | None = None
    mode: str = "view"


def offers(conn: AgentConnection | None) -> bool:
    return conn is not None and FEATURE_REMOTE_DESKTOP in conn.features


class DesktopSessions:
    def __init__(self, hub: AgentHub, audit: ComputerAuditLog, *,
                 device_allowed: Callable[[str], bool] = lambda d: True,
                 trusted: Callable[[str], bool] = lambda trust: False,
                 trust_machine: Callable[[str, str, str], None] = lambda trust, machine, name: None) -> None:
        self._trusted, self._trust_machine = trusted, trust_machine
        self.hub, self.audit, self._device_allowed = hub, audit, device_allowed
        self._sessions: dict[str, DesktopSession] = {}
        self._tasks: set[asyncio.Task[Any]] = set()
        hub.on_remote_desktop = self._heard

    # ------------------------------------------------------------------------------------------------- the owner

    def available(self, device: str) -> bool:
        return self._device_allowed(device) and offers(self.hub.connection(device))

    def mode(self, device: str) -> str:
        """What the device says it allows; it decides again itself."""
        conn = self.hub.connection(device)
        return "control" if conn is not None and conn.policy.get("remote_desktop") == "control" else "view"

    def knows_trust(self, device: str) -> bool:
        """Whether the device itself refuses other machines than the ones named; without that a code is needed."""
        conn = self.hub.connection(device)
        return conn is not None and FEATURE_DESKTOP_TRUST in conn.features

    def is_machine(self, device: str, machines: Container[str]) -> bool:
        """Whether ``device`` says it is one of these Tailscale machines. For display only: a device can say anything,
        and gains nothing but hiding its own Connect button."""
        conn = self.hub.connection(device)
        return conn is not None and conn.machine != "" and conn.machine in machines

    def unattended(self, device: str) -> bool:
        conn = self.hub.connection(device)
        return conn is not None and conn.policy.get("remote_desktop_unattended") is True

    def current(self, device: str) -> DesktopSession | None:
        return next((s for s in self._sessions.values() if s.device == device and s.state != "ended"), None)

    def get(self, session_id: str) -> DesktopSession | None:
        return self._sessions.get(session_id)

    async def open(self, device: str, *, opened_by: Any, peer: str | None, trust: str | None = None,
                   machines: list[str] | None = None) -> DesktopSession:
        """Ask ``device`` for a session. The caller has checked the owner: a fresh authenticator code, or a trusted
        computer. ``machines`` are the only Tailscale machines the device may then show it to; None, only just after
        a full sign-in, allows any of the owner's and has ``trust`` learn the one that connects."""
        self._forget()
        conn = self.hub.connection(device)
        if conn is None or not self.available(device):
            raise DesktopRefused("This device is offline, or remote desktop is off on it.")
        if self.current(device) is not None:
            raise DesktopRefused("A remote desktop session is already open on this device. Disconnect it first.")
        ticket = secrets.token_urlsafe(32)
        session = DesktopSession(secrets.token_hex(16), device, conn.device.device_id, opened_by, trust,
                                 trust is not None and machines is None, ticket, peer=peer,
                                 mode=self.mode(device))
        # Audited before it takes effect: a session that can't be recorded doesn't open.
        self.audit.record("remote_desktop_opened", device=device, session=session.session_id, mode=session.mode, peer=peer,
                          client="owner_dashboard", **({"trusted_computer": trust} if trust else {}))
        self._sessions[session.session_id] = session
        if not await self._send(session, "open", mode=session.mode, ticket_sha256=hashlib.sha256(ticket.encode()).hexdigest(),
                                **({} if machines is None else {"machines": machines})):
            self._end(session, "the device disconnected")
            raise DesktopRefused("The device disconnected.")
        self._spawn(self._keep(session))
        return session

    def take_link(self, session: DesktopSession) -> str | None:
        """The viewer's address with the ticket, once. After the '#', which browsers send to no server."""
        if session.state != "ready" or not session.ticket:
            return None
        ticket, session.ticket = session.ticket, ""
        return f"{session.url}#{ticket}"

    def close(self, session: DesktopSession, reason: str) -> None:
        if session.state != "ended":
            self._spawn(self._send(session, "close", reason=reason))
            self._end(session, reason)

    def close_opened_by(self, opened_by: Any, reason: str) -> None:
        for session in list(self._sessions.values()):
            if session.opened_by is opened_by:
                self.close(session, reason)

    def close_trust(self, trust: str, reason: str) -> None:
        for session in list(self._sessions.values()):
            if session.trust == trust:
                self.close(session, reason)

    def close_all(self, reason: str) -> None:
        for session in list(self._sessions.values()):
            self.close(session, reason)

    # ------------------------------------------------------------------------------------------------ the device

    async def _send(self, session: DesktopSession, op: str, **fields: Any) -> bool:
        conn = self.hub.connection(session.device)
        if conn is None or not offers(conn) or conn.device.device_id != session.device_id:
            return False
        with contextlib.suppress(ConnectionClosed, OSError):
            await conn.send({"type": "remote_desktop", "op": op, "session": session.session_id, **fields})
            return True
        return False

    async def _keep(self, session: DesktopSession) -> None:
        """Renew the device's lease while the session lasts and the owner may still have it."""
        reached = time.monotonic()
        while session.state != "ended":
            if not self._device_allowed(session.device):
                self.close(session, "closed")
                return
            if session.trust is not None and not self._trusted(session.trust):  # removed meanwhile
                self.close(session, "untrusted")
                return
            if await self._send(session, "renew"):
                reached = time.monotonic()
            elif time.monotonic() - reached > LOST_SECONDS:
                self._end(session, "the device disconnected")
                return
            await asyncio.sleep(RENEW_SECONDS)

    def _heard(self, conn: AgentConnection, message: dict[str, Any]) -> None:
        if "session" not in message:
            machine = message.get("machine")
            conn.machine = machine if isinstance(machine, str) and _MACHINE.fullmatch(machine) else ""
            return
        session = self._sessions.get(str(message.get("session")))
        if session is None or session.state == "ended" or session.device_id != conn.device.device_id:
            return
        session.heard = time.monotonic()
        state = message.get("state")
        session.facts.update(_facts(message))
        if state == "ended":
            self._end(session, _text(message.get("reason")) or "closed")
        elif state == "asking" and session.state == "opening":
            session.state = "asking"
        elif state == "ready" and session.state in ("opening", "asking"):
            url = message.get("url")
            if not isinstance(url, str) or not _VIEWER_URL.fullmatch(url):
                self.close(session, "the device named an address that isn't a Tailscale one")
                return
            session.url, session.state = url, "ready"
        elif state == "live" and session.state == "ready":
            session.state, session.ticket = "live", ""
            self._log("remote_desktop_connected", session)
            machine = message.get("viewer_machine")
            if session.learn and session.trust and isinstance(machine, str) and _MACHINE.fullmatch(machine):
                session.learn = False
                self._trust_machine(session.trust, machine, session.facts.get("viewer", ""))

    def _end(self, session: DesktopSession, reason: str) -> None:
        if session.state == "ended":
            return
        session.state, session.reason, session.ticket = "ended", reason, ""
        session.changed = time.monotonic()
        self._log("remote_desktop_ended", session, reason=reason, seconds=round(session.changed - session.started))

    def _log(self, event: str, session: DesktopSession, **fields: Any) -> None:
        with contextlib.suppress(AuditError):
            self.audit.record(event, device=session.device, session=session.session_id, client="owner_dashboard",
                              peer=session.peer, **session.facts, **fields)

    def _forget(self) -> None:
        now = time.monotonic()
        self._sessions = {k: s for k, s in self._sessions.items()
                          if s.state != "ended" or now - s.changed < KEEP_ENDED_SECONDS}

    def _spawn(self, work: Any) -> None:
        task = asyncio.ensure_future(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)


def _text(value: Any) -> str:
    """A device's words, as they may be shown and logged."""
    return "".join(c for c in value if c.isprintable())[:300] if isinstance(value, str) else ""


def _facts(message: dict[str, Any]) -> dict[str, Any]:
    """What a device reports about a session, for the audit log: only known fields, of the expected kind."""
    found: dict[str, Any] = {}
    if isinstance(message.get("viewer"), str):
        found["viewer"] = _text(message["viewer"])[:63]
    routes = message.get("routes")
    if isinstance(routes, list) and routes:
        found["routes"] = [r for r in routes[:50] if isinstance(r, str) and _ROUTE.fullmatch(r)]
    for name in ("sent_bytes", "frames_shown", "clicks", "keys"):
        value = message.get(name)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            found[name] = value
    return found
