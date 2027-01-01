"""Gateway side of the agent channel.

Agents dial in over WebSocket (TLS whenever the listener is not loopback),
enroll once with a one-time code, and afterwards prove their identity on every
connection by signing a fresh challenge with their Ed25519 key. The hub then
routes tool calls to them and tracks liveness.

The hub never trusts an agent with more than its registry record allows, and an
agent never trusts the hub with more than its own local policy allows.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import itertools
import json
import os
import secrets
import ssl
import sys
import time
import uuid
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed

from ..computer.audit import AuditError, CallAudit, ComputerAuditLog
from ..computer.authz import (
    check_authorization,
    needs_explicit_authorization,
    required_scopes,
)
from ..computer.dispatch import (
    BROWSER_TOOLS,
    CLIPBOARD_TEXT_TOOL,
    ENGINE_TOOLS,
    OWNED_TOOLS,
    PROMPTING_TOOLS,
    RESERVED_TOOL_NAMES,
)
from ..computer.clipboard_access import clean_answer, clean_problem
from ..computer.federation import FederatedTool, tools_from_wire
from ..computer.policy import PolicyViolation
from ..oauth.store import GrantWatcher
from .protocol import (
    FEATURE_BROWSER_REVOKE,
    FEATURE_CLIPBOARD_END,
    FEATURE_DESKTOP_CONSENT,
    FEATURE_HOST_SCOPES,
    FEATURE_REMOTE_DESKTOP,
    FEATURE_TRANSFER_OWNER,
    GATEWAY_FEATURES,
    TRANSPORT_LOG,
    HANDSHAKE_TIMEOUT_SECONDS,
    MAX_MESSAGE_BYTES,
    PROTOCOL_VERSION,
    ProtocolError,
    auth_payload,
    b64d,
    b64e,
    decode,
    encode,
    error,
    features_from_wire,
)
from .registry import DeviceRecord, DeviceRegistry, EnrollmentRejected, RegistryError
from .tailnet import TailnetAdmissionDenied, verify_local_tailnet_peer

MONITOR_INTERVAL_SECONDS = 0.5
CLIPBOARD_END_SECONDS = 5.0
FAILED_ENROLL_DELAY_SECONDS = 1.0
# Well inside the agent's wait for "welcome" (HANDSHAKE_TIMEOUT_SECONDS).
TAKEOVER_PROBE_SECONDS = 5.0
# How often last-seen times of connected devices are saved, so a gateway crash loses at most this much.
LAST_SEEN_SAVE_SECONDS = 60.0
_MAX_ERROR_TEXT = 2000
# An agent newer than this gateway may report tools it does not know. They are dropped (never listed,
# every call denied) and audited once per connection; these bound what that audit records.
_MAX_UNKNOWN_SCANNED = 512  # reported entries examined per report
_MAX_UNKNOWN_TOOLS_AUDITED = 32  # names written per audit record
_MAX_UNKNOWN_TRACKED = 256  # names remembered per connection, so each is audited once
_MAX_UNKNOWN_TOOL_NAME = 128


def unknown_tool_names(names: Any, known: frozenset[str]) -> list[str]:
    """The reported names not in ``known``, cleaned for the audit log.

    Bounded three ways: at most ``_MAX_UNKNOWN_SCANNED`` entries are examined, at most
    ``_MAX_UNKNOWN_TOOLS_AUDITED`` names are returned, and each is cut to ``_MAX_UNKNOWN_TOOL_NAME``
    printable characters. Names are unique.
    """
    found: list[str] = []
    for name in names[:_MAX_UNKNOWN_SCANNED] if isinstance(names, list) else []:
        if len(found) >= _MAX_UNKNOWN_TOOLS_AUDITED:
            break
        if not isinstance(name, str) or name in known:
            continue
        clean = "".join(ch if ch.isprintable() else "?" for ch in name[:_MAX_UNKNOWN_TOOL_NAME])
        if clean not in found:
            found.append(clean)
    return found
_INFO_KEYS = ("hostname", "platform", "agent_version", "python")
_RESERVED_AUDIT_KEYS = frozenset({"request_id", "tool", "device", "client", "event", "ts", "route"})


class DeviceUnavailable(RuntimeError):
    """The device is unknown to the hub's live connections (offline or disconnected)."""


class RemoteDenied(PolicyViolation):
    """The agent refused the call under its own local policy."""


class RemoteFailed(RuntimeError):
    """The call failed on the agent (``answered``), or the agent did not answer."""

    def __init__(self, message: str, *, started: bool, answered: bool = False) -> None:
        super().__init__(message)
        self.started = started
        self.answered = answered


class FailureLimiter:
    """Counts failed enrollments and sign-ins per client address over a sliding window.

    A client that reaches ``max_failures`` within ``window_seconds`` is refused until
    its oldest counted failure ages out. At most ``max_clients`` addresses are tracked;
    the least recently failing one is forgotten first, so memory stays bounded.
    """

    def __init__(
        self,
        max_failures: int,
        window_seconds: float,
        *,
        max_clients: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._clock = clock
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()

    def _recent(self, client: str) -> deque[float] | None:
        times = self._failures.get(client)
        if times is None:
            return None
        cutoff = self._clock() - self.window_seconds
        while times and times[0] <= cutoff:
            times.popleft()
        if not times:
            del self._failures[client]
            return None
        return times

    def blocked(self, client: str) -> bool:
        times = self._recent(client)
        return times is not None and len(times) >= self.max_failures

    def record(self, client: str) -> bool:
        """Count one failure; return True if it is the one that blocks ``client``."""
        times = self._recent(client)
        if times is None:
            times = self._failures[client] = deque()
        times.append(self._clock())
        self._failures.move_to_end(client)
        while len(self._failures) > self.max_clients:
            self._failures.popitem(last=False)
        return len(times) == self.max_failures


def _clean_info(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {k: str(raw[k])[:200] for k in _INFO_KEYS if k in raw}


@dataclass
class _Pending:
    future: asyncio.Future[dict[str, Any]]
    call: CallAudit | None


@dataclass
class AgentConnection:
    device: DeviceRecord
    ws: ServerConnection
    tools: frozenset[str]
    info: dict[str, str]
    policy: dict[str, Any]
    federated: dict[str, FederatedTool] = field(default_factory=dict)
    unknown_audited: set[tuple[str, str]] = field(default_factory=set)  # at most _MAX_UNKNOWN_TRACKED
    unknown_overflowed: bool = False
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.monotonic)
    pending: dict[str, _Pending] = field(default_factory=dict)
    dropped: bool = False
    # The version of the registry under which this device may have approvals for copied text. Another version ends them.
    clipboard_generation: Any = None
    clipboard_epoch: int = 0  # the number of that version, for the agent: another one ends what it holds from before
    _seq: itertools.count = field(default_factory=lambda: itertools.count(1))
    _send_lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    features: frozenset[str] = frozenset()  # what the agent declared in its capabilities
    address: str | None = None  # where it connects from, as the handshake limiter sees it
    machine: str = ""  # the Tailscale machine it says it is, for display only

    @property
    def enforces_scopes(self) -> bool:
        """Whether the agent declared that it checks every call's scopes itself (milestone 1.1b)."""
        return FEATURE_HOST_SCOPES in self.features

    async def send(self, message: dict[str, Any]) -> None:
        async with self._send_lock:
            await self.ws.send(encode(message))

    async def send_call(self, message: dict[str, Any]) -> None:
        # seq is assigned under the send lock, so frames leave in seq order.
        async with self._send_lock:
            message["seq"] = next(self._seq)
            await self.ws.send(encode(message))

    async def reject(self, code: str, message: str) -> None:
        with contextlib.suppress(ConnectionClosed, OSError):
            await self.send(error(code, message))
        await self.ws.close(code=4001 if code == "revoked" else 1000, reason=message[:120])


class AgentHub:
    def __init__(
        self,
        registry: DeviceRegistry,
        audit: ComputerAuditLog,
        *,
        heartbeat_seconds: float = 15.0,
        call_timeout_seconds: float = 660.0,
        takeover_probe_seconds: float = TAKEOVER_PROBE_SECONDS,
        allowed_tailnet_node_ids: frozenset[str] | None = None,
        client_ip_header: str | None = None,
        max_failed_attempts: int = 10,
        failure_window_seconds: float = 600.0,
    ) -> None:
        self.registry = registry
        self.allowed_tailnet_node_ids = allowed_tailnet_node_ids
        self.client_ip_header = client_ip_header
        self.limiter = FailureLimiter(max_failed_attempts, failure_window_seconds)
        self.audit = audit
        self.heartbeat_seconds = heartbeat_seconds
        self.call_timeout_seconds = call_timeout_seconds
        self.takeover_probe_seconds = takeover_probe_seconds
        self._connections: dict[str, AgentConnection] = {}
        self._admitting: dict[str, asyncio.Lock] = {}
        # When each device last sent anything (a heartbeat at least every heartbeat_seconds). Kept in a file
        # next to the registry so an offline device's last contact survives a gateway restart.
        self.last_seen_path = registry.path.with_name(registry.path.stem + ".last_seen.json")
        self._last_seen_wall: dict[str, float] = self._load_last_seen()
        self._last_seen_saved = time.monotonic()
        self._server: Server | None = None
        self._monitor_task: asyncio.Task[None] | None = None
        self._epochs = itertools.count(time.time_ns())  # never one that an earlier run of this gateway used
        self._background: set[asyncio.Task[None]] = set()
        # Called when the tools a device offers change: it connects, disconnects, or reports new MCP tools.
        self._tools_listeners: list[Callable[[], None]] = []
        self._grant_watcher: GrantWatcher | None = None
        self.port: int | None = None
        self.dashboard_host: str | None = None  # told to agents, whose managed browsers refuse it
        # Takes ``remote_desktop`` messages from agents that declared the feature (desktop_sessions.py).
        self.on_remote_desktop: Callable[[AgentConnection, dict[str, Any]], None] | None = None

    def watch_oauth_store(
        self, store: Any, on_revoked: Callable[[list[tuple[str, str, int]]], None]
    ) -> None:
        """Poll ``store`` in the hub monitor so out-of-process CLI revocations/narrowings tear down live browser instances."""
        self._grant_watcher = GrantWatcher(store, on_revoked)

    def revoke_owner(self, owner: str) -> None:
        """Broadcast ``revoke_owner`` to every connected agent that supports browser revocation teardown."""
        for conn in list(self._connections.values()):
            if FEATURE_BROWSER_REVOKE not in conn.features:
                continue
            task = asyncio.create_task(self._send_revoke_owner(conn, owner))
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    async def _send_revoke_owner(self, conn: AgentConnection, owner: str) -> None:
        with contextlib.suppress(ConnectionClosed, OSError):
            await conn.send({"type": "revoke_owner", "owner": owner})

    # ------------------------------------------------------------ lifecycle

    async def start(self, host: str, port: int, ssl_context: ssl.SSLContext | None = None) -> int:
        self.registry.refresh()
        self._server = await serve(
            self._handle,
            host,
            port,
            ssl=ssl_context,
            max_size=MAX_MESSAGE_BYTES,
            open_timeout=HANDSHAKE_TIMEOUT_SECONDS,
            ping_interval=20,
            ping_timeout=20,
            logger=TRANSPORT_LOG,
        )
        self.port = self._server.sockets[0].getsockname()[1]
        self._monitor_task = asyncio.create_task(self._monitor())
        return self.port

    async def close(self) -> None:
        if self._monitor_task is not None:
            self._monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._monitor_task
        self._save_last_seen()
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    # -------------------------------------------------------------- queries

    def connection(self, name: str) -> AgentConnection | None:
        for conn in self._connections.values():
            if conn.device.name == name:
                return conn
        return None

    def online_tools(self, devices: frozenset[str] | None = None, scopes: tuple[str, ...] = ()) -> frozenset[str]:
        """Tools offered by connected devices (only those named in ``devices``, unless None).

        With ``scopes``, only devices whose current registry record holds every one of them count,
        so a tool is not listed for a device that would refuse it.
        """
        tools: set[str] = set()
        for conn in self._connections.values():
            if devices is not None and conn.device.name not in devices:
                continue
            if scopes:
                record = self.registry.by_name(conn.device.name)
                if record is None or any(s not in record.scopes for s in scopes):
                    continue
            tools |= conn.tools
        return frozenset(tools)

    def online_federated(self, devices: frozenset[str] | None = None) -> dict[str, dict[str, FederatedTool]]:
        """Federated tools per connected device (only devices in ``devices``, unless None)."""
        return {
            conn.device.name: conn.federated
            for conn in self._connections.values()
            if conn.federated and (devices is None or conn.device.name in devices)
        }

    def describe(self) -> list[dict[str, Any]]:
        rows = []
        for device in sorted(self.registry.devices(), key=lambda d: d.name):
            if not device.active:
                continue
            conn = self._connections.get(device.device_id)
            row: dict[str, Any] = {
                "device": device.name,
                "device_id": device.device_id,
                "online": conn is not None,
                "scopes": device.scopes,
                "enrolled_at": device.created_at,
            }
            last = self._last_seen_wall.get(device.device_id)
            if last is not None:
                row["last_seen"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last))
            if conn is not None:
                row["connected_since"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(conn.connected_at))
                row["tools"] = sorted(conn.tools)
                if conn.federated:
                    row["mcp_tools"] = sorted(conn.federated)
                row["info"] = conn.info
                row["policy"] = conn.policy
            rows.append(row)
        return rows

    # --------------------------------------------------------------- calls

    async def call(self, name: str, tool: str, args: dict[str, Any], call: CallAudit | None) -> dict[str, Any]:
        conn = self.connection(name)
        if conn is None:
            raise DeviceUnavailable(f"Device '{name}' is offline.")
        if tool not in conn.tools and tool not in conn.federated:
            raise RemoteDenied(f"Tool '{tool}' is not enabled on device '{name}'.")
        # What the call needs is resolved here, at the transport boundary, from the tool and its
        # arguments (or a federated tool's configured scope), never taken from the call's metadata.
        federated = conn.federated.get(tool)
        needs = (federated.scope,) if federated is not None else required_scopes(tool, args)
        scopes = call.scopes if call is not None else None
        try:
            check_authorization(needs, scopes)
        except ValueError as exc:
            # Every call this gateway sends carries what it authorized; one that does not is never sent,
            # whatever the agent at the other end would do with it.
            raise RemoteDenied(f"Call to '{tool}' on device '{name}' refused: {exc}.") from None
        if needs_explicit_authorization(tool, needs):
            if not conn.enforces_scopes:
                # An agent that predates its own scope check would run this on the gateway's word alone.
                raise RemoteDenied(
                    f"Device '{name}' runs an agent that does not check scopes itself; upgrade it to use '{tool}'."
                )
        if tool in OWNED_TOOLS and (FEATURE_TRANSFER_OWNER not in conn.features
                or call is None or not call.transfer_owner):
            raise RemoteDenied(f"Device '{name}' needs an ownership-aware agent and authenticated caller for '{tool}'.")
        if tool in BROWSER_TOOLS and FEATURE_BROWSER_REVOKE not in conn.features:
            raise RemoteDenied(
                f"Device '{name}' runs an agent that does not support browser grant-revocation teardown; upgrade it."
            )
        if tool in PROMPTING_TOOLS and FEATURE_DESKTOP_CONSENT not in conn.features:
            # An older agent would capture without asking the person at the computer.
            raise RemoteDenied(
                f"Device '{name}' runs an agent that does not ask the person at the computer first; upgrade it to "
                f"use '{tool}'."
            )
        if tool == CLIPBOARD_TEXT_TOOL:
            if FEATURE_CLIPBOARD_END not in conn.features:
                raise RemoteDenied(f"Device '{name}' runs an agent that can't end access to copied text; upgrade it.")
            self._recheck_clipboard(conn, needs)
        epoch = conn.clipboard_epoch  # with nothing awaited since the check, so it is the one the check was made under
        request_id = call.request_id if call is not None else uuid.uuid4().hex[:16]
        future: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        conn.pending[request_id] = _Pending(future, call)
        try:
            # With what this gateway authorized; the device re-checks the call against it and its own ceiling.
            await conn.send_call(
                {"type": "call", "request_id": request_id, "tool": tool, "args": args, "scopes": list(scopes),
                 **({"transfer_owner": call.transfer_owner} if tool in OWNED_TOOLS else {}),
                 **({"caller": {"key": call.caller_key, "name": call.caller_name,
                                "prompts_per_hour": self.registry.prompt_limit(conn.device.device_id),
                                **({"clipboard_epoch": epoch} if tool == CLIPBOARD_TEXT_TOOL else {})}}
                    if tool in PROMPTING_TOOLS else {})}
            )
            reply = await asyncio.wait_for(future, self.call_timeout_seconds)
        except TimeoutError:
            raise RemoteFailed(
                f"Device '{name}' did not answer within {self.call_timeout_seconds:g}s.",
                started=bool(call and call.started),
            ) from None
        except ConnectionClosed:
            raise DeviceUnavailable(f"Device '{name}' disconnected.") from None
        finally:
            conn.pending.pop(request_id, None)
        if tool == CLIPBOARD_TEXT_TOOL:
            # The person may have taken a while to answer, and the device hears of a loss later than this gateway.
            self._recheck_clipboard(conn, needs)
            if conn.clipboard_epoch != epoch:
                raise RemoteDenied(f"The device registry changed during the call to '{tool}'; ask again.")
            if reply.get("ok") is True:
                answer = clean_answer(reply.get("result"))
                if answer is None:
                    raise RemoteFailed(f"Device '{name}' gave an unexpected answer.", started=True, answered=True)
                return answer
            problem = reply.get("error") if isinstance(reply.get("error"), dict) else {}
            message = f"Device '{name}': {clean_problem(problem.get('message'))}"  # never the device's own words
            if problem.get("kind") == "denied":
                raise RemoteDenied(message)
            raise RemoteFailed(message, started=bool(reply.get("started")) or bool(call and call.started), answered=True)
        if reply.get("ok") is True and isinstance(reply.get("result"), dict):
            return reply["result"]
        problem = reply.get("error") if isinstance(reply.get("error"), dict) else {}
        message = f"Device '{name}': {str(problem.get('message', 'call failed'))[:_MAX_ERROR_TEXT]}"
        if problem.get("kind") == "denied":
            raise RemoteDenied(message)
        raise RemoteFailed(message, started=bool(reply.get("started")) or bool(call and call.started), answered=True)

    def _recheck_clipboard(self, conn: AgentConnection, needs: tuple[str, ...]) -> None:
        """Raise unless the registry, read again now, still lets this device hand over copied text."""
        try:
            self.registry.refresh(reread=True)
            tells = self.registry.tells_changes()
        except (RegistryError, OSError):
            self._end_clipboard(conn, None)
            raise RemoteDenied("The device registry can't be read, so copied text is not handed over.") from None
        if not tells:
            raise RemoteDenied("The gateway's disk doesn't record when the device registry changes, so copied text is "
                               "not handed over.")
        record = self.registry.get(conn.device.device_id)
        if record is None or not record.active or conn.dropped:
            raise RemoteDenied(f"Device '{conn.device.name}' has been revoked.")
        self._note_scopes(conn, record)
        if missing := [s for s in needs if s not in record.scopes]:
            raise RemoteDenied(f"Device '{record.name}' is not authorized for {', '.join(missing)}.")

    def _note_scopes(self, conn: AgentConnection, record: DeviceRecord) -> None:
        """Record a change of a connected device's scopes and tell clients to list tools again. Calls already follow
        the registry.

        What someone allowed for copied text ends with any change to the registry. Looking for the scope alone would
        miss one that was taken away and given back between two looks."""
        self._end_clipboard(conn, self.registry.generation)
        if record.scopes != conn.device.scopes:
            self._log("device_scopes_changed", device=record.name, device_id=record.device_id,
                      before=conn.device.scopes, after=record.scopes)
            conn.device = record
            self._tools_changed()

    def _end_clipboard(self, conn: AgentConnection, generation: Any) -> None:
        """End what the device holds from before, if ``generation`` of the registry is another one than it was given
        under. None: the registry can't be read, and nobody can say that what was allowed still is."""
        if conn.clipboard_generation == generation:
            return
        conn.clipboard_generation = generation
        conn.clipboard_epoch = next(self._epochs)
        if CLIPBOARD_TEXT_TOOL in conn.tools:
            task = asyncio.create_task(self._send_clipboard_end(conn, conn.clipboard_epoch))
            self._background.add(task)
            task.add_done_callback(self._background.discard)

    async def _send_clipboard_end(self, conn: AgentConnection, epoch: int) -> None:
        try:
            await asyncio.wait_for(conn.send({"type": "end_clipboard_access", "epoch": epoch}), CLIPBOARD_END_SECONDS)
        except (TimeoutError, ConnectionClosed, OSError):
            # Without the message the device would keep an approval that has ended. Losing the gateway ends it too.
            if not conn.dropped:
                self._disconnect(conn, "clipboard", "could not tell the device that access to copied text ended")

    # ------------------------------------------------------------ handshake

    def _client_address(self, ws: ServerConnection) -> str | None:
        """The connecting client's address: the proxy's header when configured, else the socket peer."""
        peer = str(ws.remote_address[0]) if ws.remote_address else None
        if self.client_ip_header:
            request = getattr(ws, "request", None)
            value = request.headers.get(self.client_ip_header) if request is not None else None
            if isinstance(value, str):
                # In a forwarded list only the last entry was added by the proxy; earlier ones are
                # whatever the client sent, and trusting them would let it dodge the limit by
                # inventing addresses.
                with contextlib.suppress(ValueError):
                    return str(ipaddress.ip_address(value.split(",")[-1].strip()))
        return peer

    @staticmethod
    def _limit_key(client: str | None) -> str | None:
        """The limiter's key for ``client``, or None when its address cannot tell clients apart.

        A loopback address is the tunnel or proxy on this host, shared by every agent behind it
        (no ``client_ip_header``, or a request without a usable one). Counting failures against
        it would let one stranger lock every agent out, so such connections are not limited.
        """
        if client is None:
            return "unknown"
        with contextlib.suppress(ValueError):
            if ipaddress.ip_address(client).is_loopback:
                return None
        return client

    def _blocked(self, client: str | None) -> bool:
        key = self._limit_key(client)
        return key is not None and self.limiter.blocked(key)

    def _failed(self, client: str | None) -> None:
        """Count a failed handshake against ``client``; log once when it becomes rate limited."""
        key = self._limit_key(client)
        if key is not None and self.limiter.record(key):
            self._log(
                "agent_rate_limited",
                peer=client,
                failures=self.limiter.max_failures,
                window_seconds=self.limiter.window_seconds,
            )

    async def _handle(self, ws: ServerConnection) -> None:
        peer = str(ws.remote_address[0]) if ws.remote_address else None
        client = self._client_address(ws)
        if self._blocked(client):
            await self._refuse(ws, "rate_limited", "too many failed attempts; try again later")
            return
        if self.allowed_tailnet_node_ids is not None:
            try:
                if peer is None:
                    raise TailnetAdmissionDenied("unknown peer address")
                await asyncio.to_thread(
                    verify_local_tailnet_peer, peer, self.allowed_tailnet_node_ids
                )
            except TailnetAdmissionDenied:
                self._log("tailnet_admission_denied", peer=peer)
                self._failed(client)
                await self._refuse(ws, "tailnet_denied", "tailnet admission denied")
                return
        try:
            first = decode(
                await asyncio.wait_for(ws.recv(), HANDSHAKE_TIMEOUT_SECONDS), expect=("enroll", "hello")
            )
            if first.get("version") != PROTOCOL_VERSION:
                await self._refuse(ws, "version", f"protocol version {PROTOCOL_VERSION} required")
                return
            if first["type"] == "enroll":
                await self._enroll(ws, first, client)
                return
            conn = await self._authenticate(ws, first, client)
        except TimeoutError:
            # Not "protocol": that code tells an agent to stop for good, and a stalled link or a
            # suspended machine is no reason to. It still counts against the client's failures.
            self._failed(client)
            await self._refuse(ws, "timeout", "handshake timed out")
            return
        except ProtocolError as exc:
            self._failed(client)
            await self._refuse(ws, "protocol", str(exc) or "malformed handshake")
            return
        except ConnectionClosed:
            return
        if conn is None:
            return
        reason = "closed"
        try:
            reason = await self._serve(conn)
        except ConnectionClosed:
            reason = "connection lost"
        finally:
            self._drop(conn, reason)

    async def _refuse(self, ws: ServerConnection, code: str, message: str) -> None:
        with contextlib.suppress(ConnectionClosed, OSError):
            await ws.send(encode(error(code, message)))
            await ws.close(code=1008, reason=message[:120])

    async def _enroll(self, ws: ServerConnection, msg: dict[str, Any], peer: str | None) -> None:
        try:
            self.registry.refresh()
            record = self.registry.redeem(msg.get("code"), msg.get("public_key"), _clean_info(msg.get("info")))
        except (EnrollmentRejected, RegistryError, TypeError) as exc:
            self._log("device_enroll_rejected", peer=peer, reason=str(exc))
            self._failed(peer)
            await asyncio.sleep(FAILED_ENROLL_DELAY_SECONDS)
            await self._refuse(ws, "bad_code", "enrollment refused")
            return
        self._log("device_enrolled", device=record.name, device_id=record.device_id, peer=peer, scopes=record.scopes)
        with contextlib.suppress(ConnectionClosed):
            await ws.send(
                encode(
                    {
                        "type": "enrolled",
                        "device_id": record.device_id,
                        "name": record.name,
                        "gateway_id": self.registry.gateway_id,
                    }
                )
            )
            await ws.close()

    async def _authenticate(
        self, ws: ServerConnection, msg: dict[str, Any], peer: str | None
    ) -> AgentConnection | None:
        self.registry.refresh()
        generation = self.registry.generation
        device_id = msg.get("device_id")
        device = self.registry.get(device_id) if isinstance(device_id, str) else None
        if device is None or not device.active:
            code = "unknown_device" if device is None else "revoked"
            self._log("device_auth_failed", device_id=device_id, peer=peer, reason=code)
            self._failed(peer)
            await self._refuse(ws, code, "device is not enrolled" if device is None else "device has been revoked")
            return None
        nonce = secrets.token_bytes(32)
        gateway_id = self.registry.gateway_id
        await ws.send(encode({"type": "challenge", "nonce": b64e(nonce), "gateway_id": gateway_id}))
        reply = decode(await asyncio.wait_for(ws.recv(), HANDSHAKE_TIMEOUT_SECONDS), expect="auth")
        if reply["type"] != "auth":
            raise ProtocolError("expected auth")
        signature = b64d(reply.get("signature"), field="signature")
        if not device.verify(signature, auth_payload(gateway_id, device.device_id, nonce)):
            self._log(
                "device_auth_failed", device=device.name, device_id=device.device_id, peer=peer, reason="bad_signature"
            )
            self._failed(peer)
            await self._refuse(ws, "bad_signature", "signature verification failed")
            return None
        caps = reply.get("capabilities") if isinstance(reply.get("capabilities"), dict) else {}
        reported = caps.get("tools") if isinstance(caps.get("tools"), list) else []
        unknown_scope: list[str] = []
        conn = AgentConnection(
            device=device,
            ws=ws,
            # Only tools this gateway knows: anything else fails closed (not listed, every call denied).
            tools=frozenset(t for t in reported if t in ENGINE_TOOLS and
                            (t not in OWNED_TOOLS or FEATURE_TRANSFER_OWNER in features_from_wire(caps.get("features")))
                            and (t not in PROMPTING_TOOLS
                                 or FEATURE_DESKTOP_CONSENT in features_from_wire(caps.get("features")))
                            and (t != CLIPBOARD_TEXT_TOOL
                                 or FEATURE_CLIPBOARD_END in features_from_wire(caps.get("features")))),
            info=_clean_info(caps.get("info")),
            policy=caps.get("policy") if isinstance(caps.get("policy"), dict) else {},
            federated=tools_from_wire(caps.get("federated"), reserved=RESERVED_TOOL_NAMES, unknown_scope=unknown_scope),
            features=features_from_wire(caps.get("features")),
            address=peer,
            clipboard_generation=generation,
            clipboard_epoch=next(self._epochs),
        )
        # One admission per device at a time, so two newcomers cannot both get past a live connection.
        async with self._admitting.setdefault(device.device_id, asyncio.Lock()):
            previous = self._connections.get(device.device_id)
            if previous is not None:
                # The established connection wins while it is alive: a duplicate agent must not
                # displace it. Only a connection that stopped answering is replaced.
                if await self._answers(previous):
                    self._log("device_duplicate_refused", device=device.name, device_id=device.device_id, peer=peer)
                    await self._refuse(ws, "already_connected", "this device already has a live connection")
                    return None
                self._disconnect(previous, "replaced", "the previous connection stopped answering")
            self._connections[device.device_id] = conn
            self._last_seen_wall[device.device_id] = time.time()
            try:
                await conn.send(
                    {"type": "welcome", "heartbeat_seconds": self.heartbeat_seconds, "features": list(GATEWAY_FEATURES),
                     **({"dashboard_host": self.dashboard_host} if self.dashboard_host else {})}
                )
            except BaseException:
                # Not only ConnectionClosed: a reset socket (OSError) or cancellation must not leave this
                # dead connection registered, where it would hold the device's slot until the monitor ran.
                self._drop(conn, "connection lost")
                raise
        self._log(
            "device_connected",
            device=device.name,
            device_id=device.device_id,
            peer=peer,
            tools=sorted(conn.tools),
            mcp_tools=sorted(conn.federated) or None,
            info=conn.info,
        )
        self._audit_unknown(conn, unknown_tool_names(reported, ENGINE_TOOLS), kind="builtin")
        self._audit_unknown(conn, unknown_tool_names(unknown_scope, frozenset()), kind="federated_scope")
        self._tools_changed()
        return conn

    def _audit_unknown(self, conn: AgentConnection, names: list[str], *, kind: str) -> None:
        """Record tools the agent offers that this gateway does not know, once per tool per connection.

        The tools were already dropped; this only makes the mismatch visible (usually an agent newer
        than the gateway). The device's known tools are unaffected.
        """
        fresh = [n for n in names if (kind, n) not in conn.unknown_audited]
        if not fresh:
            return
        room = max(_MAX_UNKNOWN_TRACKED - len(conn.unknown_audited), 0)
        shown = fresh[:room]
        if shown:
            conn.unknown_audited.update((kind, n) for n in shown)
            self._log(
                "device_tool_unknown",
                device=conn.device.name,
                device_id=conn.device.device_id,
                kind=kind,
                tools=shown,
            )
        if len(shown) < len(fresh) and not conn.unknown_overflowed:
            # The memory bound is reached: stop remembering, and say so once for this connection.
            conn.unknown_overflowed = True
            self._log(
                "device_tool_unknown",
                device=conn.device.name,
                device_id=conn.device.device_id,
                kind=kind,
                tracking_full=True,
            )

    # ------------------------------------------------------------- traffic

    async def _serve(self, conn: AgentConnection) -> str:
        async for raw in conn.ws:
            try:
                msg = decode(raw)
            except ProtocolError as exc:
                await conn.reject("protocol", str(exc))
                return f"protocol error: {exc}"
            conn.last_seen = time.monotonic()
            self._last_seen_wall[conn.device.device_id] = time.time()
            kind = msg["type"]
            if kind == "heartbeat":
                continue
            if kind == "started":
                self._on_started(conn, msg)
            elif kind == "result":
                pending = conn.pending.get(str(msg.get("request_id")))
                if pending is not None and not pending.future.done():
                    pending.future.set_result(msg)
            elif kind == "tools":
                # The agent's MCP tools changed mid-session; validated exactly as at the handshake.
                unknown_scope = []
                federated = tools_from_wire(
                    msg.get("federated"), reserved=RESERVED_TOOL_NAMES, unknown_scope=unknown_scope
                )
                changed = federated != conn.federated
                conn.federated = federated
                if changed:
                    self._tools_changed()
                self._log(
                    "device_tools_changed",
                    device=conn.device.name,
                    device_id=conn.device.device_id,
                    mcp_tools=sorted(conn.federated),
                )
                self._audit_unknown(conn, unknown_tool_names(unknown_scope, frozenset()), kind="federated_scope")
            elif kind == "policy":
                # A drive came or went (filesystem.drives). For display only: the device enforces its policy.
                if isinstance(msg.get("policy"), dict):
                    conn.policy = msg["policy"]
                    self._log(
                        "device_drives_changed",
                        device=conn.device.name,
                        device_id=conn.device.device_id,
                        drives=conn.policy.get("connected_drives"),
                    )
            elif kind == "remote_desktop" and FEATURE_REMOTE_DESKTOP in conn.features:
                if self.on_remote_desktop is not None:
                    self.on_remote_desktop(conn, msg)
            elif kind == "event" and msg.get("event") == "exited":
                fields = {k: msg.get(k) for k in ("session_id", "pid", "command", "exit_code", "timed_out")}
                self._log("exited", tool="session", device=conn.device.name, success=msg.get("success"), **fields)
            else:
                await conn.reject("protocol", f"unexpected message {kind!r}")
                return f"unexpected message {kind!r}"
        return "closed by agent"

    def _on_started(self, conn: AgentConnection, msg: dict[str, Any]) -> None:
        pending = conn.pending.get(str(msg.get("request_id")))
        if pending is None or pending.call is None:
            return
        fields = msg.get("fields") if isinstance(msg.get("fields"), dict) else {}
        try:
            pending.call.mark_started(**{str(k): v for k, v in fields.items() if k not in _RESERVED_AUDIT_KEYS})
        except AuditError as exc:
            print(f"[computer] could not audit remote start: {exc}", file=sys.stderr, flush=True)

    async def _answers(self, conn: AgentConnection) -> bool:
        """Whether an established connection still answers a ping in time."""

        async def ping() -> None:
            pong = await conn.ws.ping()
            await pong

        try:
            await asyncio.wait_for(ping(), self.takeover_probe_seconds)
        except (TimeoutError, ConnectionClosed, OSError):
            return False
        return True

    async def answers(self, name: str) -> bool:
        """Whether the device named ``name`` is connected and answers a ping now.

        A computer that fell asleep or lost its network stays in the table until its heartbeats are
        missed. A connection that does not answer is left alone: it may only be slow, and its calls
        still running.
        """
        conn = self.connection(name)
        return conn is not None and await self._answers(conn)

    def heard_since(self, name: str, moment: float) -> bool:
        """Whether the device is connected and has connected or sent anything after ``moment`` (time.monotonic)."""
        conn = self.connection(name)
        return conn is not None and conn.last_seen > moment

    def _drop(self, conn: AgentConnection, reason: str) -> None:
        if conn.dropped:
            return
        conn.dropped = True
        if self._connections.get(conn.device.device_id) is conn:
            del self._connections[conn.device.device_id]
            self._tools_changed()
        for pending in conn.pending.values():
            if not pending.future.done():
                pending.future.set_exception(DeviceUnavailable(f"Device '{conn.device.name}' disconnected."))
        self._log("device_disconnected", device=conn.device.name, device_id=conn.device.device_id, reason=reason)
        self._save_last_seen()

    def add_tools_listener(self, listener: Callable[[], None]) -> None:
        """Call ``listener`` whenever the set of tools offered by connected devices changes."""
        self._tools_listeners.append(listener)

    def _tools_changed(self) -> None:
        for listener in self._tools_listeners:
            try:
                listener()
            except Exception as exc:  # noqa: BLE001 -- a listener must never break the hub
                print(f"[computer] tool change listener failed: {exc}", file=sys.stderr, flush=True)

    def _disconnect(self, conn: AgentConnection, code: str, message: str) -> None:
        """Make the device unusable now; finish the close handshake in the background."""
        self._drop(conn, message)
        task = asyncio.create_task(conn.reject(code, message))
        self._background.add(task)
        task.add_done_callback(self._background.discard)

    # ------------------------------------------------------------- monitor

    async def _monitor(self) -> None:
        problem: str | None = None
        while True:
            await asyncio.sleep(MONITOR_INTERVAL_SECONDS)
            try:
                self._check_connections()
                if self._grant_watcher is not None:
                    self._grant_watcher.poll()
            except Exception as exc:  # noqa: BLE001 -- the monitor must outlive any one bad pass
                if str(exc) != problem:  # once per problem, not twice a second
                    problem = str(exc)
                    print(f"[computer] device monitor: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            else:
                problem = None
            if self._connections and time.monotonic() - self._last_seen_saved >= LAST_SEEN_SAVE_SECONDS:
                self._save_last_seen()

    # ------------------------------------------------------- last seen

    def _load_last_seen(self) -> dict[str, float]:
        try:
            data = json.loads(self.last_seen_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError) as exc:
            print(f"[computer] ignoring unreadable {self.last_seen_path}: {exc}", file=sys.stderr, flush=True)
            return {}
        if not isinstance(data, dict):
            return {}
        return {
            str(k): float(v)
            for k, v in data.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
        }

    def _save_last_seen(self) -> None:
        """Best effort: a full disk or read-only state directory must never break the hub."""
        self._last_seen_saved = time.monotonic()
        tmp = self.last_seen_path.with_name(f".{self.last_seen_path.name}.{os.getpid()}.tmp")
        try:
            tmp.write_text(json.dumps(self._last_seen_wall, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.last_seen_path)
        except OSError as exc:
            with contextlib.suppress(OSError):
                tmp.unlink()
            print(f"[computer] could not save {self.last_seen_path}: {exc}", file=sys.stderr, flush=True)

    def _check_connections(self) -> None:
        """Drop connections whose device was revoked or stopped sending heartbeats; notice changed scopes."""
        try:
            self.registry.refresh()
            readable = True
        except (RegistryError, OSError) as exc:
            # Revocations cannot be seen right now; lost heartbeats still can.
            readable = False
            unreadable = exc
        now = time.monotonic()
        for conn in list(self._connections.values()):
            record = self.registry.get(conn.device.device_id) if readable else conn.device
            if record is None or not record.active:
                self._log("device_revoked", device=conn.device.name, device_id=conn.device.device_id)
                self._disconnect(conn, "revoked", "device has been revoked")
            elif now - conn.last_seen > self.heartbeat_seconds * 3:
                self._log("device_heartbeat_lost", device=conn.device.name, device_id=conn.device.device_id)
                self._disconnect(conn, "heartbeat", "no heartbeat received")
            elif readable:
                self._note_scopes(conn, record)
            else:
                self._end_clipboard(conn, None)
        if not readable:
            raise RegistryError(f"device registry unreadable: {unreadable}")

    def _log(self, event: str, **fields: Any) -> None:
        try:
            self.audit.record(event, **fields)
        except AuditError as exc:
            print(f"[computer] could not audit {event}: {exc}", file=sys.stderr, flush=True)
