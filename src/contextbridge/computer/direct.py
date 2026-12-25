"""Direct device-to-device transfers: the data plane (design and threat model: docs/p2p-transfers.md).

The gateway stays the control plane. For one file it begins (or resumes) an upload session on the
receiving device, then hands both devices a single-use **ticket** over their authenticated gateway
sessions:

1. ``direct_prepare(ticket)`` on the source: checks the ticket and the file (path allowed, same version),
   makes an ephemeral TLS client certificate, returns it.
2. ``direct_listen(ticket, source_certificate)`` on the receiver: checks the ticket and that the upload
   session is the caller's, makes an ephemeral server certificate, listens on one random port per allowed
   private address (never a wildcard or public address) for **one** connection or 60 s, returns the
   endpoints and its certificate.
3. ``direct_send(ticket, endpoints, receiver_certificate)`` on the source: connects with TLS 1.3, each side
   trusting **only** the other's pinned ephemeral certificate (mutual TLS, no CAs); then each side signs
   both certificate hashes with its **enrolled device key**, which the other verifies against the key the
   gateway put in the ticket. Only then does data flow: frames of ``{offset, length, sha256}`` and bytes,
   written by the receiver through the existing upload session (same owner, offsets, limits, checksums).
4. ``direct_renew_source`` / ``direct_renew_receiver`` renew each side's **lease** (``LEASE_SECONDS``). The
   gateway renews only after re-authorizing the caller; a side whose lease lapses (revocation, a gateway
   that went away, a lost connection to it) stops on its own, and every frame is checked against the lease
   before it is sent or written.
5. ``direct_abort`` stops a transfer. It is a gateway operation, not the caller's, so it still works after
   the caller's credential is revoked. It reports ``fenced: true`` only once the stream has really stopped.
   While a direct session holds an upload, the receiver refuses relay writes, commit and cancel for it
   (**receiver-side fencing**), so the relay can never write alongside a direct stream. The gateway alone
   commits.

Both signatures cover the SHA-256 of the whole canonical ticket (devices, keys, file version, upload
session, owner, operation, expiry), so the two devices provably act on the same authorization.

Each failure has a ``failure`` kind: ``connectivity`` (the gateway may fall back to the relay) or
``authentication``, ``integrity``, ``authorization`` (it must not).

Each device runs this on its own event-loop thread, so the engine's synchronous tool handlers can start
and stop listeners and transfers whatever thread they run on.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import datetime
import hashlib
import ipaddress
import json
import os
import re
import ssl
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .audit import CallAudit, bind_call, current_call, unbind_call
from .files import FileOperationError
from .policy import PolicyViolation

DIRECT_TOOLS = frozenset({
    "direct_prepare", "direct_listen", "direct_send", "direct_status", "direct_abort",
    "direct_renew_source", "direct_renew_receiver",
})
OPERATION = "copy_file"
TICKET_SECONDS = 60
LEASE_SECONDS = 10.0
WATCH_SECONDS = 0.5
LISTEN_SECONDS = 60
CONNECT_TIMEOUT = 3.0
HANDSHAKE_TIMEOUT = 10.0
IDLE_TIMEOUT = 30.0
MAX_HEADER = 4096
CONTEXT = b"contextbridge-direct-v1"
TAILSCALE_NETWORKS = (ipaddress.ip_network("100.64.0.0/10"), ipaddress.ip_network("fd7a:115c:a1e0::/48"))
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class DirectRefused(PolicyViolation):
    """A direct transfer this device will not take part in (ticket, policy, lease); audited as denied."""

    failure = "authorization"


class DirectAuthFailed(DirectRefused):
    """The peer did not prove it is the device the ticket names."""

    failure = "authentication"


class DirectFailed(FileOperationError):
    """A direct transfer that could not be done (network, peer went away); the gateway may fall back."""

    failure = "connectivity"


class DirectIntegrity(DirectFailed):
    """Damaged, malformed or out-of-order data, or a source file that changed; never retried on the relay."""

    failure = "integrity"


ACTIVE = frozenset({"prepared", "listening", "connecting", "connected", "streaming"})


def failure_kind(exc: BaseException) -> str:
    """How a failure is classified; anything not plainly a network problem is not one (fails closed)."""
    kind = getattr(exc, "failure", None)
    if isinstance(kind, str):
        return kind
    if isinstance(exc, ssl.SSLError):
        return "authentication"
    if isinstance(exc, PolicyViolation):
        return "authorization"
    if isinstance(exc, asyncio.LimitOverrunError):
        return "integrity"
    if isinstance(exc, (asyncio.IncompleteReadError, ConnectionError, TimeoutError, OSError)):
        return "connectivity"
    return "integrity"


# ------------------------------------------------------------------ networks


def parse_networks(raw: Any, *, tailscale: bool) -> tuple[Any, ...]:
    """The private networks a device may listen on and connect to; anything public is a config error."""
    if raw is None:
        raw = []
    if not isinstance(raw, list) or not all(isinstance(n, str) for n in raw):
        raise PolicyViolation("direct_transfers.networks must be a list of CIDR networks")
    networks = []
    for text in raw:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise PolicyViolation(f"direct_transfers.networks: {text!r} is not a network ({exc})") from None
        in_tailscale = any(network.subnet_of(t) for t in TAILSCALE_NETWORKS if t.version == network.version)
        if not (network.is_private or in_tailscale) or network.prefixlen == 0:
            raise PolicyViolation(f"direct_transfers.networks: {text} is not a private network")
        if in_tailscale and not tailscale:
            raise PolicyViolation(f"direct_transfers.networks: {text} is a Tailscale range; set tailscale: true")
        networks.append(network)
    return tuple(networks)


def transport_for(address: str, networks: tuple[Any, ...], *, tailscale: bool) -> str | None:
    """``direct_lan`` or ``direct_tailscale`` for an address this device may use, else None."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return None
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return None
    if any(ip in t for t in TAILSCALE_NETWORKS if t.version == ip.version):
        return "direct_tailscale" if tailscale else None
    if not ip.is_private:
        return None  # never a public address, whatever the configuration says
    if any(ip in n for n in networks if n.version == ip.version):
        return "direct_lan"
    return None


def local_addresses() -> list[str]:
    """This machine's interface addresses (IPv4 and IPv6, without scope ids)."""
    import socket

    import psutil

    found: list[str] = []
    for entries in psutil.net_if_addrs().values():
        for entry in entries:
            if entry.family in (socket.AF_INET, socket.AF_INET6) and entry.address:
                found.append(entry.address.split("%", 1)[0])
    return list(dict.fromkeys(found))


# ------------------------------------------------------------------ certificates and signatures


def ephemeral_certificate(name: str) -> tuple[str, str]:
    """A fresh EC P-256 key and self-signed certificate valid for ten minutes: (cert PEM, key PEM)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(minutes=10))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")
    return cert_pem, key_pem


def certificate_hash(pem: str) -> str:
    """SHA-256 of a PEM certificate's DER bytes."""
    if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem:
        raise DirectRefused("A peer certificate is missing or malformed.")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def _tls_context(*, server: bool, own: tuple[str, str], peer_pem: str) -> ssl.SSLContext:
    """TLS 1.3 trusting only ``peer_pem`` and presenting ``own``; no CAs, no host names."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=peer_pem)
    # load_cert_chain reads files: write the ephemeral pair to a private folder only for that call.
    folder = tempfile.mkdtemp(prefix="cb-direct-")
    try:
        certfile, keyfile = Path(folder) / "c.pem", Path(folder) / "k.pem"
        for path, text in ((certfile, own[0]), (keyfile, own[1])):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(text)
        ctx.load_cert_chain(certfile, keyfile)
    finally:
        for name in ("c.pem", "k.pem"):
            with contextlib.suppress(OSError):
                (Path(folder) / name).unlink()
        with contextlib.suppress(OSError):
            os.rmdir(folder)
    return ctx


def ticket_digest(ticket: dict[str, Any]) -> str:
    """SHA-256 of the canonical ticket: what both devices sign, so they provably agree on all of it."""
    canonical = json.dumps(ticket, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def owner_digest(owner: str | None) -> str:
    """How a ticket names the upload's owner without carrying the owner key itself."""
    return hashlib.sha256(f"contextbridge-direct-owner\n{owner or ''}".encode()).hexdigest()


def transcript(ticket: dict[str, Any], role: str, source_hash: str, receiver_hash: str) -> bytes:
    """What ``role`` signs: the whole ticket (by digest), its role and both TLS certificates."""
    return b"\n".join([
        CONTEXT, ticket["ticket_id"].encode(), ticket_digest(ticket).encode(), role.encode(),
        source_hash.encode(), receiver_hash.encode(),
    ])


def verify_signature(public_key: str, signature: str, payload: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key, validate=True))
        key.verify(base64.b64decode(signature, validate=True), payload)
    except (InvalidSignature, ValueError, TypeError):
        return False
    return True


# ------------------------------------------------------------------ tickets


def check_ticket(ticket: Any, role: str, device_id: str) -> dict[str, Any]:
    """The ticket, if it is well formed, current, and names this device in ``role``; else refused."""
    if not isinstance(ticket, dict):
        raise DirectRefused("The transfer ticket is malformed.")
    ticket_id = ticket.get("ticket_id")
    expires = ticket.get("expires_at")
    if not isinstance(ticket_id, str) or not _HEX32.match(ticket_id):
        raise DirectRefused("The transfer ticket id is malformed.")
    if ticket.get("operation") != OPERATION:
        raise DirectRefused("The transfer ticket is for an operation this device does not do.")
    try:
        ticket_digest(ticket)
    except (TypeError, ValueError):
        raise DirectRefused("The transfer ticket is malformed.") from None
    now = time.time()
    if not isinstance(expires, (int, float)) or not (now < expires <= now + TICKET_SECONDS + 5):
        raise DirectRefused("The transfer ticket has expired (or claims too long a life).")
    for side in ("source", "receiver"):
        part = ticket.get(side)
        if not isinstance(part, dict) or not isinstance(part.get("device_id"), str) or not isinstance(part.get("public_key"), str):
            raise DirectRefused(f"The transfer ticket's {side} is malformed.")
    if ticket[role]["device_id"] != device_id:
        raise DirectRefused(f"The transfer ticket names another device as the {role}.")
    if ticket["source"]["device_id"] == ticket["receiver"]["device_id"]:
        raise DirectRefused("A direct transfer needs two different devices.")
    source, receiver = ticket["source"], ticket["receiver"]
    if not isinstance(source.get("path"), str) or not isinstance(source.get("size"), int) or source["size"] < 0:
        raise DirectRefused("The transfer ticket's file is malformed.")
    if not isinstance(source.get("modified_ns"), int) or not isinstance(source.get("sha256"), str) or not _HEX64.match(source["sha256"]):
        raise DirectRefused("The transfer ticket's file version is malformed.")
    if not isinstance(receiver.get("transfer_id"), str) or not _HEX32.match(receiver["transfer_id"]):
        raise DirectRefused("The transfer ticket's upload is malformed.")
    if not isinstance(receiver.get("owner"), str) or not _HEX64.match(receiver["owner"]):
        raise DirectRefused("The transfer ticket's owner is malformed.")
    return ticket


# ------------------------------------------------------------------ the service


@dataclass
class Session:
    ticket: dict[str, Any]
    role: str
    state: str = "prepared"  # prepared, listening, connecting, connected, streaming, done, failed, aborted
    error: str = ""
    failure: str = ""  # connectivity, authentication, integrity, authorization (see failure_kind)
    lease_until: float = field(default_factory=lambda: time.monotonic() + LEASE_SECONDS)
    bytes: int = 0
    transport: str | None = None
    own: tuple[str, str] | None = field(default=None, repr=False)
    peer_pem: str = field(default="", repr=False)
    servers: list[asyncio.AbstractServer] = field(default_factory=list, repr=False)
    task: asyncio.Task | None = field(default=None, repr=False)
    writer: asyncio.StreamWriter | None = field(default=None, repr=False)
    connected: bool = False
    call: CallAudit | None = field(default=None, repr=False)
    created: float = field(default_factory=time.time)

    def public(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket["ticket_id"], "role": self.role, "state": self.state, "bytes": self.bytes,
            "transport": self.transport, **({"error": self.error} if self.error else {}),
            **({"failure": self.failure} if self.failure else {}),
        }

    def fail(self, exc: BaseException | str, kind: str | None = None) -> None:
        if self.state in ("aborted", "done", "failed"):
            return
        error = exc if isinstance(exc, str) else (str(exc) or type(exc).__name__)
        kind = kind or ("connectivity" if isinstance(exc, str) else failure_kind(exc))
        if kind == "connectivity" and time.monotonic() >= self.lease_until:
            # The peer stopped because the lease lapsed there too: that, not the network, is the cause.
            kind, error = "authorization", f"The gateway stopped renewing this transfer's lease ({error})."
        self.state, self.error, self.failure = "failed", error[:300], kind

    def check_lease(self) -> None:
        if time.monotonic() >= self.lease_until:
            raise DirectRefused("The gateway stopped renewing this transfer's lease.")


async def _read_message(reader: asyncio.StreamReader, timeout: float) -> dict[str, Any]:
    line = await asyncio.wait_for(reader.readuntil(b"\n"), timeout)
    if len(line) > MAX_HEADER:
        raise DirectIntegrity("A peer message was too long.")
    try:
        message = json.loads(line)
    except ValueError:
        raise DirectIntegrity("A peer message was not valid JSON.") from None
    if not isinstance(message, dict):
        raise DirectIntegrity("A peer message was malformed.")
    return message


def _send_message(writer: asyncio.StreamWriter, message: dict[str, Any]) -> None:
    writer.write(json.dumps(message, separators=(",", ":")).encode() + b"\n")


class DirectService:
    """This device's part in direct transfers: tickets, listeners and streams on a private event loop."""

    def __init__(
        self,
        engine: Any,
        *,
        device_id: str,
        sign: Callable[[bytes], str],
        log: Callable[..., None] | None = None,
        addresses: Callable[[], list[str]] = local_addresses,
    ) -> None:
        self.engine = engine
        self.policy = engine.policy
        self.device_id = device_id
        self.sign = sign
        self.log = log or (lambda event, **fields: None)
        self.addresses = addresses
        self._sessions: dict[tuple[str, str], Session] = {}
        self._used: dict[tuple[str, str], float] = {}
        self._writing: dict[str, str] = {}  # transfer_id -> ticket_id of the receiver session that holds it
        self._lock = threading.Lock()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="contextbridge-direct", daemon=True)
        self._thread.start()
        asyncio.run_coroutine_threadsafe(self._start_watch(), self._loop).result(5)

    async def _start_watch(self) -> None:
        self._loop.create_task(self._watch())

    async def _watch(self) -> None:
        """Stop every session whose lease lapsed: the gateway went away or stopped authorizing it."""
        while True:
            await asyncio.sleep(WATCH_SECONDS)
            now = time.monotonic()
            with self._lock:
                expired = [s for s in self._sessions.values() if s.state in ACTIVE and now >= s.lease_until]
            for session in expired:
                session.fail("The gateway stopped renewing this transfer's lease.", "authorization")
                self.log("direct_lease_expired", ticket=_digest(session.ticket["ticket_id"]), role=session.role)
                await self._abort(session, log=False)

    # ---------------------------------------------------------- plumbing

    def _run(self, coro: Any, timeout: float = 30.0) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout)

    def _claim(self, ticket: dict[str, Any], role: str) -> None:
        """Each ticket is used once per role: a replayed ticket is refused even before it expires."""
        key = (ticket["ticket_id"], role)
        now = time.time()
        with self._lock:
            self._used = {k: v for k, v in self._used.items() if v > now}
            if key in self._used:
                raise DirectRefused("This transfer ticket was already used.")
            self._used[key] = float(ticket["expires_at"]) + 5

    def _session(self, ticket_id: Any, role: str | None = None) -> Session:
        with self._lock:
            for (tid, r), session in self._sessions.items():
                if tid == ticket_id and (role is None or r == role):
                    return session
        raise DirectRefused("No direct transfer with that ticket on this device.")

    def holds(self, transfer_id: Any) -> bool:
        """True while a direct receiver session may still write ``transfer_id`` (receiver-side fencing)."""
        with self._lock:
            return transfer_id in self._writing

    def fence(self, transfer_id: Any) -> None:
        """Refuse a relay write, commit or cancel of an upload a direct session still holds."""
        if self.holds(transfer_id):
            raise DirectRefused("A direct transfer still holds this upload; it must be stopped first.")

    def _release(self, session: Session) -> None:
        if session.role != "receiver":
            return
        transfer_id = session.ticket["receiver"]["transfer_id"]
        with self._lock:
            if self._writing.get(transfer_id) == session.ticket["ticket_id"]:
                del self._writing[transfer_id]

    def _networks(self) -> tuple[Any, ...]:
        return self.policy.direct_networks

    def _transport(self, address: str) -> str | None:
        return transport_for(address, self._networks(), tailscale=self.policy.direct_tailscale)

    def release(self) -> bool:
        """Stop and forget every direct transfer. True once nothing more can be sent or written for any."""
        with self._lock:
            sessions = list(self._sessions.items())
        stopped = True
        for key, session in sessions:
            try:
                if not self._run(self._abort(session), timeout=15):
                    stopped = False
                    continue
            except Exception:  # noqa: BLE001 -- not confirmed stopped is reported, never assumed
                stopped = False
                continue
            with self._lock:
                self._sessions.pop(key, None)
        return stopped

    def shutdown(self) -> None:
        with self._lock:
            sessions = list(self._sessions.values())
        for session in sessions:
            with contextlib.suppress(Exception):
                self._run(self._abort(session), timeout=5)
        with contextlib.suppress(Exception):
            self._run(self._cancel_all(), timeout=5)
        self._loop.call_soon_threadsafe(self._loop.stop)

    async def _cancel_all(self) -> None:
        """Cancel what is left on the loop (listener timers), so nothing is pending when it stops."""
        me = asyncio.current_task()
        tasks = [t for t in asyncio.all_tasks() if t is not me]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # ---------------------------------------------------------- tools

    def prepare(self, ticket: Any) -> dict[str, Any]:
        """Source: check the ticket and the file, make the ephemeral client certificate."""
        ticket = check_ticket(ticket, "source", self.device_id)
        source = ticket["source"]
        path = self.policy.resolve(source["path"])
        st = path.stat()
        if not path.is_file() or st.st_mtime_ns != source["modified_ns"] or st.st_size != source["size"]:
            raise DirectRefused(f"{source['path']} is not the version the gateway checked; it changed.")
        self._claim(ticket, "source")
        session = Session(ticket, "source", own=ephemeral_certificate("source"))
        with self._lock:
            self._sessions[(ticket["ticket_id"], "source")] = session
        self.log("direct_prepared", ticket=_digest(ticket["ticket_id"]), path=str(path), size=source["size"])
        return {"certificate": session.own[0], "protocol": 1}

    def listen(self, ticket: Any, source_certificate: Any) -> dict[str, Any]:
        """Receiver: check the ticket and the upload session, listen once on private addresses."""
        ticket = check_ticket(ticket, "receiver", self.device_id)
        certificate_hash(source_certificate)
        receiver = ticket["receiver"]
        status = self.engine.uploads.status(receiver["transfer_id"])  # refused unless the caller owns it
        if status["size"] != ticket["source"]["size"]:
            raise DirectRefused("The upload session does not match the ticket's file size.")
        call = current_call()
        claim = (call.owner_claim or call.transfer_owner) if call is not None else None
        if owner_digest(claim) != receiver["owner"]:
            raise DirectRefused("The transfer ticket names another owner for this upload.")
        endpoints = [a for a in self.addresses() if self._transport(a)]
        if not endpoints:
            return {"endpoints": [], "reason": "This device has no address in its allowed direct-transfer networks."}
        self._claim(ticket, "receiver")
        with self._lock:
            if receiver["transfer_id"] in self._writing:
                raise DirectRefused("Another direct transfer already holds this upload.")
            self._writing[receiver["transfer_id"]] = ticket["ticket_id"]
        session = Session(
            ticket, "receiver", own=ephemeral_certificate("receiver"), peer_pem=source_certificate,
            call=None if call is None else CallAudit(
                call.log, call.request_id, "direct_listen", call.client, device=call.device, started=True,
                scopes=call.scopes, transfer_owner=call.transfer_owner, owner_claim=call.owner_claim,
            ),
        )
        with self._lock:
            self._sessions[(ticket["ticket_id"], "receiver")] = session
        try:
            bound = self._run(self._listen(session, endpoints))
        except BaseException:
            session.fail("Could not listen.", "connectivity")
            self._release(session)
            raise
        if not bound:
            session.fail("Could not listen on any allowed address.", "connectivity")
            self._release(session)
            return {"endpoints": [], "reason": "Could not listen on any allowed address."}
        self.log("direct_listen_opened", ticket=_digest(ticket["ticket_id"]), endpoints=bound)
        return {"endpoints": bound, "certificate": session.own[0], "protocol": 1}

    def send(self, ticket_id: Any, endpoints: Any, receiver_certificate: Any) -> dict[str, Any]:
        """Source: connect to the receiver and stream the file in the background."""
        session = self._session(ticket_id, "source")
        if session.state != "prepared":
            raise DirectRefused("This direct transfer was already started.")
        if time.time() >= session.ticket["expires_at"]:
            raise DirectRefused("The transfer ticket has expired.")
        certificate_hash(receiver_certificate)
        if not isinstance(endpoints, list):
            raise DirectRefused("The receiver's endpoints are malformed.")
        usable = []
        for ep in endpoints:
            well_formed = isinstance(ep, dict) and isinstance(ep.get("address"), str) and isinstance(ep.get("port"), int)
            if well_formed and self._transport(ep["address"]) and 0 < ep["port"] < 65536:  # only our allowed networks
                usable.append((ep["address"], ep["port"]))
        if not usable:
            reason = "None of the receiver's addresses is in this device's allowed networks."
            session.fail(reason, "connectivity")
            return {"started": False, "ticket_id": ticket_id, "reason": reason}
        session.check_lease()
        session.peer_pem = receiver_certificate
        session.state = "connecting"

        async def start() -> None:
            session.task = asyncio.get_running_loop().create_task(self._stream(session, usable))

        self._run(start())
        return {"started": True, "ticket_id": ticket_id}

    def status(self, ticket_id: Any) -> dict[str, Any]:
        return self._session(ticket_id).public()

    def renew(self, ticket_id: Any, role: str) -> dict[str, Any]:
        """Extend ``role``'s lease (the gateway re-authorized the caller) and report its state.

        An unknown ticket (this agent restarted, say) reports ``state: unknown`` so the gateway treats it
        as a lost connection. The receiver's lease is renewed only for the upload's owner.
        """
        try:
            session = self._session(ticket_id, role)
        except DirectRefused:
            return {"ticket_id": ticket_id, "role": role, "state": "unknown", "failure": "connectivity"}
        if role == "receiver":
            call = current_call()
            owner = call.transfer_owner if call is not None else None
            held = session.call.transfer_owner if session.call is not None else None
            if owner != held:
                raise DirectRefused("Only the upload's owner can renew this transfer.")
        if session.state in ACTIVE:
            session.lease_until = time.monotonic() + LEASE_SECONDS
        return session.public()

    def abort(self, ticket_id: Any) -> dict[str, Any]:
        """Stop a transfer. ``fenced`` is true only once nothing more can be sent or written for it."""
        try:
            session = self._session(ticket_id)
        except DirectRefused:
            return {"ticket_id": ticket_id, "aborted": True, "state": "unknown", "fenced": True}
        sessions = [s for (tid, _), s in list(self._sessions.items()) if tid == ticket_id] or [session]
        fenced = True
        for each in sessions:
            try:
                fenced = self._run(self._abort(each), timeout=15) and fenced
            except Exception:  # noqa: BLE001 -- not confirmed stopped is reported, never assumed
                fenced = False
        return {"aborted": True, **session.public(), "fenced": fenced}

    # ---------------------------------------------------------- receiver

    async def _listen(self, session: Session, addresses: list[str]) -> list[dict[str, Any]]:
        ctx = _tls_context(server=True, own=session.own, peer_pem=session.peer_pem)  # type: ignore[arg-type]

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            if session.connected or session.state in ("aborted", "failed", "done"):
                writer.close()  # one connection per ticket
                return
            session.connected = True
            for server in session.servers:
                server.close()  # no second connection, whatever happens next
            session.writer = writer
            session.task = asyncio.current_task()
            try:
                await self._receive(session, reader, writer)
            except asyncio.CancelledError:
                if session.state in ACTIVE:
                    session.state = "aborted"
                raise
            except Exception as exc:  # noqa: BLE001 -- any failure ends this transfer
                if session.state != "aborted":
                    session.fail(exc)
                    self.log("direct_peer_refused", ticket=_digest(session.ticket["ticket_id"]),
                             reason=session.error, failure=session.failure)
            finally:
                writer.close()
                self._release(session)

        bound = []
        for address in addresses:
            try:
                server = await asyncio.start_server(handle, address, 0, ssl=ctx, ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
            except OSError:
                continue
            session.servers.append(server)
            bound.append({"address": address, "port": server.sockets[0].getsockname()[1]})
        if not bound:
            return []
        session.state = "listening"

        async def close_unused() -> None:
            await asyncio.sleep(LISTEN_SECONDS)
            if not session.connected:
                for server in session.servers:
                    server.close()
                if session.state == "listening":
                    session.fail("No peer connected in time.", "connectivity")
                self._release(session)

        self._loop.create_task(close_unused())
        return bound

    async def _receive(self, session: Session, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ticket = session.ticket
        peer_cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        source_hash = hashlib.sha256(peer_cert).hexdigest()
        receiver_hash = certificate_hash(session.own[0])  # type: ignore[index]
        if source_hash != certificate_hash(session.peer_pem):
            raise DirectAuthFailed("The peer presented another certificate.")
        hello = await _read_message(reader, HANDSHAKE_TIMEOUT)
        if hello.get("t") != "hello" or hello.get("role") != "source" or hello.get("ticket_id") != ticket["ticket_id"]:
            raise DirectAuthFailed("The peer's greeting does not match the ticket.")
        payload = transcript(ticket, "source", source_hash, receiver_hash)
        if not verify_signature(ticket["source"]["public_key"], str(hello.get("signature", "")), payload):
            raise DirectAuthFailed("The peer is not the source device named in the ticket.")
        session.check_lease()
        transfer_id = ticket["receiver"]["transfer_id"]
        binding = bind_call(session.call) if session.call is not None else None
        try:
            received = self.engine.uploads.status(transfer_id)["received"]
            own_sig = self.sign(transcript(ticket, "receiver", source_hash, receiver_hash))
            _send_message(writer, {
                "t": "hello", "role": "receiver", "ticket_id": ticket["ticket_id"], "signature": own_sig,
                "offset": received, "chunk": self.policy.max_write_bytes,
            })
            await writer.drain()
            session.state, session.transport = "streaming", self._transport(writer.get_extra_info("sockname")[0])
            self.log("direct_peer_authenticated", ticket=_digest(ticket["ticket_id"]), transport=session.transport)
            while True:
                header = await _read_message(reader, IDLE_TIMEOUT)
                if header.get("t") == "end":
                    if received != ticket["source"]["size"]:
                        raise DirectIntegrity("The source ended before the whole file arrived.")
                    session.state = "done"
                    self._release(session)  # before "done" goes out, so the gateway can commit at once
                    _send_message(writer, {"t": "done", "received": received})
                    await writer.drain()
                    self.log("direct_bytes", ticket=_digest(ticket["ticket_id"]), bytes=session.bytes)
                    return
                offset, length, digest = header.get("offset"), header.get("length"), header.get("sha256")
                if header.get("t") != "data" or not isinstance(offset, int) or not isinstance(length, int):
                    raise DirectIntegrity("Malformed data frame.")
                if not (0 < length <= self.policy.max_write_bytes):
                    raise DirectIntegrity("A data frame exceeds this device's write limit.")
                if offset != received:
                    raise DirectIntegrity("A data frame arrived out of order.")
                data = await asyncio.wait_for(reader.readexactly(length), IDLE_TIMEOUT)
                if hashlib.sha256(data).hexdigest() != digest:
                    raise DirectIntegrity("A data frame arrived damaged.")
                if session.state != "streaming":
                    raise DirectRefused("The transfer was stopped.")
                session.check_lease()  # enforced here, on the device, before every write
                result = self.engine.uploads.chunk(
                    transfer_id, offset, base64.b64encode(data).decode("ascii"), sha256=digest,
                )
                received = int(result["received"])
                session.bytes += length
                _send_message(writer, {"t": "ack", "received": received})
                await writer.drain()
        finally:
            if binding is not None:
                unbind_call(binding)

    # ---------------------------------------------------------- source

    async def _stream(self, session: Session, endpoints: list[tuple[str, int]]) -> None:
        ticket = session.ticket
        try:
            ctx = _tls_context(server=False, own=session.own, peer_pem=session.peer_pem)  # type: ignore[arg-type]
            reader = writer = None
            last_error = "no endpoint answered"
            tls_refused = False
            for address, port in endpoints:
                try:
                    reader, writer = await asyncio.wait_for(
                        asyncio.open_connection(address, port, ssl=ctx, server_hostname=None), CONNECT_TIMEOUT,
                    )
                    session.transport = self._transport(address)
                    break
                except ssl.SSLError as exc:
                    tls_refused, last_error = True, f"{address}:{port}: {type(exc).__name__}"
                except (OSError, TimeoutError) as exc:
                    last_error = f"{address}:{port}: {type(exc).__name__}"
            if writer is None or reader is None:
                if tls_refused:  # something answered but could not prove it is the receiver
                    raise DirectAuthFailed(f"The receiver's TLS identity did not verify ({last_error}).")
                raise DirectFailed(f"Could not reach the receiver ({last_error}).")
            session.writer, session.state = writer, "connected"
            source_hash = certificate_hash(session.own[0])  # type: ignore[index]
            receiver_hash = hashlib.sha256(writer.get_extra_info("ssl_object").getpeercert(binary_form=True)).hexdigest()
            if receiver_hash != certificate_hash(session.peer_pem):
                raise DirectAuthFailed("The receiver presented another certificate.")
            _send_message(writer, {
                "t": "hello", "role": "source", "ticket_id": ticket["ticket_id"],
                "signature": self.sign(transcript(ticket, "source", source_hash, receiver_hash)),
            })
            await writer.drain()
            # TLS 1.3 checks the client certificate after the client considers the handshake done: no
            # data goes out until the receiver has proved who it is.
            hello = await _read_message(reader, HANDSHAKE_TIMEOUT)
            payload = transcript(ticket, "receiver", source_hash, receiver_hash)
            if hello.get("t") != "hello" or hello.get("role") != "receiver" or not verify_signature(
                ticket["receiver"]["public_key"], str(hello.get("signature", "")), payload,
            ):
                raise DirectAuthFailed("The peer is not the receiving device named in the ticket.")
            offset, chunk = hello.get("offset"), hello.get("chunk")
            if not isinstance(offset, int) or not isinstance(chunk, int) or not (0 <= offset <= ticket["source"]["size"]) or chunk < 1:
                raise DirectIntegrity("The receiver's greeting is malformed.")
            session.state = "streaming"
            source = ticket["source"]
            path = self.policy.resolve(source["path"])
            chunk = min(chunk, self.policy.max_read_bytes)
            with path.open("rb") as fh:
                if os.fstat(fh.fileno()).st_mtime_ns != source["modified_ns"]:
                    raise DirectIntegrity(f"{source['path']} changed since the transfer began.")
                fh.seek(offset)
                position = offset
                while position < source["size"]:
                    data = fh.read(min(chunk, source["size"] - position))
                    if not data:
                        raise DirectIntegrity(f"{source['path']} ended early.")
                    session.check_lease()
                    _send_message(writer, {
                        "t": "data", "offset": position, "length": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    })
                    writer.write(data)
                    await writer.drain()
                    ack = await _read_message(reader, IDLE_TIMEOUT)
                    if ack.get("t") != "ack" or ack.get("received") != position + len(data):
                        raise DirectIntegrity("The receiver did not acknowledge a frame.")
                    position = ack["received"]
                    session.bytes += len(data)
            _send_message(writer, {"t": "end"})
            await writer.drain()
            done = await _read_message(reader, IDLE_TIMEOUT)
            if done.get("t") != "done":
                raise DirectIntegrity("The receiver did not confirm the end of the transfer.")
            session.state = "done"
        except asyncio.CancelledError:
            if session.state in ACTIVE:
                session.state = "aborted"
            raise
        except Exception as exc:  # noqa: BLE001 -- any failure ends this transfer
            session.fail(exc)
        finally:
            if session.writer is not None:
                session.writer.close()

    async def _abort(self, session: Session, *, log: bool = True) -> bool:
        """Stop ``session``; True once its stream task has ended, so nothing more is sent or written."""
        if session.state in ACTIVE:
            session.state = "aborted"
        for server in session.servers:
            server.close()
        if session.writer is not None:
            session.writer.close()
        task = session.task
        if task is not None and not task.done() and task is not asyncio.current_task():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(task), 10)
        stopped = task is None or task.done() or task is asyncio.current_task()
        if stopped:
            self._release(session)
        if log:
            self.log("direct_aborted", ticket=_digest(session.ticket["ticket_id"]), role=session.role, fenced=stopped)
        return stopped


def _digest(ticket_id: str) -> str:
    return hashlib.sha256(ticket_id.encode()).hexdigest()[:16]
