"""Wake-on-LAN: wake an offline computer through another device on its network.

A computer that is asleep or powered off runs no agent, so the gateway cannot reach it. ``wake_device``
(a gateway tool) asks another device on the same LAN, a *relay*, to broadcast a Wake-on-LAN magic packet
for it, then can wait for the woken computer's agent to connect again.

Every layer must agree before a packet is sent:

* **The gateway's owner** lists each computer that may be woken, with its MAC address, the broadcast
  address to send to and the relays that may send for it (``wake.targets`` in ``computer.yaml``). The
  caller names only the device; the MAC, address and port always come from that config.
* **The relay's owner** opts in with ``wake.relay: true`` in its ``agent.yaml``. Its ``send_wake_packet``
  tool is never offered to MCP clients: only the gateway calls it, and only with a target's configured
  values. The relay checks them again (an adapter's MAC; a private or limited-broadcast IPv4 address;
  port 7 or 9), so even a compromised gateway can only make it send magic packets on private networks.
* **The caller** needs ``computer:execute`` on the computer being woken, the scope that already lets it
  shut that computer down or restart it, and that computer's registry record must hold it too.
* **The relay call** needs ``computer:execute`` in the relay's registry record and scope ceiling. It is
  made on the gateway's authority, not the caller's: the caller holds no grant on the relay, but the
  relay's owner and the gateway's owner both named it for this job. It is audited as the gateway's,
  with ``on_behalf_of`` naming the caller and ``target`` the computer being woken.

A user account's computer is a target under ``<account id>/<name>``, and its relays are that account's devices
too: no account's computer is ever woken through another's, the admin's included.

Each target can be sent at most :data:`SEND_LIMIT` wake requests per :data:`SEND_WINDOW_SECONDS`.

What Wake-on-LAN cannot do: the target's firmware and network adapter must have it enabled (on Linux
``ethtool -s <adapter> wol g``, made persistent; on Windows the adapter's "Wake on Magic Packet", with
Fast Startup off), the packet must reach the target's LAN segment (it does not cross routers or VPN
overlays such as Tailscale), and a computer that has frozen, crashed without restarting, or lost power
is not listening for it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ..ownership import ADMIN
from .audit import CallAudit, ComputerAuditLog, bind_call, mark_started, unbind_call
from .policy import ComputerPolicy, PolicyError, PolicyViolation
from .scopes import SCOPE_EXECUTE

WAKE_TOOL = "wake_device"
RELAY_TOOL = "send_wake_packet"
WAKE_PORTS = (7, 9)
DEFAULT_PORT = 9
LIMITED_BROADCAST = "255.255.255.255"
MAX_PACKETS = 5
PACKETS_PER_RELAY = 3
PACKET_INTERVAL_SECONDS = 0.1
MAX_RELAYS = 4
MAX_WAIT_SECONDS = 120.0
WAIT_POLL_SECONDS = 1.0
SEND_LIMIT = 6
SEND_WINDOW_SECONDS = 600.0

# The networks a relay will send to besides the limited broadcast: RFC 1918 and IPv4 link-local.
_PRIVATE_NETWORKS = tuple(
    ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
)
_MAC = re.compile(r"^[0-9A-Fa-f]{2}([:-]?)[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}$")
# Device names as the registry accepts them (remote/registry.py); "local" is the gateway itself.
_DEVICE_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_RESERVED_NAMES = frozenset({"local", "all", "gateway"})
_ACCOUNT_ID = re.compile(r"^acct_[0-9a-f]{16}$")
_TARGET_KEYS = frozenset({"mac", "broadcast", "port", "relays"})

NOT_YET_ONLINE = (
    "The wake packet was sent, but the computer has not connected yet. Starting up can take a few minutes: "
    "check list_devices, or call wake_device again with wait_seconds. If it never wakes, Wake-on-LAN may be "
    "turned off in its firmware or network adapter, or it may have frozen or lost power, which Wake-on-LAN "
    "cannot fix."
)


class WakeError(ValueError):
    """A wake request or packet could not be carried out; the message says why."""


# ------------------------------------------------------------------ values


def normalize_mac(value: Any) -> str:
    """``value`` as ``aa:bb:cc:dd:ee:ff``; a network adapter's own (unicast) address only."""
    if not isinstance(value, str) or not _MAC.match(value):
        raise WakeError("mac must be a network adapter's address: six hex bytes, such as e0:3f:49:7a:ad:e6")
    raw = bytes.fromhex(re.sub(r"[:-]", "", value))
    if raw[0] & 1:
        raise WakeError("mac is a multicast or broadcast address, not a network adapter's")
    if raw == bytes(6):
        raise WakeError("mac cannot be all zeros")
    return ":".join(f"{b:02x}" for b in raw)


def normalize_broadcast(value: Any) -> str:
    """``value`` as a dotted IPv4 address: 255.255.255.255, or an address on a private network."""
    try:
        if not isinstance(value, str):
            raise ValueError
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise WakeError("broadcast must be an IPv4 address, such as 10.0.0.255 or 255.255.255.255") from None
    if str(address) == LIMITED_BROADCAST:
        return LIMITED_BROADCAST
    if not any(address in network for network in _PRIVATE_NETWORKS):
        raise WakeError(
            "broadcast must be 255.255.255.255 or an address on a private network "
            "(10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or 169.254.0.0/16)"
        )
    return str(address)


def normalize_port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value not in WAKE_PORTS:
        raise WakeError(f"port must be one of {', '.join(map(str, WAKE_PORTS))}")
    return value


def magic_packet(mac: str) -> bytes:
    """The Wake-on-LAN magic packet for ``mac``: six 0xFF bytes, then the address 16 times (102 bytes)."""
    return b"\xff" * 6 + bytes.fromhex(normalize_mac(mac).replace(":", "")) * 16


# ------------------------------------------------------------------ the relay's side


def _udp_socket() -> socket.socket:
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def send_wake_packet(
    policy: ComputerPolicy,
    mac: str,
    *,
    broadcast: str = LIMITED_BROADCAST,
    port: int = DEFAULT_PORT,
    count: int = PACKETS_PER_RELAY,
) -> dict[str, Any]:
    """Broadcast ``count`` magic packets for ``mac`` to ``broadcast``:``port`` from this device.

    Only where the device's config opts in (``wake.relay``). Nothing is run: the packet is built here
    and sent from an ordinary UDP socket.
    """
    if not policy.wake_relay:
        raise PolicyViolation("this computer does not send wake packets (wake.relay)")
    mac = normalize_mac(mac)
    broadcast = normalize_broadcast(broadcast)
    port = normalize_port(port)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_PACKETS:
        raise WakeError(f"count must be 1 to {MAX_PACKETS}")
    packet = magic_packet(mac)
    mark_started(mac=mac, broadcast=broadcast, port=port, count=count)
    sent = 0
    try:
        with _udp_socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            for i in range(count):
                if i:
                    time.sleep(PACKET_INTERVAL_SECONDS)
                sock.sendto(packet, (broadcast, port))
                sent += 1
    except OSError as exc:
        raise WakeError(
            f"Could not send the wake packet to {broadcast}:{port} after {sent} of {count}: {exc.strerror or exc}"
        ) from None
    return {"mac": mac, "broadcast": broadcast, "port": port, "packets_sent": sent}


# ------------------------------------------------------------------ the gateway's config


@dataclass(frozen=True)
class WakeTarget:
    """A computer the gateway may wake, and how (``wake.targets.<device>`` in the gateway's config)."""

    device: str
    mac: str
    relays: tuple[str, ...]
    broadcast: str = LIMITED_BROADCAST
    port: int = DEFAULT_PORT
    account: str = ADMIN
    """Whose computer it is, and whose devices the relays are (ownership.py)."""


def target_key(device: str, account: str = ADMIN) -> str:
    """How ``wake.targets`` names a computer: the admin's by its name, a user's as ``<account id>/<name>``."""
    return device if account == ADMIN else f"{account}/{device}"


def load_wake_targets(cfg: Mapping[str, Any]) -> dict[str, WakeTarget]:
    """The ``wake.targets`` section of a gateway config. Anything unexpected is an error, never ignored."""
    section = cfg.get("wake")
    if section is None:
        return {}
    if not isinstance(section, dict):
        raise PolicyError("wake must be a mapping")
    targets = section.get("targets")
    if targets is None:
        return {}
    if not isinstance(targets, dict):
        raise PolicyError("wake.targets must map device names to their mac and relays")
    found: dict[str, WakeTarget] = {}
    for key, entry in targets.items():
        where = f"wake.targets.{key}"
        account, name = ADMIN, key
        if isinstance(key, str) and "/" in key:
            account, _, name = key.partition("/")
            if not _ACCOUNT_ID.match(account):
                raise PolicyError(f"{where}: write a user's device as <account id>/<name> (Accounts page)")
        if not isinstance(name, str) or not _DEVICE_NAME.match(name) or name in _RESERVED_NAMES:
            raise PolicyError(f"{where}: name an enrolled device (the gateway's own computer cannot be woken)")
        if not isinstance(entry, dict):
            raise PolicyError(f"{where} must be a mapping with mac and relays")
        unknown = sorted(str(k) for k in set(entry) - _TARGET_KEYS)
        if unknown:
            raise PolicyError(f"{where}: unknown setting(s) {', '.join(unknown)}; known: {', '.join(sorted(_TARGET_KEYS))}")
        try:
            mac = normalize_mac(entry.get("mac"))
            broadcast = normalize_broadcast(entry.get("broadcast", LIMITED_BROADCAST))
            port = normalize_port(entry.get("port", DEFAULT_PORT))
        except WakeError as exc:
            raise PolicyError(f"{where}: {exc}") from None
        relays = entry.get("relays")
        if not isinstance(relays, list) or not relays or not all(isinstance(r, str) for r in relays):
            raise PolicyError(f"{where}.relays must list the devices that may send its wake packet")
        if len(relays) > MAX_RELAYS:
            raise PolicyError(f"{where}.relays may list at most {MAX_RELAYS} devices")
        if len(set(relays)) != len(relays):
            raise PolicyError(f"{where}.relays lists a device twice")
        for relay in relays:
            if relay == name:
                raise PolicyError(f"{where}.relays: a computer cannot wake itself")
            if relay == "local" and account != ADMIN:
                raise PolicyError(f"{where}.relays: 'local' is the admin's; name devices of the same account")
            if relay != "local" and (not _DEVICE_NAME.match(relay) or relay in _RESERVED_NAMES):
                raise PolicyError(f"{where}.relays: {relay!r} is not a device name")
        found[key] = WakeTarget(name, mac, tuple(relays), broadcast, port, account)
    return found


# ------------------------------------------------------------------ the gateway's side


class Waker:
    """Wakes the configured targets through their relays (the gateway's ``wake_device`` tool).

    ``router`` is the gateway's :class:`~contextbridge.computer.server.DeviceRouter` (or anything with
    its ``device_allows``, ``connected``, ``check`` and ``call``).
    """

    def __init__(
        self,
        router: Any,
        audit: ComputerAuditLog,
        targets: Mapping[str, WakeTarget],
        *,
        clock: Callable[[], float] = time.monotonic,
        poll_seconds: float = WAIT_POLL_SECONDS,
    ) -> None:
        self.router = router
        self.audit = audit
        self.targets = dict(targets)
        self._clock = clock
        self._poll = poll_seconds
        self._sent: dict[str, deque[float]] = {}

    def wakeable(self, devices: frozenset[str] | None = None, account: str = ADMIN) -> frozenset[str]:
        """``account``'s targets among ``devices`` (None: all) whose registry record allows waking them."""
        return frozenset(
            t.device for t in self.targets.values()
            if t.account == account and (devices is None or t.device in devices)
            and self.router.device_allows(t.device, SCOPE_EXECUTE, account)
        )

    def _recent(self, device: str) -> deque[float]:
        sent = self._sent.setdefault(device, deque())
        cutoff = self._clock() - SEND_WINDOW_SECONDS
        while sent and sent[0] <= cutoff:
            sent.popleft()
        return sent

    async def wake(self, caller: Any, device: str, *, wait_seconds: float = 0) -> dict[str, Any]:
        """Wake ``device`` for ``caller`` (a :class:`~contextbridge.computer.copyjobs.Caller`).

        Raises :class:`PolicyViolation` when the caller or the device's registry record does not allow
        it, and :class:`WakeError` when it cannot be done (not set up, rate limited, no relay could send).
        """
        if not isinstance(device, str) or not device:
            raise WakeError("Name the device to wake (see list_devices).")
        if not caller.allows(device, SCOPE_EXECUTE):
            raise PolicyViolation(f"Not authorized to wake device '{device}' (needs {SCOPE_EXECUTE} there).")
        key = target_key(device, caller.account)
        target = self.targets.get(key) if "/" not in device else None
        if target is None or target.account != caller.account:
            raise WakeError(f"Device '{device}' is not set up to be woken (wake.targets in the gateway's config).")
        if not self.router.device_allows(device, SCOPE_EXECUTE, target.account):
            raise PolicyViolation(f"Device '{device}' is not authorized for '{WAKE_TOOL}' (needs {SCOPE_EXECUTE}).")
        try:
            wait = min(max(float(wait_seconds), 0.0), MAX_WAIT_SECONDS)
        except (TypeError, ValueError):
            raise WakeError("wait_seconds must be a number") from None
        if self.router.connected(device, target.account):
            return {"device": device, "state": "already_online", "online": True, "relays": []}
        recent = self._recent(key)
        if len(recent) >= SEND_LIMIT:
            raise WakeError(
                f"Device '{device}' was sent {SEND_LIMIT} wake requests in the last "
                f"{SEND_WINDOW_SECONDS / 60:g} minutes; wait before trying again."
            )
        mark_started(target=device, relays=list(target.relays))
        recent.append(self._clock())
        results = [await self._send(caller, target, relay) for relay in target.relays]
        if not any(r["sent"] for r in results):
            reasons = "; ".join(f"{r['relay']}: {r['reason']}" for r in results)
            raise WakeError(f"No relay could send the wake packet for '{device}' ({reasons}).")
        started = self._clock()
        online = self.router.connected(device, target.account)
        while not online and self._clock() - started < wait:
            await asyncio.sleep(min(self._poll, max(wait - (self._clock() - started), 0.0)))
            online = self.router.connected(device, target.account)
        result: dict[str, Any] = {
            "device": device,
            "state": "online" if online else "sent",
            "online": online,
            "relays": results,
            "waited_seconds": round(self._clock() - started, 1),
        }
        if not online:
            result["note"] = NOT_YET_ONLINE
        return result

    async def _send(self, caller: Any, target: WakeTarget, relay: str) -> dict[str, Any]:
        """Ask ``relay`` to send ``target``'s packet, on the gateway's authority; audited, never raises
        for a refusal or failure (the next relay is tried)."""
        from fastmcp.exceptions import ToolError

        from .server import AuthorizationError, _device_errors, _invoke

        args = {"mac": target.mac, "broadcast": target.broadcast, "port": target.port, "count": PACKETS_PER_RELAY}
        common = {
            "request_id": uuid.uuid4().hex[:16], "tool": RELAY_TOOL, "device": relay, "client": "gateway",
            "on_behalf_of": caller.client, "target": target.device, "account": target.account,
        }
        self.audit.record("requested", listener="gateway", mac=target.mac, broadcast=target.broadcast, **common)
        try:
            self.router.check(relay, RELAY_TOOL, (SCOPE_EXECUTE,), target.account)
        except AuthorizationError as exc:
            self.audit.record("denied", reason=str(exc), **common)
            return {"relay": relay, "sent": False, "reason": str(exc)}
        except _device_errors() as exc:
            self.audit.record("failed", reason=str(exc), **common)
            return {"relay": relay, "sent": False, "reason": str(exc)}
        call = CallAudit(self.audit, common["request_id"], RELAY_TOOL, "gateway", device=relay, scopes=(SCOPE_EXECUTE,),
                         account=target.account)
        binding = bind_call(call)
        try:
            reply = await _invoke(self.router, relay, RELAY_TOOL, args)
        except ToolError as exc:
            cause = exc.__cause__ or exc
            event = "denied" if isinstance(cause, PolicyViolation) and not call.started else "failed"
            self.audit.record(event, reason=str(exc)[:500], detail=type(cause).__name__, **common)
            return {"relay": relay, "sent": False, "reason": str(exc)}
        finally:
            unbind_call(binding)
        packets = reply.get("packets_sent") if isinstance(reply, dict) else None
        self.audit.record("completed", success=True, packets_sent=packets, **common)
        return {"relay": relay, "sent": True, "packets_sent": packets}
