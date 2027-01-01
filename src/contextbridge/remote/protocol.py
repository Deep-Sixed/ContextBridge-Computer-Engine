"""Wire protocol between the gateway and agents (JSON text frames over WebSocket/TLS).

Enrollment (one connection, then closed)::

    agent   → {"type": "enroll", "version", "code", "name", "public_key", "info"}
    gateway → {"type": "enrolled", "device_id", "name", "gateway_id"} | {"type": "error", ...}

Session::

    agent   → {"type": "hello", "version", "device_id"}
    gateway → {"type": "challenge", "nonce", "gateway_id"}
    agent   → {"type": "auth", "signature", "capabilities": {"tools", "policy", "info", "federated", "features"}}
    gateway → {"type": "welcome", "heartbeat_seconds", "features"}

    gateway → {"type": "call", "seq", "request_id", "tool", "args", "scopes"}
    agent   → {"type": "started", "request_id", "fields"}
    agent   → {"type": "result", "request_id", "ok", "result" | "error": {"kind", "message"}, "started"}
    agent   → {"type": "heartbeat"}
    agent   → {"type": "event", "event": "exited", ...}
    agent   → {"type": "tools", "federated"}   (only if "features" lists "tool_updates")
    agent   → {"type": "policy", "policy"}   (only if "features" lists "policy_updates")
    gateway → {"type": "remote_desktop", "op": "open"|"renew"|"close", "session", ...}   (only to an agent whose
              "features" lists "remote_desktop_v1")
    agent   → {"type": "remote_desktop", "session", "state": "asking"|"ready"|"live"|"ended", ...}
    agent   → {"type": "remote_desktop", "machine"}   (its own Tailscale ID; only if "features" lists
              "remote_desktop_machine_v1")
    gateway → {"type": "error", "code", "message"}   (then closes)

``federated`` lists tools from MCP servers the agent's own config runs
(:class:`~contextbridge.computer.federation.FederatedTool` in wire form); a
``call`` names one exactly as listed. When that list changes during a session (a
server that failed to start comes up, say), the agent sends it again in a
``tools`` message, which replaces the one from ``auth``. A gateway that predates
this sends no ``features`` and would refuse an unknown message as a protocol
error, which an agent treats as fatal, so an agent sends ``tools`` only to a
gateway whose ``welcome`` lists ``tool_updates``.

``policy`` works the same way for the policy summary, which changes during a session when a plug-and-play
drive (``filesystem.drives``) is connected or removed. It is what the gateway shows, never what it enforces.

``scopes`` in a ``call`` lists the scopes the gateway authorized that call for. A gateway that sends
them lists ``call_scopes`` in ``welcome``; an agent connected to such a gateway refuses a call without
them. Either way the agent resolves the scopes the call needs itself and refuses it unless each is
within the device's own ceiling (``scopes`` in ``agent.yaml``) and among ``scopes``. Without ``scopes``
(a gateway that predates them) an agent runs only a tool that needs a single scope from
``LEGACY_SCOPES`` and has no argument-dependent scope, within its ceiling.

A call of a desktop access tool (``capture_screen``, ``request_desktop_access``, ``end_desktop_access``) also
carries ``caller``: ``{"key", "name", "prompts_per_hour"}``, an opaque key of the client, what it calls itself, for
the consent prompt, and how many prompts an hour the owner chose for this device on the dashboard (null if they
didn't; older agents ignore it, and a limit in the device's own config wins). Such calls pass only between peers that both list ``desktop_consent_v1``.

An agent that performs that check lists ``host_scopes`` in ``capabilities.features``. A gateway resolves
each call's requirements itself and never sends one whose ``scopes`` would not cover them, nor one
needing more than one scope, a scope outside ``LEGACY_SCOPES`` or governed by an argument rule to an
agent that does not declare it; a missing or malformed ``features`` counts as none. An agent that predates this ignores ``scopes``.

The signature is Ed25519 over :func:`auth_payload`, binding the device, this
gateway, and a fresh 32-byte nonce. ``seq`` increases strictly per connection
and ``request_id`` is never reused, so an agent refuses replayed calls.
"""

from __future__ import annotations

import base64
import json
import logging
from typing import Any

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 16 * 1024 * 1024
HANDSHAKE_TIMEOUT_SECONDS = 10.0
AUTH_CONTEXT = b"contextbridge-agent-auth-v1"

class _NoDebug(logging.LoggerAdapter):  # type: ignore[type-arg]
    """The connection's own log without DEBUG, however logging is set up: there the library writes every frame, which can
    hold files and copied text."""

    def isEnabledFor(self, level: int) -> bool:  # noqa: N802
        return level > logging.DEBUG and super().isEnabledFor(level)


TRANSPORT_LOG = _NoDebug(logging.getLogger("contextbridge.transport"), {})

# Error codes after which an agent must stop reconnecting. Any other code (such as
# "already_connected", "replaced", or "timeout" for a handshake that took too long) is
# retried with backoff.
# Optional messages a gateway accepts, announced in "welcome".
FEATURE_TOOL_UPDATES = "tool_updates"
FEATURE_CALL_SCOPES = "call_scopes"
FEATURE_POLICY_UPDATES = "policy_updates"
FEATURE_TRANSFER_OWNER = "transfer_owner_v1"
FEATURE_BROWSER_REVOKE = "browser_revoke_v1"
# Consent from the person at the computer (milestone 2.3c). The gateway names the caller in each access call and
# reports revoked owners; the agent runs capture_screen only in an access session granted on its own screen.
FEATURE_DESKTOP_CONSENT = "desktop_consent_v1"
# The owner's remote desktop (docs/remote-desktop-design.md). An agent declares it only where its policy turns it on, and
# then takes ``remote_desktop`` messages; the gateway sends them to no other agent. They are not calls: no tool,
# scope or MCP client is involved.
FEATURE_REMOTE_DESKTOP = "remote_desktop_v1"
# The agent refuses viewers other than the ``machines`` an open message names, so a trusted computer may connect without
# a fresh code. The gateway never skips the code for an agent without it.
FEATURE_DESKTOP_TRUST = "remote_desktop_trust_v1"
# Ends what was allowed for reading copied text (``end_clipboard_access``), sent when the device registry changes. Each call and
# this message carry an ``epoch``, a number that goes up with every change, so their order on the way doesn't matter.
FEATURE_CLIPBOARD_END = "clipboard_epoch_v1"
# The gateway takes the Tailscale machine ID of an agent with remote desktop, to show the owner which one they are at.
FEATURE_DESKTOP_MACHINE = "remote_desktop_machine_v1"
GATEWAY_FEATURES = (
    FEATURE_TOOL_UPDATES, FEATURE_CALL_SCOPES, FEATURE_TRANSFER_OWNER, FEATURE_BROWSER_REVOKE, FEATURE_POLICY_UPDATES,
    FEATURE_DESKTOP_CONSENT, FEATURE_DESKTOP_MACHINE,
)

# Optional behaviour an agent declares in "auth" capabilities.
FEATURE_HOST_SCOPES = "host_scopes"  # the agent checks every call's scopes itself (milestone 1.1b)
AGENT_FEATURES = (FEATURE_HOST_SCOPES, FEATURE_TRANSFER_OWNER, FEATURE_BROWSER_REVOKE, FEATURE_DESKTOP_CONSENT,
                  FEATURE_CLIPBOARD_END)
_MAX_FEATURES = 32


def features_from_wire(value: object) -> frozenset[str]:
    """Feature names from a peer's declaration; anything malformed counts as declaring none."""
    if not isinstance(value, list) or len(value) > _MAX_FEATURES or not all(isinstance(f, str) for f in value):
        return frozenset()
    return frozenset(value)

FATAL_ERRORS = frozenset({"revoked", "unknown_device", "bad_signature", "bad_code", "protocol", "version"})


class ProtocolError(ValueError):
    """Raised for malformed or unexpected messages."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: Any, *, field: str = "value") -> bytes:
    if not isinstance(text, str):
        raise ProtocolError(f"{field} must be base64 text")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError:
        raise ProtocolError(f"{field} is not valid base64") from None


def auth_payload(gateway_id: str, device_id: str, nonce: bytes) -> bytes:
    return b"\n".join([AUTH_CONTEXT, gateway_id.encode(), device_id.encode(), nonce])


def encode(message: dict[str, Any]) -> str:
    return json.dumps(message, separators=(",", ":"), default=str)


def decode(raw: str | bytes, *, expect: str | tuple[str, ...] | None = None) -> dict[str, Any]:
    if isinstance(raw, bytes):
        raise ProtocolError("binary frames are not accepted")
    try:
        message = json.loads(raw)
    except json.JSONDecodeError:
        raise ProtocolError("frame is not JSON") from None
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        raise ProtocolError("frame must be an object with a 'type'")
    if expect is not None:
        allowed = (expect,) if isinstance(expect, str) else expect
        if message["type"] not in allowed:
            if message["type"] == "error":
                return message
            raise ProtocolError(f"expected {'/'.join(allowed)}, got {message['type']!r}")
    return message


def error(code: str, message: str) -> dict[str, Any]:
    return {"type": "error", "code": code, "message": message}
