"""ContextBridge agent — runs on each machine and dials out to the gateway.

The agent is the authority for its machine: it executes only what its own local
policy allows and keeps its own fail-closed audit log, whatever the gateway asks.
It refuses replayed calls (sequence numbers must increase on every connection
and request ids are never accepted twice), reconnects with backoff, and stops
for good when the gateway says it has been revoked.

    python -m contextbridge.remote.agent enroll --config configs/agent.yaml --code ABCD-EFGH-IJKL-MNOP
    python -m contextbridge.remote.agent run --config configs/agent.yaml
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import platform
import random
import signal
import socket
import ssl
import subprocess
import sys
import time
from collections import OrderedDict
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from websockets.asyncio.client import ClientConnection, connect
from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

from .. import __version__
from ..computer.audit import (
    AuditError,
    CallAudit,
    ComputerAuditLog,
    bind_call,
    outcome_fields,
    summarize_args,
    transfer_owner_key,
    unbind_call,
)
from ..computer.authz import (
    HostScopeDenied,
    host_allows,
    host_authorize,
    load_host_scopes,
    tool_scopes,
    wire_scopes,
)
from ..computer.dispatch import (
    BROWSER_TOOLS,
    CLIPBOARD_TEXT_TOOL,
    PROMPTING_TOOLS,
    OWNED_TOOLS,
    Engine,
    build_federation,
    check_federation,
    call_succeeded,
)
from ..computer.federation import McpServerConfig, load_mcp_servers
from ..computer.policy import ComputerPolicy, PolicyError, PolicyViolation, load_policy, valid_prompt_limit
from ..computer.scopes import LEGACY_SCOPES
from ..hardening import protect_process_secrets
from ..net import is_loopback
from .protocol import (
    AGENT_FEATURES,
    TRANSPORT_LOG,
    FATAL_ERRORS,
    FEATURE_BROWSER_REVOKE,
    FEATURE_DESKTOP_CONSENT,
    FEATURE_CALL_SCOPES,
    FEATURE_POLICY_UPDATES,
    FEATURE_DESKTOP_TRUST,
    FEATURE_DESKTOP_MACHINE,
    FEATURE_REMOTE_DESKTOP,
    FEATURE_TOOL_UPDATES,
    FEATURE_TRANSFER_OWNER,
    HANDSHAKE_TIMEOUT_SECONDS,
    MAX_MESSAGE_BYTES,
    PROTOCOL_VERSION,
    ProtocolError,
    auth_payload,
    b64d,
    b64e,
    decode,
    encode,
)
from .registry import validate_name
from .tls import PinMismatch, client_context, normalize_fingerprint, verify_pin

SEEN_REQUEST_IDS = 10_000
MAX_BACKOFF_SECONDS = 60.0
MACHINE_RETRY_SECONDS = 30.0  # how often an agent with remote desktop asks a Tailscale that isn't up yet
DRIVE_POLL_SECONDS = 5.0  # how often an agent with filesystem.drives looks for drives that came or went
STARTED_NOTIFY_TIMEOUT_SECONDS = 10.0
_MAX_ERROR_TEXT = 2000


class AgentError(RuntimeError):
    """A recoverable problem; the agent reconnects."""


class FatalAgentError(RuntimeError):
    """The agent must stop: revoked, unknown, misconfigured, or the gateway identity is wrong."""


# ------------------------------------------------------------------ file ACLs


def _system32(program: str) -> str:
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", program)


def _current_user_sid() -> str:
    out = subprocess.run(
        [_system32("whoami.exe"), "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ).stdout
    sid = out.strip().rsplit(",", 1)[-1].strip().strip('"')
    if not sid.startswith("S-1-"):
        raise OSError(f"could not determine the current user's SID from {out!r}")
    return sid


def restrict_to_owner(path: Path) -> None:
    """Make ``path`` readable only by the current user (and SYSTEM on Windows).

    POSIX: mode 0600. Windows: inherited ACEs are removed and only the current
    user and LocalSystem keep access.
    """
    if os.name != "nt":
        os.chmod(path, 0o600)
        return
    sid = _current_user_sid()
    subprocess.run(
        [_system32("icacls.exe"), str(path), "/inheritance:r", "/grant:r", f"*{sid}:F", "*S-1-5-18:F"],
        capture_output=True,
        text=True,
        check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


# --------------------------------------------------------------------- config


@dataclass
class AgentConfig:
    path: Path
    name: str
    gateway_url: str
    fingerprint: str | None
    ca_file: Path | None
    identity_path: Path
    audit_path: Path
    policy: ComputerPolicy
    max_concurrent_calls: int = 8
    mcp_servers: tuple[McpServerConfig, ...] = ()
    scopes: frozenset[str] = frozenset(LEGACY_SCOPES)
    """The device's own scope ceiling (``scopes`` in agent.yaml): no call needing a scope outside it runs
    here, whatever the gateway authorized. Defaults to the legacy scopes."""
    state_dir: Path | None = None
    """Where this agent keeps its upload records, desktop prompt limits and browser profiles (``state_dir``).
    None: the account's shared default, right for one agent per account; a second one needs its own."""

    @property
    def tls(self) -> bool:
        return self.gateway_url.startswith("wss://")

    def ssl_context(self) -> ssl.SSLContext | None:
        if not self.tls:
            return None
        return client_context(fingerprint=self.fingerprint, ca_file=self.ca_file)


def _resolve(base: Path, value: Any, key: str) -> Path:
    if not isinstance(value, str) or not value:
        raise PolicyError(f"{key} is required")
    path = Path(value).expanduser()
    return path if path.is_absolute() else base / path


def _load_state_dir(value: Any, base: Path, policy: ComputerPolicy, own_files: tuple[Path, ...]) -> Path | None:
    """``state_dir``: a folder used for nothing else. It becomes private to the account and is hidden from the file
    tools, so one holding a filesystem root, or this agent's config, audit log or identity, is an error."""
    if value is None:
        return None
    state = _resolve(base, value, "state_dir").resolve()
    if state.exists() and not state.is_dir():
        raise PolicyError(f"state_dir: {state} is not a directory")
    folded = os.path.normcase(state)
    for kept in (*policy.roots, *(p.resolve() for p in own_files)):
        if Path(os.path.normcase(kept)).is_relative_to(folded):
            raise PolicyError(f"state_dir: {state} also holds {kept}; give it a folder of its own")
    return state


def load_agent_config(path: str | Path) -> AgentConfig:
    config_path = Path(path).expanduser().resolve()
    with config_path.open(encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh) or {}
    base = config_path.parent
    name = validate_name(cfg.get("name", ""))
    gateway = cfg.get("gateway") or {}
    url = gateway.get("url")
    if not isinstance(url, str):
        raise PolicyError("gateway.url is required")
    parts = urlsplit(url)
    if parts.scheme not in ("ws", "wss") or not parts.hostname:
        raise PolicyError("gateway.url must be wss://host:port")
    if parts.scheme == "ws" and not is_loopback(parts.hostname):
        raise PolicyError("gateway.url must use wss:// (TLS) unless the gateway is on this machine")
    fingerprint = gateway.get("fingerprint")
    if fingerprint:
        fingerprint = normalize_fingerprint(fingerprint)
    ca_file = _resolve(base, gateway["ca_file"], "gateway.ca_file") if gateway.get("ca_file") else None
    identity = _resolve(base, cfg.get("identity"), "identity")
    audit = _resolve(base, cfg.get("audit_log"), "audit_log")
    policy = load_policy(cfg, protected=(config_path, audit), hidden=(identity,))
    max_calls = cfg.get("max_concurrent_calls", 8)
    if not isinstance(max_calls, int) or max_calls < 1:
        raise PolicyError("max_concurrent_calls must be a positive integer")
    servers = load_mcp_servers(cfg, base=base)
    check_federation(servers, policy)
    scopes = load_host_scopes(cfg.get("scopes"))
    state_dir = _load_state_dir(cfg.get("state_dir"), base, policy, (config_path, audit, identity))
    return AgentConfig(
        config_path, name, url, fingerprint, ca_file, identity, audit, policy, max_calls, servers, scopes, state_dir
    )


# ------------------------------------------------------------------- identity


@dataclass
class Identity:
    device_id: str
    name: str
    gateway_id: str
    private_key: Ed25519PrivateKey

    @property
    def public_key(self) -> str:
        raw = self.private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return b64e(raw)

    def sign(self, payload: bytes) -> str:
        return b64e(self.private_key.sign(payload))

    def save(self, path: Path) -> None:
        raw = self.private_key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        data = {"device_id": self.device_id, "name": self.name, "gateway_id": self.gateway_id, "private_key": b64e(raw)}
        path.parent.mkdir(parents=True, exist_ok=True)
        # Create the file empty, lock it down, and only then write the key into it.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        try:
            restrict_to_owner(path)
            with path.open("w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
        except (OSError, subprocess.CalledProcessError) as exc:
            with contextlib.suppress(OSError):
                path.unlink()
            raise FatalAgentError(f"could not store the device key securely at {path}: {exc}") from None

    @classmethod
    def load(cls, path: Path) -> Identity:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            key = Ed25519PrivateKey.from_private_bytes(b64d(data["private_key"], field="private_key"))
            return cls(data["device_id"], data["name"], data["gateway_id"], key)
        except FileNotFoundError:
            raise FatalAgentError(f"{path} not found; enroll this device first") from None
        except (KeyError, ValueError, TypeError, ProtocolError) as exc:
            raise FatalAgentError(f"{path} is not a valid agent identity: {exc}") from None


def _host_info() -> dict[str, str]:
    return {
        "hostname": socket.gethostname(),
        "platform": f"{platform.system()} {platform.release()}",
        "agent_version": __version__,
        "python": platform.python_version(),
    }


async def _open(config: AgentConfig) -> ClientConnection:
    ws = await connect(
        config.gateway_url,
        ssl=config.ssl_context(),
        max_size=MAX_MESSAGE_BYTES,
        open_timeout=HANDSHAKE_TIMEOUT_SECONDS,
        ping_interval=20,
        ping_timeout=20,
        close_timeout=5,
        logger=TRANSPORT_LOG,
    )
    if config.tls and config.fingerprint:
        try:
            verify_pin(ws.transport.get_extra_info("ssl_object"), config.fingerprint)
        except PinMismatch:
            await ws.close()
            raise
    return ws


async def _expect(ws: ClientConnection, kind: str) -> dict[str, Any]:
    msg = decode(await asyncio.wait_for(ws.recv(), HANDSHAKE_TIMEOUT_SECONDS), expect=kind)
    if msg["type"] == "error":
        text = f"gateway refused: {msg.get('code')}: {msg.get('message')}"
        if msg.get("code") in FATAL_ERRORS:
            raise FatalAgentError(text)
        raise AgentError(text)
    return msg


async def enroll(config: AgentConfig, code: str) -> Identity:
    """Register this machine with the gateway using a one-time code; writes the identity file."""
    if config.identity_path.exists():
        raise FatalAgentError(f"{config.identity_path} already exists; this device is already enrolled")
    key = Ed25519PrivateKey.generate()
    pending = Identity("", config.name, "", key)
    ws = await _open(config)
    try:
        await ws.send(
            encode(
                {
                    "type": "enroll",
                    "version": PROTOCOL_VERSION,
                    "code": code,
                    "name": config.name,
                    "public_key": pending.public_key,
                    "info": _host_info(),
                }
            )
        )
        reply = await _expect(ws, "enrolled")
    finally:
        await ws.close()
    if reply.get("name") != config.name:
        raise FatalAgentError(
            f"the code was issued for device {reply.get('name')!r}, but this agent is configured as {config.name!r}"
        )
    identity = Identity(str(reply["device_id"]), config.name, str(reply["gateway_id"]), key)
    identity.save(config.identity_path)
    return identity


async def activate(
    config: AgentConfig,
    server_url: str,
    *,
    notify: Callable[[str], None] = print,
    transport: Any = None,
) -> Identity:
    """Register this machine by browser approval instead of a one-time code (see oauth/activation.py).

    Generates the device key, asks the gateway at ``server_url`` (its public HTTPS address) for an
    activation code, tells the person to approve it in a browser, and waits for the approval.
    """
    import httpx

    if config.identity_path.exists():
        raise FatalAgentError(f"{config.identity_path} already exists; this device is already enrolled")
    parts = urlsplit(server_url)
    if parts.scheme != "https" and not (parts.scheme == "http" and is_loopback(parts.hostname or "")):
        raise FatalAgentError(f"{server_url} must be an https:// address")
    key = Ed25519PrivateKey.generate()
    pending = Identity("", config.name, "", key)
    base = server_url.rstrip("/")
    async with httpx.AsyncClient(base_url=base, timeout=30, transport=transport) as http:
        response = await http.post(
            "/activate/start", json={"name": config.name, "public_key": pending.public_key, "info": _host_info()}
        )
        reply = _activation_reply(response)
        if response.status_code != 200:
            raise FatalAgentError(f"the gateway refused to start activation: {reply.get('message') or reply}")
        notify(
            f"To add {config.name}, open {reply['verification_uri']} and enter the code {reply['user_code']}\n"
            f"  (or open {reply['verification_uri_complete']})\n"
            f"Check that the page shows the key fingerprint {reply['fingerprint']}.\n"
            f"Waiting for approval (the code expires in {int(reply['expires_in']) // 60} minutes)..."
        )
        interval = max(1.0, float(reply.get("interval") or 5))
        deadline = time.monotonic() + float(reply["expires_in"]) + interval
        while time.monotonic() < deadline:
            await asyncio.sleep(interval)
            try:
                answer = _activation_reply(await http.post("/activate/poll", json={"device_code": reply["device_code"]}))
            except httpx.TransportError:
                continue  # a dropped request while waiting is not a refusal; ask again
            status = answer.get("status")
            if status == "pending":
                continue
            if status == "slow_down":
                interval += 5
                continue
            if status == "denied":
                raise FatalAgentError("the owner denied this device")
            if status == "approved":
                break
            raise FatalAgentError("the activation code expired before it was approved; run activate again")
        else:
            raise FatalAgentError("the activation code expired before it was approved; run activate again")
    if answer.get("name") != config.name:
        raise FatalAgentError(f"the gateway approved device {answer.get('name')!r}, not {config.name!r}")
    identity = Identity(str(answer["device_id"]), config.name, str(answer["gateway_id"]), key)
    identity.save(config.identity_path)
    agents_url = answer.get("agents_url")
    if agents_url and agents_url.rstrip("/") != config.gateway_url.rstrip("/"):
        notify(f"Note: the gateway says agents connect to {agents_url}, but this config uses {config.gateway_url}.")
    return identity


def _activation_reply(response: Any) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise AgentError(f"unexpected reply from the gateway (HTTP {response.status_code})")
    return body


# ---------------------------------------------------------------------- agent


def _epoch(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _caller(tool: str, caller: Any) -> dict[str, Any]:
    """The client a desktop access call names; anything malformed is left out (the prompt says "Unnamed client",
    and limits count by the owner key instead), and so is a prompt limit out of range (the device's own applies)."""
    if tool not in PROMPTING_TOOLS or not isinstance(caller, dict):
        return {}
    found: dict[str, Any] = {}
    key, name = caller.get("key"), caller.get("name")
    if isinstance(key, str) and len(key) == 64 and all(c in "0123456789abcdef" for c in key):
        found["caller_key"] = key
    if isinstance(name, str):
        found["caller_name"] = name[:200]
    if valid_prompt_limit(caller.get("prompts_per_hour")):
        found["prompt_limit"] = caller["prompts_per_hour"]
    return found


class Agent:
    def __init__(self, config: AgentConfig, identity: Identity, *, audit: ComputerAuditLog) -> None:
        if identity.name != config.name:
            raise FatalAgentError(f"identity belongs to {identity.name!r}, config says {config.name!r}")
        self.config = config
        self.identity = identity
        self.audit = audit
        federation = build_federation(config.mcp_servers, config.policy)
        self.engine = Engine(
            config.policy, on_exit=self._on_exit, federation=federation, transfer_dir=config.state_dir)
        if config.policy.direct_enabled:
            from ..computer.direct import DirectService

            def log_direct(event: str, **fields: Any) -> None:
                with contextlib.suppress(AuditError):
                    self.audit.record(event, **fields)

            self.engine.direct = DirectService(
                self.engine, device_id=identity.device_id, sign=lambda payload: identity.sign(payload), log=log_direct,
            )
        self.remote_desktop: Any = None
        if config.policy.remote_desktop.mode != "off":
            self._attach_remote_desktop()
        if self.remote_desktop is not None and self.engine.live is not None:
            self.engine.live.owner_in_control = lambda: self.remote_desktop.in_control
        self.connected = asyncio.Event()
        self._ws: ClientConnection | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._send_lock = asyncio.Lock()
        self._calls = asyncio.Semaphore(config.max_concurrent_calls)
        self._browser_calls = asyncio.Semaphore(max(1, config.policy.browser.max_instances))
        self._seen: OrderedDict[str, None] = OrderedDict()
        self._last_seq = 0
        self._connection = 0  # which connection to the gateway this is, counted since the agent started
        self._gateway_features: frozenset[str] = frozenset()
        self._advertised: list[dict[str, Any]] | None = None  # the federated tools the gateway last heard
        if federation is not None:
            federation.on_change = self._federation_changed
        self._tasks: set[asyncio.Task[None]] = set()
        self._stopping = asyncio.Event()
        self._backoff = 1.0

    def _attach_remote_desktop(self) -> None:
        from ..computer import remote_desktop

        def log(event: str, **fields: Any) -> None:
            with contextlib.suppress(AuditError):
                self.audit.record(event, **fields)

        if not remote_desktop.supported():
            log("remote_desktop_unavailable", reason="it needs Windows and the remote-desktop extra "
                                                     "(pip install contextbridge[remote-desktop])")
            return
        from ..computer.consent_windows import WindowsConsentUI
        from ..computer.transfer import default_state_dir

        self.remote_desktop = remote_desktop.RemoteDesktop(
            self.config.policy.remote_desktop, WindowsConsentUI(), device=self.config.name, report=self._send, log=log,
            state=self.config.state_dir or default_state_dir(), input_refused=self._ai_is_asking)

    def _ai_is_asking(self) -> bool:
        return self.engine.prompt_open

    def stop(self) -> None:
        self._stopping.set()
        if self._ws is not None:
            task = asyncio.ensure_future(self._ws.close())
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    # ----------------------------------------------------------- connection

    async def run(self) -> None:
        """Stay connected until stopped; raises FatalAgentError when the gateway refuses us for good."""
        self._loop = asyncio.get_running_loop()
        self._backoff = 1.0
        try:
            if self.engine.federation is not None:
                await asyncio.to_thread(self.engine.federation.start)
                self._log(
                    "mcp_servers_started",
                    servers=self.engine.federation.describe(),
                    tools=sorted(self.engine.federated),
                )
            while not self._stopping.is_set():
                try:
                    await self._session()
                except FatalAgentError:
                    raise
                except PinMismatch as exc:
                    raise FatalAgentError(str(exc)) from None
                except (OSError, ConnectionClosed, InvalidHandshake, TimeoutError, ProtocolError, AgentError) as exc:
                    self._log("gateway_unreachable", reason=f"{type(exc).__name__}: {exc}"[:300])
                if self._stopping.is_set():
                    break
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._stopping.wait(), self._backoff * random.uniform(0.5, 1.0))
                self._backoff = min(self._backoff * 2, MAX_BACKOFF_SECONDS)
        finally:
            if self.remote_desktop is not None:
                await self.remote_desktop.shutdown()
            self.engine.shutdown()

    def _policy_wire(self) -> dict[str, Any]:
        return {**self.config.policy.summary(), "scopes": sorted(self.config.scopes)}

    async def _session(self) -> None:
        # Off the event loop and before connecting: a sleeping external drive can take seconds to answer.
        policy = await asyncio.to_thread(self._policy_wire)
        ws = await _open(self.config)
        try:
            await ws.send(encode({"type": "hello", "version": PROTOCOL_VERSION, "device_id": self.identity.device_id}))
            challenge = await _expect(ws, "challenge")
            if challenge.get("gateway_id") != self.identity.gateway_id:
                raise FatalAgentError("gateway identity does not match the one this device enrolled with")
            nonce = b64d(challenge.get("nonce"), field="nonce")
            if len(nonce) != 32:
                raise ProtocolError("challenge nonce must be 32 bytes")
            signature = self.identity.sign(auth_payload(self.identity.gateway_id, self.identity.device_id, nonce))
            capabilities = {
                "tools": self._offered_tools(),
                "policy": policy,
                "info": _host_info(),
                "federated": self._federated_wire(),
                "features": [*AGENT_FEATURES,
                             *((FEATURE_REMOTE_DESKTOP, FEATURE_DESKTOP_TRUST) if self.remote_desktop else ())],
            }
            await ws.send(encode({"type": "auth", "signature": signature, "capabilities": capabilities}))
            welcome = await _expect(ws, "welcome")
            if self._stopping.is_set():
                return  # stop() may have run before the handshake published self._ws.
            heartbeat = min(max(float(welcome.get("heartbeat_seconds") or 15), 1.0), 300.0)
            features = welcome.get("features")
            self._gateway_features = frozenset(f for f in features if isinstance(f, str)) if isinstance(
                features, list
            ) else frozenset()
            self._advertised = capabilities["federated"]
            self._refuse_dashboard(welcome.get("dashboard_host"))

            self._ws = ws
            self._last_seq = 0
            self._connection += 1
            # However the session ends, its loss is a fresh outage, not more of an earlier one.
            self._backoff = 1.0
            self.connected.set()
            self._log(
                "gateway_connected",
                gateway=self.config.gateway_url,
                tools=self._offered_tools(),
                mcp_tools=[t["name"] for t in self._federated_wire()] or None,
            )
            beat = asyncio.create_task(self._heartbeats(ws, heartbeat))
            drives = asyncio.create_task(self._report_drives(ws, policy))
            machine = asyncio.create_task(self._report_machine(ws))
            await self._report_tools()  # in case they changed during the handshake
            try:
                async for raw in ws:
                    msg = decode(raw)
                    if msg["type"] == "call":
                        self._accept_call(msg, ws)
                    elif msg["type"] == "revoke_owner":
                        self._accept_revoke_owner(msg)
                    elif msg["type"] == "end_clipboard_access":
                        self._clipboard_epoch(msg.get("epoch"))
                    elif msg["type"] == "remote_desktop" and self.remote_desktop is not None:
                        self.remote_desktop.handle(msg)
                    elif msg["type"] == "error":
                        text = f"gateway closed the session: {msg.get('code')}: {msg.get('message')}"
                        if msg.get("code") in FATAL_ERRORS:
                            raise FatalAgentError(text)
                        raise AgentError(text)
                    else:
                        raise ProtocolError(f"unexpected message {msg['type']!r}")
            finally:
                beat.cancel()
                drives.cancel()
                machine.cancel()
                self._ws = None
                self.connected.clear()
                stopped = await asyncio.to_thread(self.engine.on_gateway_disconnected)
                self._log(
                    "gateway_disconnected",
                    gateway=self.config.gateway_url,
                    browser_instances_stopped=stopped or None,
                )
        finally:
            await ws.close()

    def _refuse_dashboard(self, host: Any) -> None:
        """Keep the managed browser away from the owner's dashboard, which can open a remote desktop."""
        if self.engine.browser is not None and isinstance(host, str) and 0 < len(host) <= 253:
            self.engine.browser.refuse_host(host)

    def _offered_tools(self) -> list[str]:
        """Built-in tools to advertise: those the policy enables whose base scopes the ceiling allows."""
        return sorted(t for t in self.engine.tools if host_allows(tool_scopes(t), self.config.scopes))

    def _federated_wire(self) -> list[dict[str, Any]]:
        """Federated tools to advertise: those whose configured scope the ceiling allows."""
        return [
            tool.to_wire()
            for _, tool in sorted(self.engine.federated.items())
            if tool.scope in self.config.scopes
        ]

    def _federation_changed(self) -> None:
        """Runs on the federation thread when the MCP tools this agent offers change."""
        loop = self._loop
        if loop is not None and not loop.is_closed():
            asyncio.run_coroutine_threadsafe(self._report_tools(), loop)

    async def _report_tools(self) -> None:
        """Tell the gateway the current MCP tools, if they changed and it accepts updates.

        A gateway without the feature learns them on the agent's next connection instead.
        """
        if self._ws is None or FEATURE_TOOL_UPDATES not in self._gateway_features:
            return
        current = self._federated_wire()
        if current == self._advertised:
            return
        try:
            await self._send({"type": "tools", "federated": current})
        except (ConnectionClosed, OSError):
            return  # the next connection reports them in its handshake
        self._advertised = current
        self._log("mcp_tools_reported", mcp_tools=[t["name"] for t in current])

    async def _report_drives(self, ws: ClientConnection, reported: dict[str, Any]) -> None:
        """Tell the gateway when a plug-and-play drive comes or goes, so what it shows is current.

        Access does not wait for this: the policy looks at the connected drives on every call. An older
        gateway learns of the change on the agent's next connection.
        """
        if self.config.policy.drives == "off" or FEATURE_POLICY_UPDATES not in self._gateway_features:
            return
        with contextlib.suppress(ConnectionClosed, OSError):
            while True:
                await asyncio.sleep(DRIVE_POLL_SECONDS)
                current = await asyncio.to_thread(self._policy_wire)
                if current == reported:
                    continue
                await self._send({"type": "policy", "policy": current}, session=ws)
                reported = current
                self._log("drives_changed", drives=current["connected_drives"])

    async def _report_machine(self, ws: ClientConnection) -> None:
        """Tell the gateway which Tailscale machine this is, once Tailscale is up, so that its page can tell the owner
        which computer they are at. For display only."""
        if self.remote_desktop is None or FEATURE_DESKTOP_MACHINE not in self._gateway_features:
            return
        with contextlib.suppress(ConnectionClosed, OSError):
            while not (machine := await self.remote_desktop.machine()):
                await asyncio.sleep(MACHINE_RETRY_SECONDS)
            await self._send({"type": "remote_desktop", "machine": machine}, session=ws)

    async def _heartbeats(self, ws: ClientConnection, interval: float) -> None:
        with contextlib.suppress(ConnectionClosed, asyncio.CancelledError):
            while True:
                await asyncio.sleep(interval)
                await self._send({"type": "heartbeat"}, session=ws)

    async def _send(self, message: dict[str, Any], *, session: ClientConnection | None = None) -> None:
        """Send on the current connection; with ``session``, only if that is still the current one.

        A call's started notice, its result and a session's heartbeats belong to the connection they came
        from. After a reconnect the gateway has already failed that connection's calls, so they must not
        reach the new one: a started notice there would let an operation run that the client was told
        did not start.
        """
        ws = self._ws
        if ws is None or (session is not None and ws is not session):
            raise ConnectionClosed(None, None)
        async with self._send_lock:
            await ws.send(encode(message))

    # ---------------------------------------------------------------- calls

    def _accept_revoke_owner(self, msg: dict[str, Any]) -> None:
        raw_owner = msg.get("owner")
        if (
            not isinstance(raw_owner, str)
            or len(raw_owner) != 64
            or any(c not in "0123456789abcdef" for c in raw_owner)
        ):
            return
        scoped = transfer_owner_key(self.identity.gateway_id, self.identity.device_id, raw_owner)
        # Fence synchronously on the event loop so no racing call frame can spawn a replacement worker.
        self.engine.fence_owner(scoped)

        async def tear_down() -> None:
            stopped = await asyncio.to_thread(self.engine.revoke_owner, scoped)
            if stopped:
                self._log("browser_owner_revoked", owner_prefix=raw_owner[:12])

        self._spawn(tear_down())

    def _clipboard_epoch(self, value: Any) -> tuple[int, int] | None:
        """Take in the gateway's number for the permissions, here on the loop: before any work that was queued earlier.
        It is paired with a number of this connection's own, so work left from an earlier one never fits a later one."""
        if _epoch(value) is None:
            return None
        epoch = (self._connection, value)
        if self.engine.clipboard is not None:
            self.engine.clipboard.advance(epoch)
        return epoch

    def _accept_call(self, msg: dict[str, Any], session: ClientConnection) -> None:
        request_id = msg.get("request_id")
        seq = msg.get("seq")
        reason = None
        if not isinstance(request_id, str) or not request_id or len(request_id) > 64:
            reason = "call has no valid request_id"
        elif not isinstance(seq, int) or isinstance(seq, bool) or seq <= self._last_seq:
            reason = "replayed or out-of-order call (sequence number did not increase)"
        elif request_id in self._seen:
            reason = "replayed call (request_id already used)"
        if reason is None:
            self._last_seq = seq
            self._seen[request_id] = None
            if len(self._seen) > SEEN_REQUEST_IDS:
                self._seen.popitem(last=False)
            epoch = None
            if msg.get("tool") == CLIPBOARD_TEXT_TOOL:
                caller = msg.get("caller")
                epoch = self._clipboard_epoch(caller.get("clipboard_epoch") if isinstance(caller, dict) else None)
            self._spawn(self._run_call(request_id, msg.get("tool"), msg.get("args"), session, msg.get("scopes"), msg.get("transfer_owner"),
                                       msg.get("caller"), epoch))
            return
        self._log("denied", request_id=str(request_id)[:64], tool=str(msg.get("tool"))[:64], reason=reason)
        if isinstance(request_id, str):
            self._spawn(self._reply(request_id, session, ok=False, kind="denied", message=reason, started=False))

    def _spawn(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run_call(
        self, request_id: str, tool: Any, args: Any, session: ClientConnection, scopes: Any = None,
        transfer_owner: Any = None, caller: Any = None, clipboard_epoch: tuple[int, int] | None = None
    ) -> None:
        client = f"gateway:{self.identity.gateway_id}"
        tool_name = tool if isinstance(tool, str) else "<invalid>"
        try:
            self.audit.record("requested", request_id=request_id, tool=tool_name, client=client, **summarize_args(args))
        except AuditError:
            await self._reply(
                request_id, session, ok=False, kind="failed", message="agent audit log unavailable", started=False
            )
            return
        if not isinstance(tool, str) or not isinstance(args, dict):
            with contextlib.suppress(AuditError):  # nothing runs either way; the gateway still gets its answer
                self.audit.record(
                    "denied", request_id=request_id, tool=tool_name, client=client, reason="malformed call"
                )
            await self._reply(request_id, session, ok=False, kind="denied", message="malformed call", started=False)
            return
        try:
            args = {**args, **self._authorize(tool, args, scopes)}
        except HostScopeDenied as exc:
            with contextlib.suppress(AuditError):
                self.audit.record("denied", request_id=request_id, tool=tool, client=client, reason=str(exc))
            await self._reply(request_id, session, ok=False, kind="denied", message=str(exc), started=False)
            return

        owner = None
        if tool in OWNED_TOOLS:
            if (FEATURE_TRANSFER_OWNER not in self._gateway_features or not isinstance(transfer_owner, str)
                    or len(transfer_owner) != 64 or any(c not in "0123456789abcdef" for c in transfer_owner)):
                reason = "Caller ownership is missing; upgrade the gateway."
                with contextlib.suppress(AuditError):
                    self.audit.record("denied", request_id=request_id, tool=tool, client=client, reason=reason)
                await self._reply(request_id, session, ok=False, kind="denied", message=reason, started=False)
                return
            if tool in BROWSER_TOOLS and FEATURE_BROWSER_REVOKE not in self._gateway_features:
                reason = "Browser grant-revocation teardown is not supported by this gateway; upgrade the gateway."
                with contextlib.suppress(AuditError):
                    self.audit.record("denied", request_id=request_id, tool=tool, client=client, reason=reason)
                await self._reply(request_id, session, ok=False, kind="denied", message=reason, started=False)
                return
            if tool in PROMPTING_TOOLS and FEATURE_DESKTOP_CONSENT not in self._gateway_features:
                reason = "This gateway does not support asking the person at the computer; upgrade the gateway."
                with contextlib.suppress(AuditError):
                    self.audit.record("denied", request_id=request_id, tool=tool, client=client, reason=reason)
                await self._reply(request_id, session, ok=False, kind="denied", message=reason, started=False)
                return
            if tool == CLIPBOARD_TEXT_TOOL and clipboard_epoch is None:
                reason = "This gateway doesn't say which permissions it read; upgrade the gateway."
                with contextlib.suppress(AuditError):
                    self.audit.record("denied", request_id=request_id, tool=tool, client=client, reason=reason)
                await self._reply(request_id, session, ok=False, kind="denied", message=reason, started=False)
                return
            owner = transfer_owner_key(self.identity.gateway_id, self.identity.device_id, transfer_owner)

        loop = asyncio.get_running_loop()

        def notify_gateway(fields: dict[str, Any]) -> None:
            # Runs in the worker thread. The operation does not start unless the gateway was told.
            future = asyncio.run_coroutine_threadsafe(
                self._send({"type": "started", "request_id": request_id, "fields": fields}, session=session), loop
            )
            future.result(timeout=STARTED_NOTIFY_TIMEOUT_SECONDS)

        call = CallAudit(self.audit, request_id, tool, client, on_started=notify_gateway, transfer_owner=owner,
                         owner_claim=transfer_owner if owner is not None else None,
                         clipboard_epoch=clipboard_epoch, **_caller(tool, caller))
        semaphore = self._browser_calls if tool in BROWSER_TOOLS else self._calls
        async with semaphore:
            binding = bind_call(call)
            try:
                result = await asyncio.to_thread(self.engine.execute, tool, args)
            except Exception as exc:
                if call.started:
                    event, kind = "completed", "failed"
                elif isinstance(exc, PolicyViolation):
                    event, kind = "denied", "denied"
                else:
                    event, kind = "failed", "failed"
                message = str(exc)[:_MAX_ERROR_TEXT] or type(exc).__name__
                with contextlib.suppress(AuditError):
                    call.emit(
                        event,
                        success=False if event == "completed" else None,
                        detail=type(exc).__name__,
                        reason=message,
                    )
                await self._reply(request_id, session, ok=False, kind=kind, message=message, started=call.started)
                return
            finally:
                unbind_call(binding)
        with contextlib.suppress(AuditError):
            call.emit("completed", success=call_succeeded(tool, result), **outcome_fields(result))
        await self._reply(request_id, session, ok=True, result=result, started=True)

    def _authorize(self, tool: str, args: dict[str, Any], scopes: Any) -> dict[str, Any]:
        """This device's own check of a call (see :func:`host_authorize`); returns normalized arguments.

        A gateway that announced ``call_scopes`` must send the scopes it authorized with every call; one
        that predates it sends none, and then only the device's ceiling applies.
        """
        authorized = wire_scopes(scopes)
        if authorized is None and FEATURE_CALL_SCOPES in self._gateway_features:
            raise HostScopeDenied(f"The call to '{tool}' carries no authorization from the gateway.")
        federated = self.engine.federated.get(tool)
        return host_authorize(
            tool,
            args,
            ceiling=self.config.scopes,
            authorized=authorized,
            federated_scope=federated.scope if federated is not None else None,
        )

    async def _reply(self, request_id: str, session: ClientConnection, *, ok: bool, started: bool, **body: Any) -> None:
        message: dict[str, Any] = {"type": "result", "request_id": request_id, "ok": ok, "started": started}
        if ok:
            message["result"] = body["result"]
        else:
            message["error"] = {"kind": body["kind"], "message": body["message"]}
        try:
            await self._send(message, session=session)
        except (ConnectionClosed, OSError):
            self._log("result_undelivered", request_id=request_id)

    def _on_exit(self, status: dict[str, Any]) -> None:
        fields = {k: status[k] for k in ("session_id", "pid", "command", "exit_code", "timed_out")}
        success = status["exit_code"] == 0 and not status["timed_out"]
        self.audit.record("exited", tool="session", success=success, **fields)
        loop = self._loop
        if loop is not None and not loop.is_closed():
            event = {"type": "event", "event": "exited", "success": success, **fields}
            asyncio.run_coroutine_threadsafe(self._send(event), loop)

    def _log(self, event: str, **fields: Any) -> None:
        try:
            self.audit.record(event, **fields)
        except AuditError as exc:
            print(f"[agent] could not audit {event}: {exc}", file=sys.stderr, flush=True)


@contextmanager
def single_agent_instance(identity_path: Path):
    """Prevent two CLI agents with the same identity competing for a gateway slot.

    The lock is held for the full running lifetime, not just startup.
    Its companion file is not an identity or a secret; stale files are safe.
    """
    lock_path = identity_path.with_name(identity_path.name + ".run.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                if lock.read(1) == b"":
                    lock.write(b"\0")
                    lock.flush()
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise FatalAgentError(
                f"another ContextBridge agent is already running with identity {identity_path}"
            ) from exc
        try:
            yield
        finally:
            if os.name == "nt":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)


# ------------------------------------------------------------------------ CLI


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="ContextBridge agent")
    sub = ap.add_subparsers(dest="command", required=True)
    enroll_cmd = sub.add_parser("enroll", help="register this machine with the gateway")
    enroll_cmd.add_argument("--config", required=True)
    enroll_cmd.add_argument("--code", required=True, help="one-time code from `contextbridge-admin pair`")
    activate_cmd = sub.add_parser("activate", help="register this machine by approving it in a browser")
    activate_cmd.add_argument("--config", required=True)
    activate_cmd.add_argument(
        "--server",
        default=os.environ.get("CONTEXTBRIDGE_SERVER"),
        help="the gateway's public https address, e.g. https://mcp.contextbridge.app (or CONTEXTBRIDGE_SERVER)",
    )
    run_cmd = sub.add_parser("run", help="connect to the gateway and serve tool calls")
    run_cmd.add_argument("--config", required=True)
    run_cmd.add_argument("--log-file", help="append diagnostics here (for services with no console)")
    args = ap.parse_args(argv)

    if getattr(args, "log_file", None):
        log_path = Path(args.log_file).expanduser()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        sys.stderr = log_path.open("a", buffering=1, encoding="utf-8")

    try:
        config = load_agent_config(args.config)
    except (PolicyError, ValueError, OSError) as exc:
        raise SystemExit(f"{args.config}: {exc}") from None

    if args.command == "enroll":
        try:
            identity = asyncio.run(enroll(config, args.code))
        except (FatalAgentError, AgentError, PinMismatch) as exc:
            raise SystemExit(f"enrollment failed: {exc}") from None
        except (OSError, InvalidHandshake, InvalidURI, TimeoutError) as exc:
            raise SystemExit(f"could not reach the gateway: {exc}") from None
        print(f"[agent] enrolled as {identity.name} ({identity.device_id}); identity saved to {config.identity_path}")
        return

    if args.command == "activate":
        if not args.server:
            raise SystemExit("activate needs --server (the gateway's https address) or CONTEXTBRIDGE_SERVER")
        import httpx

        try:
            identity = asyncio.run(activate(config, args.server, notify=lambda text: print(text, flush=True)))
        except (FatalAgentError, AgentError) as exc:
            raise SystemExit(f"activation failed: {exc}") from None
        except (OSError, TimeoutError, httpx.HTTPError) as exc:
            raise SystemExit(f"could not reach {args.server}: {type(exc).__name__}: {exc}") from None
        except KeyboardInterrupt:
            raise SystemExit("activation cancelled") from None
        print(f"[agent] activated as {identity.name} ({identity.device_id}); identity saved to {config.identity_path}")
        return

    # Commands this agent runs must not be able to read its device key or environment out of /proc.
    protect_process_secrets()
    for warning in config.policy.allowlist_warnings():
        print(f"[agent] WARNING: {warning}", file=sys.stderr, flush=True)

    try:
        identity = Identity.load(config.identity_path)
        audit = ComputerAuditLog(config.audit_path, route="agent")
    except (FatalAgentError, AuditError) as exc:
        raise SystemExit(str(exc)) from None

    async def serve() -> None:
        agent = Agent(config, identity, audit=audit)
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):  # Windows
                loop.add_signal_handler(sig, agent.stop)
        audit.record("agent_started", device=config.name, gateway=config.gateway_url, policy=config.policy.summary())
        print(f"[agent] {config.name} connecting to {config.gateway_url}", file=sys.stderr, flush=True)
        await agent.run()

    try:
        with single_agent_instance(config.identity_path):
            asyncio.run(serve())
    except FatalAgentError as exc:
        raise SystemExit(f"[agent] stopped: {exc}") from None
    except KeyboardInterrupt:
        print("[agent] stopped", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
