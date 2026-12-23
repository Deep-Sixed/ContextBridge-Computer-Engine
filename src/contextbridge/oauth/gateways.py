"""Connected gateways: which registered OAuth clients are another gateway's delegations (milestone 7b).

Another gateway, such as OmniLink ACP, can sit in front of ContextBridge: for each of its own principals it
registers an OAuth client here (RFC 7591) and the owner approves it on the consent page. This module sorts the
stored clients into those delegations, grouped by gateway, and everything else, for the owner dashboard.

**Presentation only.** Nothing here is read on the authorization path, and grouping a client changes none
of its scopes, devices or tokens. ``client_name``, ``software_id``, ``software_version`` and ``client_uri``
are whatever the client sent: claims, shown as claims. The one fact ContextBridge establishes itself is the
**redirect origin**: it only accepts redirect URIs on ``remote.allowed_redirect_hosts`` and only sends
authorization codes there, and clients are public (PKCE), so a client's tokens can only reach whoever runs
that origin. That origin, never a claimed field, is the group key, and a client's claims are accepted as a
label only when they agree with it. See ``docs/gateway-federation.md``.

The optional discovery check (:func:`fetch_discovery`) fetches ``<origin>/.well-known/oauth-authorization-server``
from a grouped origin and compares its ``issuer``. It runs only when the owner asks, in the background, and is
fenced against SSRF: https, allowed hosts only, public addresses only, no redirects, bounded time and size.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import socket
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

SOFTWARE_ID = "omnilink-acp"
PRODUCT = "OmniLink ACP"
NAME_PREFIX = "OmniLink for "
CALLBACK_PATH = "/delegation/callback"

GATEWAY = "gateway"  # gateway metadata matched: the claims agree with the redirect origin, on an allowed host
POSSIBLE = "possible"  # legacy registration that looks like a delegation; no gateway metadata, never a member
DIRECT = "direct"

ACTIVE, REVOKED, SUPERSEDED, EXPIRED = "active", "revoked", "superseded", "expired"

DISCOVERY_PATH = "/.well-known/oauth-authorization-server"
DISCOVERY_SECONDS = 3.0
MAX_DISCOVERY_BYTES = 64 * 1024
MAX_CHECKS = 4  # discovery checks running at once


# ------------------------------------------------------------------ classification


def origin_of(url: Any) -> str | None:
    """``scheme://host[:port]`` of an http(s) URL, lower-cased, default port dropped; None if it has none."""
    try:
        parts = urlsplit(str(url))
        port = parts.port
    except ValueError:
        return None
    scheme, host = parts.scheme.lower(), (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    shown = f"[{host}]" if ":" in host else host
    if port is not None and port != (443 if scheme == "https" else 80):
        shown += f":{port}"
    return f"{scheme}://{shown}"


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def principal_of(client_name: Any) -> str | None:
    """The principal a delegation names: what follows ``OmniLink for `` in its name. A claim."""
    if isinstance(client_name, str) and client_name.startswith(NAME_PREFIX):
        return client_name[len(NAME_PREFIX):].strip() or None
    return None


@dataclass(frozen=True)
class Classification:
    kind: str  # GATEWAY, POSSIBLE or DIRECT
    origin: str | None = None  # the redirect origin, when every redirect URI shares one
    principal: str | None = None  # claimed, from client_name
    flags: tuple[str, ...] = ()  # why a client claiming to be a gateway delegation was not grouped
    cli_link: bool = False  # claims to be an offline OmniLink CLI link (loopback redirect)


def classify(client: dict[str, Any], allowed_hosts: Iterable[str]) -> Classification:
    """Sort one stored client. Pure: reads the client's registration, decides nothing about access."""
    allowed = {h.lower() for h in allowed_hosts}
    uris = [str(u) for u in client.get("redirect_uris") or []]
    parts = [urlsplit(u) for u in uris]
    hosts = [(p.hostname or "").lower() for p in parts]
    origins = {origin_of(u) for u in uris}
    origin = next(iter(origins)) if len(origins) == 1 else None
    all_allowed = bool(uris) and all(h in allowed for h in hosts)
    all_https = bool(uris) and all(p.scheme.lower() == "https" for p in parts)
    loopback = bool(uris) and all(_is_loopback(h) for h in hosts)
    principal = principal_of(client.get("client_name"))
    client_uri = client.get("client_uri")
    software_id = client.get("software_id")

    if software_id == SOFTWARE_ID:
        if loopback and not client_uri:
            return Classification(DIRECT, origin, principal, cli_link=True)
        flags: list[str] = []
        if not uris:
            flags.append("it has no redirect URI")
        elif origin is None:
            flags.append("its redirect URIs span several origins")
        if uris and not all_allowed:
            refused = sorted({h for h in hosts if h not in allowed})
            flags.append(f"redirect host {', '.join(refused)} is not in allowed_redirect_hosts")
        if uris and not all_https:
            flags.append("a redirect URI is not https")
        if not client_uri:
            flags.append("it sent no client_uri, which hosted gateway links always send")
        elif origin is not None and origin_of(client_uri) != origin:
            flags.append(f"its client_uri {client_uri} does not match its redirect origin {origin}")
        if flags:
            return Classification(DIRECT, origin, principal, flags=tuple(flags))
        return Classification(GATEWAY, origin, principal)

    if (
        not software_id
        and principal is not None
        and origin is not None
        and all_allowed
        and all_https
        and all(p.path == CALLBACK_PATH and not p.query and not p.fragment for p in parts)
        and (not client_uri or origin_of(client_uri) == origin)
    ):
        return Classification(POSSIBLE, origin, principal)
    if principal is not None:
        # Named like a delegation, but nothing else fits: say so rather than stay silent.
        return Classification(DIRECT, origin, principal, flags=(
            f"it is named like an {PRODUCT} delegation but redirects to {origin or 'several origins'}",
        ))
    return Classification(DIRECT, origin, None)


# ------------------------------------------------------------------ grouping


@dataclass
class GrantView:
    grant_id: str
    status: str  # ACTIVE, REVOKED, SUPERSEDED or EXPIRED
    created_at: float | None
    ended_at: float | None
    by: str | None
    scopes: list[str]
    devices: list[str]
    device_scopes: dict[str, list[str]]
    history: list[dict[str, Any]]
    note: str = ""


@dataclass
class Member:
    client_id: str
    client_name: str
    principal: str  # claimed
    software_version: str | None  # claimed
    client_uri: str | None  # claimed
    registered_at: float | None
    authorized: bool
    grants: list[GrantView] = field(default_factory=list)
    status: str = ""  # the client's overall status, when it has no grant to show

    @property
    def active(self) -> list[GrantView]:
        return [g for g in self.grants if g.status == ACTIVE]


_WORDS = {"chatgpt": "ChatGPT", "cli": "CLI", "opencode": "OpenCode", "ide": "IDE"}


def friendly(principal: str) -> str:
    """A readable default for a principal's name: ``codex-cli`` reads "Codex CLI"."""
    words = principal.replace("-", " ").replace("_", " ").split()
    return " ".join(_WORDS.get(w.lower(), w[:1].upper() + w[1:]) for w in words) or principal


def profile_key(origin: str, principal: str) -> str:
    """Names one profile: what a gateway at ``origin`` calls ``principal``."""
    return "profile-" + hashlib.sha256(json.dumps([origin, principal]).encode()).hexdigest()[:16]


@dataclass
class Profile:
    """One delegated principal of one gateway, across every registration it has made.

    **For display only.** The principal is the gateway's claim, so a profile is never a unit of access: each
    active grant in it keeps its own devices, permissions and revocation, and none is merged with another.
    Only members (metadata matched) are in profiles, and the redirect origin is part of the key, so another
    origin naming the same principal gets a profile of its own.
    """

    origin: str
    principal: str  # claimed
    members: list[Member] = field(default_factory=list)  # newest registration first

    @property
    def key(self) -> str:
        return profile_key(self.origin, self.principal)

    @property
    def active(self) -> list[tuple[Member, GrantView]]:
        return [(m, g) for m in self.members for g in m.active]


@dataclass
class Gateway:
    origin: str  # the redirect origin every member shares, on an allowed host (ContextBridge policy)
    members: list[Member] = field(default_factory=list)  # gateway metadata matched
    possible: list[Member] = field(default_factory=list)  # legacy, no gateway metadata; not members

    @property
    def host(self) -> str:
        return urlsplit(self.origin).hostname or self.origin

    @property
    def principals(self) -> list[str]:
        return sorted({m.principal for m in self.members}, key=str.lower)

    @property
    def profiles(self) -> list[Profile]:
        """One per principal the members name, by name."""
        found: dict[str, Profile] = {}
        for m in sorted(self.members, key=lambda m: -(m.registered_at or 0)):
            found.setdefault(m.principal, Profile(self.origin, m.principal)).members.append(m)
        return sorted(found.values(), key=lambda p: p.principal.lower())

    @property
    def versions(self) -> list[str]:
        return sorted({m.software_version for m in self.members if m.software_version})

    @property
    def client_uris(self) -> list[str]:
        return sorted({m.client_uri for m in self.members if m.client_uri})

    def active_grants(self) -> list[tuple[Member, GrantView]]:
        """Every active grant of the members (metadata matched): what a gateway-wide revocation revokes."""
        return [(m, g) for m in self.members for g in m.active]

    def fingerprint(self) -> str:
        """Identifies the exact set of grants a gateway-wide revocation would revoke right now."""
        ids = sorted(g.grant_id for _, g in self.active_grants())
        return hashlib.sha256((self.origin + "\n" + "\n".join(ids)).encode()).hexdigest()[:24]


def _grant_views(client: dict[str, Any], now: float) -> list[GrantView]:
    views = []
    for grant in client.get("grants", []):
        revoked = grant.get("revoked_at")
        expired = grant.get("refresh_expires_at", 0) <= now
        if revoked is None and not expired:
            status = ACTIVE
        elif grant.get("superseded_by") or grant.get("replaced"):
            status = SUPERSEDED
        elif revoked is not None:
            status = REVOKED
        else:
            status = EXPIRED
        device_scopes = grant.get("device_scopes")
        if not isinstance(device_scopes, dict):
            device_scopes = {d: list(grant.get("scopes", [])) for d in grant.get("devices", [])}
        views.append(GrantView(
            grant_id=grant["grant_id"], status=status, created_at=grant.get("created_at"),
            ended_at=revoked if revoked is not None else (grant.get("refresh_expires_at") if expired else None),
            by=grant.get("revoked_by"), scopes=list(grant.get("scopes", [])), devices=list(grant.get("devices", [])),
            device_scopes={d: list(s) for d, s in device_scopes.items()}, history=list(grant.get("history", [])),
            note="replaced by a re-authorization" if status == SUPERSEDED else "",
        ))
    seen = {v.grant_id for v in views}
    for record in client.get("ended_grants", []):
        if not isinstance(record, dict) or record.get("grant_id") in seen:
            continue
        reason = record.get("reason")
        views.append(GrantView(
            grant_id=str(record.get("grant_id", "")),
            status=reason if reason in (REVOKED, SUPERSEDED, EXPIRED) else REVOKED,
            created_at=record.get("created_at"), ended_at=record.get("ended_at"), by=record.get("by"),
            scopes=list(record.get("scopes", [])), devices=list(record.get("devices", [])),
            device_scopes={d: list(s) for d, s in (record.get("device_scopes") or {}).items()},
            history=list(record.get("history", [])),
            note="replaced by a re-authorization" if reason == SUPERSEDED else "",
        ))
    views.sort(key=lambda v: (v.status != ACTIVE, -(v.created_at or 0)))
    return views


def _member(client: dict[str, Any], c: Classification, now: float) -> Member:
    return Member(
        client_id=str(client.get("client_id", "")),
        client_name=str(client.get("client_name") or "Unnamed client"),
        principal=c.principal or "(unnamed)",
        software_version=client.get("software_version") if c.kind == GATEWAY else None,
        client_uri=client.get("client_uri") if c.kind == GATEWAY else None,
        registered_at=client.get("registered_at"),
        authorized=bool(client.get("authorized")),
        grants=_grant_views(client, now),
    )


def _mark_superseded(gateway: Gateway) -> None:
    """A delegation whose principal has a newer member registration holding an active grant was replaced.

    That is how a gateway re-links (it registers a new client, then revokes the old grant), so the old
    client's ended grants read "superseded" instead of "revoked". A label only; their access already ended.
    """
    newest_active: dict[str, float] = {}
    for m in gateway.members:
        if m.active:
            newest_active[m.principal] = max(newest_active.get(m.principal, 0), m.registered_at or 0)
    for m in gateway.members + gateway.possible:
        newer = newest_active.get(m.principal)
        replaced = newer is not None and (m.registered_at or 0) < newer and not m.active
        for g in m.grants:
            if replaced and g.status == REVOKED:
                g.status, g.note = SUPERSEDED, "replaced by a newer registration for the same principal"
        if not m.grants:
            m.status = SUPERSEDED if replaced else (REVOKED if m.authorized else "not approved")


@dataclass
class Federation:
    gateways: list[Gateway]
    classes: dict[str, Classification]  # by client_id, for every client

    def grouped(self, client_id: str) -> bool:
        """True when the client is shown under Connected gateways (a member or a possible delegation)."""
        c = self.classes.get(client_id)
        return c is not None and c.kind in (GATEWAY, POSSIBLE)

    def gateway(self, origin: str) -> Gateway | None:
        return next((g for g in self.gateways if g.origin == origin), None)


def federate(clients: Iterable[dict[str, Any]], allowed_hosts: Iterable[str], *, now: float | None = None) -> Federation:
    """Group ``clients`` (as :meth:`OAuthStore.clients` returns them) by gateway. Reads only; changes nothing."""
    now = time.time() if now is None else now
    allowed = tuple(allowed_hosts)
    by_origin: dict[str, Gateway] = {}
    classes: dict[str, Classification] = {}
    for client in clients:
        c = classify(client, allowed)
        classes[str(client.get("client_id", ""))] = c
        if c.kind == DIRECT or c.origin is None:
            continue
        gateway = by_origin.setdefault(c.origin, Gateway(c.origin))
        (gateway.members if c.kind == GATEWAY else gateway.possible).append(_member(client, c, now))
    for gateway in by_origin.values():
        for group in (gateway.members, gateway.possible):
            group.sort(key=lambda m: (m.principal.lower(), -(m.registered_at or 0)))
        _mark_superseded(gateway)
    gateways = sorted(by_origin.values(), key=lambda g: (not g.members, g.origin))
    return Federation(gateways, classes)


# ------------------------------------------------------------------ discovery check


@dataclass(frozen=True)
class DiscoveryResult:
    origin: str
    ok: bool
    detail: str
    checked_at: float


Resolver = Callable[[str, int], Awaitable[list[str]]]


async def _resolve(host: str, port: int) -> list[str]:
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


def _public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


async def fetch_discovery(
    origin: str,
    allowed_hosts: Iterable[str],
    *,
    resolve: Resolver | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private: bool = False,
    timeout: float = DISCOVERY_SECONDS,
    max_bytes: int = MAX_DISCOVERY_BYTES,
) -> DiscoveryResult:
    """Fetch ``origin``'s OAuth authorization-server metadata and check that its issuer is ``origin``.

    https only; the host must be in ``allowed_hosts``; every address it resolves to must be public unless
    ``allow_private``; the request goes to the checked address (Host and TLS SNI carry the name, so the
    certificate is still checked against it); no redirects, no environment proxies; at most ``timeout``
    seconds and ``max_bytes`` bytes. Never raises: failures come back as a result.
    """
    def result(ok: bool, detail: str) -> DiscoveryResult:
        return DiscoveryResult(origin, ok, detail, time.time())

    try:
        return await asyncio.wait_for(
            _fetch(origin, tuple(allowed_hosts), resolve or _resolve, transport, allow_private, timeout, max_bytes, result),
            timeout,
        )
    except (TimeoutError, asyncio.TimeoutError):
        return result(False, f"no answer within {timeout:g} s")


async def _fetch(
    origin: str, allowed_hosts: tuple[str, ...], resolve: Resolver, transport: httpx.AsyncBaseTransport | None,
    allow_private: bool, timeout: float, max_bytes: int, result: Callable[[bool, str], DiscoveryResult],
) -> DiscoveryResult:
    parts = urlsplit(origin)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or origin_of(origin) != origin:
        return result(False, "only https origins are checked")
    if host not in {h.lower() for h in allowed_hosts}:
        return result(False, f"{host} is not in allowed_redirect_hosts")
    port = parts.port or 443
    try:
        addresses = await resolve(host, port)
    except OSError:
        return result(False, f"{host} does not resolve")
    try:
        if not addresses or (not allow_private and not all(_public(a) for a in addresses)):
            return result(False, f"{host} resolves to a private or reserved address; not contacted")
    except ValueError:
        return result(False, f"{host} resolved to something that is not an address")
    address = addresses[0].split("%", 1)[0]
    netloc = f"[{address}]" if ":" in address else address
    headers = {"Host": host if port == 443 else f"{host}:{port}", "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(
            transport=transport, follow_redirects=False, trust_env=False, timeout=timeout
        ) as http, http.stream(
            "GET", f"https://{netloc}:{port}{DISCOVERY_PATH}", headers=headers, extensions={"sni_hostname": host}
        ) as response:
            if response.is_redirect:
                return result(False, f"redirected (HTTP {response.status_code}); redirects are not followed")
            if response.status_code != 200:
                return result(False, f"HTTP {response.status_code}")
            declared = response.headers.get("content-length", "")
            # Only a well-formed length can refuse early; a malformed one is ignored (CB-05) and the
            # streaming cap below still bounds what is read.
            if declared.isdigit() and int(declared) > max_bytes:
                return result(False, "the metadata document is too large")
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > max_bytes:
                    return result(False, "the metadata document is too large")
    except httpx.HTTPError as exc:
        return result(False, f"request failed ({type(exc).__name__})")
    try:
        document = json.loads(bytes(body))
    except ValueError:
        return result(False, "the metadata document is not JSON")
    issuer = document.get("issuer") if isinstance(document, dict) else None
    if not isinstance(issuer, str):
        return result(False, "the metadata document names no issuer")
    if issuer.rstrip("/") != origin:
        return result(False, f"issuer is {issuer[:200]}, not {origin}")
    return result(True, "issuer matches the origin")


class DiscoveryChecker:
    """Runs discovery checks in the background, one at a time per origin; results kept in memory only."""

    def __init__(
        self,
        *,
        fetch: Callable[..., Awaitable[DiscoveryResult]] = fetch_discovery,
        **fetch_options: Any,
    ) -> None:
        self._fetch = fetch
        self._options = fetch_options
        self.results: dict[str, DiscoveryResult] = {}
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def result(self, origin: str) -> DiscoveryResult | None:
        return self.results.get(origin)

    def running(self, origin: str) -> bool:
        task = self._tasks.get(origin)
        return task is not None and not task.done()

    def start(self, origin: str, allowed_hosts: Iterable[str]) -> bool:
        """Start checking ``origin`` unless a check of it is running or too many are. Never waits."""
        self._tasks = {o: t for o, t in self._tasks.items() if not t.done()}
        if origin in self._tasks or len(self._tasks) >= MAX_CHECKS:
            return False
        self._tasks[origin] = asyncio.get_running_loop().create_task(self._run(origin, tuple(allowed_hosts)))
        return True

    async def _run(self, origin: str, allowed_hosts: tuple[str, ...]) -> None:
        try:
            self.results[origin] = await self._fetch(origin, allowed_hosts, **self._options)
        except Exception as exc:  # a check must never take the dashboard down
            self.results[origin] = DiscoveryResult(origin, False, f"check failed ({type(exc).__name__})", time.time())

    async def wait(self) -> None:
        """Wait for the running checks (tests)."""
        await asyncio.gather(*self._tasks.values(), return_exceptions=True)
