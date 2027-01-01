"""The remote MCP listener: the computer tools behind OAuth, limited per client.

Shares the gateway's :class:`~contextbridge.computer.server.DeviceRouter`, so a
remote client reaches the same devices, under the same device policies, as the
local endpoint -- but only the scopes and devices its grant names, re-checked
against ``remote.allow_scopes`` / ``remote.allow_devices`` on every call.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from fastmcp import FastMCP

from ..computer.audit import ComputerAuditLog
from ..computer.copyjobs import Caller, CallerSource
from ..computer.server import (
    TOOL_SCOPES,
    AuthorizationError,
    Authorizer,
    CallerFactory,
    DeviceGrant,
    DeviceRouter,
    ScopeSpec,
    as_scopes,
    create_computer_server,
    token_authorizer,
    tool_scopes,
)
from ..remote.desktop_sessions import DesktopSessions
from ..remote.registry import DeviceRegistry
from .account_pages import AccountPages
from .accounts import Accounts
from .activation import ActivationBroker
from .dashboard import OwnerDashboard
from .gateways import DiscoveryChecker
from .explorer import DeviceFiles
from .google import GoogleLogin
from .provider import (
    SCOPE_DESCRIPTIONS,
    ContextBridgeOAuthProvider,
    RemoteSettings,
    _page,
)
from .store import GrantWatcher, OAuthStore


def remote_authorizer(settings: RemoteSettings) -> Authorizer:
    """Token scope check, capped by the scopes the config allows remote clients today."""

    def authorize(tool: str, scope: ScopeSpec = None) -> str:
        client = token_authorizer(tool, scope)
        needs = as_scopes(scope) or tool_scopes(tool)
        blocked = [s for s in needs if s not in settings.allow_scopes]
        if not needs or blocked:
            names = ", ".join(blocked) or tool
            raise AuthorizationError(f"Remote clients may not use '{names}' (remote.allow_scopes).")
        return client

    return authorize


def remote_devices(settings: RemoteSettings) -> DeviceGrant:
    """The devices named in the caller's grant that the config still allows. No grant, no devices.

    With a scope, only the devices where the grant holds that scope. The claims are read from the
    grant on every request, so the owner narrowing a grant applies to tokens already issued.
    """

    def devices(scope: str | None = None) -> frozenset[str]:
        try:
            from fastmcp.server.dependencies import get_access_token

            token = get_access_token()
        except Exception:  # noqa: BLE001 -- no request context at all: no devices
            token = None
        claims = (token.claims or {}) if token is not None else {}
        granted = claims.get("devices")
        if not isinstance(granted, list):
            return frozenset()
        reachable = frozenset(d for d in granted if isinstance(d, str) and settings.device_allowed(d))
        if scope is None:
            return reachable
        per_device = claims.get("device_scopes")
        if not isinstance(per_device, dict):
            return frozenset()  # fail closed: a token without per-device scopes reaches no device for a scope
        return frozenset(d for d in reachable if scope in (per_device.get(d) or ()))

    return devices


def grant_still_allows(settings: RemoteSettings, store: OAuthStore) -> Callable[[Any, str, tuple[str, ...]], bool]:
    """Whether the grant behind a token, as stored now, is the one the token was read from (not revoked, expired or
    narrowed since) and still gives all the scopes on the device."""

    def allows(token: Any, device: str, scopes: tuple[str, ...]) -> bool:
        claims = getattr(token, "claims", None) or {}
        grant = store.state["grants"].get(claims.get("grant"))
        if grant is None or grant.get("revoked_at") is not None or grant["refresh_expires_at"] <= time.time():
            return False
        held = store.device_scopes(grant).get(device, ())
        return (
            store.grant_revision(grant) == claims.get("grant_rev")
            and settings.device_allowed(device)
            and all(s in token.scopes and s in grant["scopes"] and s in held and s in settings.allow_scopes for s in scopes)
        )

    return allows


def _remote_builder(settings: RemoteSettings) -> Any:
    def build(token: Any) -> Caller:
        claims = token.claims or {}
        granted = claims.get("devices") if isinstance(claims.get("devices"), list) else []
        per_device = claims.get("device_scopes") if isinstance(claims.get("device_scopes"), dict) else {}
        scopes = frozenset(token.scopes or ())

        def allows(device: str, scope: str) -> bool:
            return (
                scope in scopes
                and scope in settings.allow_scopes
                and device in granted
                and settings.device_allowed(device)
                and scope in (per_device.get(device) or ())
            )

        return Caller(token.client_id, allows, "remote")

    return build


def remote_caller(settings: RemoteSettings, provider: ContextBridgeOAuthProvider) -> CallerFactory:
    """The OAuth caller, looked up again from its token before every device call a copy makes.

    A revoked grant, an expired token, or a grant the owner narrowed takes effect at the copy's next
    chunk, exactly as it would for the assistant's next request. Within one token's life (at most an
    hour) a copy keeps going; past it the copy stops and ``copy_resume`` continues it with the
    caller's new token.
    """

    build = _remote_builder(settings)

    def make() -> tuple[Caller, CallerSource]:
        from fastmcp.server.dependencies import get_access_token

        token = get_access_token()
        if token is None:
            raise AuthorizationError("Authentication required.")
        return remote_caller_for(settings, provider, token, build)

    return make


def remote_caller_for(
    settings: RemoteSettings, provider: Any, token: Any, build: Any = None
) -> tuple[Caller, CallerSource]:
    """The caller for ``token`` now, and a source that looks the token up again each time it is called."""
    if build is None:
        build = _remote_builder(settings)
    raw = token.token

    async def source() -> Caller | None:
        fresh = await provider.load_access_token(raw)
        if fresh is None or (fresh.expires_at is not None and fresh.expires_at <= time.time()):
            return None
        return build(fresh)

    return build(token), source


def create_remote_server(
    router: DeviceRouter,
    *,
    audit: ComputerAuditLog,
    settings: RemoteSettings,
    store: OAuthStore,
    name: str = "ContextBridge Computer",
    registry: DeviceRegistry | None = None,
    agents_url: str | None = None,
    gateway_checker: DiscoveryChecker | None = None,
    retention_days: int | None = None,
    google: GoogleLogin | None = None,
) -> FastMCP:
    """``retention_days`` turns user accounts on: it is what their privacy notice says about the audit log."""
    from ..computer.audit import browser_owner_key

    def _on_grants_revoked(triples: list[tuple[str, str, int]]) -> None:
        for client_id, grant_id, rev in triples:
            router.revoke_owner(browser_owner_key("remote", client_id, grant_id, rev))

    def _still_holds(client: str, device: str, scope: str) -> bool:
        """Whether any of the client's sign-ins still gives it ``scope`` on ``device`` (for a running backup)."""
        now = time.time()
        return scope in settings.allow_scopes and settings.device_allowed(device) and any(
            grant["client_id"] == client and grant.get("revoked_at") is None and grant["refresh_expires_at"] > now
            and scope in grant["scopes"] and scope in store.device_scopes(grant).get(device, ())
            for grant in store.state["grants"].values()
        )

    if router.backups is not None:
        router.backups.holds["remote"] = _still_holds
    store.add_revoke_listener(_on_grants_revoked)
    if router.hub is not None:
        router.hub.watch_oauth_store(store, _on_grants_revoked)
    elif router.local is not None and (router.local.browser is not None or router.local.access is not None
                                       or router.local.clipboard is not None):
        # Without a hub monitor, the local browser's own housekeeping thread, and the thread that watches a
        # desktop access session, look for grants revoked by the command line. Each reads through its own store,
        # since this one belongs to the server's thread.
        if router.local.browser is not None:
            router.local.browser.on_reap.append(GrantWatcher(OAuthStore(store.path), _on_grants_revoked).poll)
        if router.local.access is not None:
            router.local.access.on_watch.append(GrantWatcher(OAuthStore(store.path), _on_grants_revoked).poll)
        if router.local.clipboard is not None:
            router.local.clipboard.on_watch.append(GrantWatcher(OAuthStore(store.path), _on_grants_revoked).poll)

    provider = ContextBridgeOAuthProvider(
        settings,
        store,
        audit,
        offered_devices=lambda: [row["device"] for row in router.describe()],
    )
    server = create_computer_server(
        None,
        audit=audit,
        router=router,
        authorize=remote_authorizer(settings),
        devices=remote_devices(settings),
        listener="remote",
        name=name,
        caller=remote_caller(settings, provider),
        still_granted=grant_still_allows(settings, store),
        client_name=lambda client_id: (store.get_client(client_id) or {}).get("client_name"),
    )
    pages = None
    if retention_days is not None:
        # Invited users sign in here. Nothing on these pages, or that a user's session opens, reaches a device.
        pages = AccountPages(
            Accounts(store), public_url=settings.public_url, retention_days=retention_days, audit=audit,
            client_address=provider._client_address, page=_page, google=google,
        )
        provider.extra_routes.extend(pages.routes())
    if registry is not None:
        # With an agent listener, new devices can be added from the browser at /activate.
        broker = ActivationBroker(
            public_url=settings.public_url,
            registry=registry,
            store=store,
            audit=audit,
            agents_url=agents_url,
            client_address=provider._client_address,
            page=_page,
            scope_descriptions=SCOPE_DESCRIPTIONS,
        )
        provider.extra_routes.extend(broker.routes())
        # The owner's view of devices and grants, behind the same passphrase and authenticator check.
        desktops = None
        if router.hub is not None:
            desktops = DesktopSessions(router.hub, audit, device_allowed=settings.device_allowed,
                                       trusted=lambda trust: trust in store.trusted_computers(),
                                       trust_machine=store.trust_machine)
            router.hub.dashboard_host = urlsplit(settings.public_url).hostname
        dashboard = OwnerDashboard(
            public_url=settings.public_url,
            registry=registry,
            store=store,
            audit=audit,
            describe=router.describe,
            client_address=provider._client_address,
            page=_page,
            allow_scopes=settings.allow_scopes,
            device_allowed=settings.device_allowed,
            tool_scopes=TOOL_SCOPES,
            files=DeviceFiles(
                router, audit, allow_scopes=settings.allow_scopes, device_allowed=settings.device_allowed,
            ),
            allowed_redirect_hosts=settings.allowed_redirect_hosts,
            gateway_checker=gateway_checker,
            accounts=pages.accounts if pages is not None else None,
            desktops=desktops,
        )
        provider.extra_routes.extend(dashboard.routes())
    server.auth = provider
    return server
