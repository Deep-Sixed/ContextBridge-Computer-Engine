"""The remote MCP listener: the computer tools behind OAuth, limited per client.

Shares the gateway's :class:`~contextbridge.computer.server.DeviceRouter`, so a
remote client reaches the same devices, under the same device policies, as the
local endpoint -- but only the scopes and devices its grant names, re-checked
against ``remote.allow_scopes`` / ``remote.allow_devices`` on every call.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlsplit

from fastmcp import FastMCP

from ..computer.audit import ComputerAuditLog
from ..computer.copyjobs import Caller, CallerSource
from ..computer.scopes import SCOPE_READ, SCOPE_WRITE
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
from ..ownership import ADMIN, Devices
from ..remote.desktop_sessions import DesktopSessions
from ..remote.registry import DeviceRegistry
from .account_pages import AccountPages
from .accounts import Accounts
from .activation import ActivationBroker
from .admin_access import AdminFiles, serve_admin_files
from .admin_records import AdminSessions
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
from .usage import UsageCounter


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


def claims_account(claims: dict[str, Any]) -> str:
    """The account whose grant these token claims come from. Without one, no account: it owns no device."""
    account = claims.get("account")
    return account if isinstance(account, str) else ""


def remote_account() -> str:
    """The account of the current request's grant."""
    from fastmcp.server.dependencies import get_access_token

    try:
        token = get_access_token()
    except Exception:  # noqa: BLE001 -- no request context at all: no account
        token = None
    return claims_account((token.claims or {}) if token is not None else {})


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
        account = claims_account(claims)
        reachable = frozenset(d for d in granted if isinstance(d, str) and settings.device_allowed(d, account))
        if scope is None:
            return reachable
        per_device = claims.get("device_scopes")
        if not isinstance(per_device, dict):
            return frozenset()  # fail closed: a token without per-device scopes reaches no device for a scope
        return frozenset(d for d in reachable if scope in (per_device.get(d) or ()))

    return devices


def _remote_builder(settings: RemoteSettings) -> Any:
    def build(token: Any) -> Caller:
        claims = token.claims or {}
        granted = claims.get("devices") if isinstance(claims.get("devices"), list) else []
        per_device = claims.get("device_scopes") if isinstance(claims.get("device_scopes"), dict) else {}
        scopes = frozenset(token.scopes or ())
        account = claims_account(claims)

        def allows(device: str, scope: str) -> bool:
            return (
                scope in scopes
                and scope in settings.allow_scopes
                and device in granted
                and settings.device_allowed(device, account)
                and scope in (per_device.get(device) or ())
            )

        return Caller(token.client_id, allows, "remote", account=account)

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

    store.devices = Devices(router.hub.registry if router.hub is not None else registry)
    store.add_revoke_listener(_on_grants_revoked)
    if router.hub is not None:
        router.hub.watch_oauth_store(store, _on_grants_revoked)
        router.hub.on_device_released = lambda device: store.drop_device(device.device_id, device.owner)
        if router.copies is not None:
            router.hub.on_device_blocked.append(lambda device: router.copies.stop_device(device.name, device.owner))
    elif router.local is not None and (router.local.browser is not None or router.local.access is not None):
        # Without a hub monitor, the local browser's own housekeeping thread, and the thread that watches a
        # desktop access session, look for grants revoked by the command line. Each reads through its own store,
        # since this one belongs to the server's thread.
        if router.local.browser is not None:
            router.local.browser.on_reap.append(GrantWatcher(OAuthStore(store.path), _on_grants_revoked).poll)
        if router.local.access is not None:
            router.local.access.on_watch.append(GrantWatcher(OAuthStore(store.path), _on_grants_revoked).poll)

    provider = ContextBridgeOAuthProvider(
        settings,
        store,
        audit,
        offered_devices=lambda account=ADMIN: [
            row["device"] for row in router.describe(account=account) if "transfer" not in row
        ],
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
        account=remote_account,
        client_name=lambda client_id: (store.get_client(client_id) or {}).get("client_name"),
    )
    pages = None
    if retention_days is not None:
        # Invited users sign in here, and approve assistants and add devices as themselves.
        pages = AccountPages(
            Accounts(store), public_url=settings.public_url, retention_days=retention_days, audit=audit,
            client_address=provider._client_address, page=_page, google=google,
        )
        provider.extra_routes.extend(pages.routes())
        provider.user_pages = pages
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
            user_pages=pages,
        )
        provider.extra_routes.extend(broker.routes())
        usage = UsageCounter(getattr(audit, "path", None))
        checker = gateway_checker or DiscoveryChecker()

        sessions = AdminSessions(store)

        def dashboard(
            account: str = ADMIN, *, files: DeviceFiles | None = None, kind: type[OwnerDashboard] = OwnerDashboard, **options: Any
        ) -> Any:
            """The view of one account's devices and grants; everything it is given is limited to that account."""

            def allowed(device: str) -> bool:
                return settings.device_allowed(device, account)

            return kind(
                public_url=settings.public_url,
                registry=registry,
                store=store,
                audit=audit,
                describe=lambda: router.describe(account=account),
                client_address=provider._client_address,
                page=_page,
                allow_scopes=settings.allow_scopes,
                device_allowed=allowed,
                tool_scopes=TOOL_SCOPES,
                usage=usage,
                files=files or DeviceFiles(
                    router, audit, allow_scopes=settings.allow_scopes, device_allowed=allowed, account=account,
                    active=lambda: store.account_active(store.state, account),
                ),
                allowed_redirect_hosts=settings.allowed_redirect_hosts,
                gateway_checker=checker,
                account=account,
                **options,
            )

        def reachable(device: str, account: str) -> bool:
            return settings.device_allowed(device, account) and router.device_allows(device, SCOPE_READ, account)

        def as_admin(record: dict[str, Any] | None) -> AdminFiles:
            """The pages of one admin session; everything they reach is checked against it as it is at that moment."""
            session_id, account = (record["id"], record["account"]) if record else ("", "")
            user = pages.accounts.user(account) if pages is not None else None

            def allowed(device: str) -> bool:
                now, found = sessions.live(session_id), registry.by_name(device, account)
                return (
                    now is not None and found is not None and found.device_id in now["devices"]
                    and settings.device_allowed(device, account)
                )

            write = {SCOPE_WRITE} if record and record["write"] else set()
            files = DeviceFiles(
                router, audit, allow_scopes=tuple(s for s in settings.allow_scopes if s in {SCOPE_READ, *write}),
                device_allowed=allowed, account=account, active=lambda: sessions.live(session_id) is not None,
                client=f"admin_session:{session_id}",
                context={"admin_session": session_id, "admin_reason": record["reason"] if record else ""},
            )
            return dashboard(
                account, files=files, kind=AdminFiles, console=console, record=record, email=user["email"] if user else "",
            )

        desktops = None
        if router.hub is not None:
            # The remote desktop is the admin's, on their own devices: no other dashboard is given it.
            desktops = DesktopSessions(router.hub, audit, device_allowed=settings.device_allowed)
            router.hub.dashboard_host = urlsplit(settings.public_url).hostname

        # The admin's, behind the same passphrase and authenticator check as the pages above.
        console = dashboard(
            desktops=desktops,
            accounts=pages.accounts if pages is not None else None, hub=router.hub,
            forget_account=router.copies.sync_states.forget if router.copies is not None else None,
            admin_sessions=sessions if pages is not None else None,
            devices_of=lambda account: router.describe(account=account), reachable=reachable,
        )
        provider.extra_routes.extend(console.routes())
        if pages is not None:
            provider.extra_routes.extend(serve_admin_files(console, as_admin))
            provider.extra_routes.extend(pages.serve_dashboards(
                lambda user: dashboard(user["id"], email=user["email"], user_pages=pages, admin_sessions=sessions)
            ))
    server.auth = provider
    return server
