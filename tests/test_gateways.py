"""Connected gateways (milestone 7b): grouping another gateway's OAuth delegations on the dashboard.

Grouping is presentation only: these tests check what is grouped, what is not (legacy and spoofed
registrations), that grouping changes no scopes, devices or tokens, and how revocation behaves.
"""

from __future__ import annotations

import asyncio
import json
import re
import time

import httpx
import pytest
from test_dashboard import csrf, public_key, sign_in
from test_oauth import PASSPHRASE, PUBLIC

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import build_router
from contextbridge.oauth import gateways, totp
from contextbridge.oauth.gateways import (
    ACTIVE,
    DIRECT,
    EXPIRED,
    GATEWAY,
    POSSIBLE,
    REVOKED,
    SUPERSEDED,
    DiscoveryChecker,
    DiscoveryResult,
    classify,
    federate,
    fetch_discovery,
)
from contextbridge.oauth.provider import ContextBridgeOAuthProvider, RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore, new_token, token_hash
from contextbridge.remote.hub import AgentHub
from contextbridge.remote.registry import DeviceRegistry

OMNI = "https://acp.omnilinkacp.com"
CALLBACK = OMNI + "/delegation/callback"
ALLOWED = ("chatgpt.com", "claude.ai", "acp.omnilinkacp.com", "other.example")


def hosted(principal: str, *, client_id: str, version: str = "0.1.0a1", **overrides) -> dict:
    """A registration as OmniLink 7a sends it for a hosted link (client_uri as pydantic stores it)."""
    return {
        "client_id": client_id, "client_name": f"OmniLink for {principal}", "redirect_uris": [CALLBACK],
        "software_id": "omnilink-acp", "software_version": version, "client_uri": OMNI + "/",
        "token_endpoint_auth_method": "none", **overrides,
    }


def legacy(principal: str, *, client_id: str) -> dict:
    """A registration OmniLink made before 7a: the name and redirect, nothing else."""
    return {"client_id": client_id, "client_name": f"OmniLink for {principal}", "redirect_uris": [CALLBACK]}


def direct(name: str = "ChatGPT", *, client_id: str, redirect: str = "https://chatgpt.com/cb", **extra) -> dict:
    return {"client_id": client_id, "client_name": name, "redirect_uris": [redirect], **extra}


def approve(
    store: OAuthStore, client: dict, *, devices=("hermes",), scopes=(SCOPE_READ,), supersedes: str | None = None,
) -> tuple[str, str, str]:
    """Register ``client`` (unless stored already) and approve it as the consent page would."""
    if store.get_client(client["client_id"]) is None:
        store.save_client(client)
    code = new_token()
    store.save_code(code, {"client_id": client["client_id"], "expires_at": time.time() + 60})
    return store.create_grant(
        client_id=client["client_id"], scopes=list(scopes), devices=list(devices), resource=PUBLIC + "/mcp",
        code=code, access_seconds=3600, refresh_seconds=86400, supersedes=supersedes,
    )


def touch(store: OAuthStore) -> None:
    """Any write prunes the state, which moves ended grants into their clients' ended-grant records."""
    with store.update():
        pass


@pytest.fixture
def store(tmp_path) -> OAuthStore:
    s = OAuthStore(tmp_path / "state" / "oauth.json")
    s.set_owner(PASSPHRASE, totp.new_secret())
    return s


@pytest.fixture
def dash(policy, tmp_path, store):
    registry = DeviceRegistry(tmp_path / "state" / "devices.json")
    registry.refresh()
    registry.register("hermes", public_key(), [SCOPE_READ, SCOPE_WRITE])
    registry.register("raven", public_key(), [SCOPE_READ, SCOPE_WRITE])
    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    settings = RemoteSettings(
        public_url=PUBLIC, allow_scopes=(SCOPE_READ, SCOPE_WRITE), allow_devices=("*",),
        allowed_redirect_hosts=ALLOWED, client_ip_header="CF-Connecting-IP",
    )
    calls: list[str] = []

    class D:
        pass

    d = D()

    async def fake_fetch(origin, allowed_hosts, **_):
        calls.append(origin)
        await d.release.wait()
        return DiscoveryResult(origin, True, "issuer matches the origin", time.time())

    checker = DiscoveryChecker(fetch=fake_fetch)
    server = create_remote_server(
        build_router(policy, audit=audit, hub=AgentHub(registry, audit)), audit=audit, settings=settings,
        store=store, registry=registry, gateway_checker=checker,
    )
    transport = httpx.ASGITransport(app=server.http_app())
    d.store, d.audit_path, d.checker, d.fetch_calls = store, audit_path, checker, calls
    d.client = lambda: httpx.AsyncClient(transport=transport, base_url=PUBLIC)

    def events():
        if not audit_path.exists():
            return []
        return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    d.events = events
    return d


def section(page: str, start: str, end: str) -> str:
    return page[page.index(start):page.index(end)]


# ------------------------------------------------------------------ classification


def test_hosted_7a_registrations_are_grouped_by_their_verified_redirect_origin():
    c = classify(hosted("chatgpt", client_id="a"), ALLOWED)
    assert (c.kind, c.origin, c.principal, c.flags) == (GATEWAY, OMNI, "chatgpt", ())
    # client_uri without the trailing slash, and upper-case hosts, are the same origin.
    assert classify(hosted("claude", client_id="b", client_uri=OMNI), ALLOWED).kind == GATEWAY
    upper = hosted("x", client_id="c", redirect_uris=["https://ACP.omnilinkacp.com/delegation/callback"])
    assert classify(upper, ALLOWED).kind == GATEWAY


def test_registration_through_the_endpoint_stores_the_metadata_and_is_grouped(policy, tmp_path, store):
    """The 7a contract end to end: /register keeps software_id, software_version and client_uri as sent."""
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    settings = RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ,), allow_devices=("*",), allowed_redirect_hosts=ALLOWED)
    server = create_remote_server(build_router(policy, audit=audit), audit=audit, settings=settings, store=store)
    body = {
        "client_name": "OmniLink for chatgpt", "redirect_uris": [CALLBACK], "software_id": "omnilink-acp",
        "software_version": "0.1.0a1", "client_uri": OMNI, "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "scope": SCOPE_READ,
    }

    async def scenario():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.http_app()), base_url=PUBLIC) as http:
            ok = await http.post("/register", json=body)
            refused = await http.post(
                "/register", json={**body, "redirect_uris": ["https://evil.example/delegation/callback"],
                                   "client_uri": "https://evil.example"},
            )
            return ok, refused

    ok, refused = asyncio.run(scenario())
    assert ok.status_code == 201 and refused.status_code == 400  # registration policy is unchanged
    stored = store.get_client(ok.json()["client_id"])
    assert stored["software_id"] == "omnilink-acp" and stored["software_version"] == "0.1.0a1"
    assert classify(stored, ALLOWED).kind == GATEWAY and classify(stored, ALLOWED).origin == OMNI
    assert not stored["authorized"]  # registering grants nothing: the owner still has to consent


def test_legacy_registrations_are_only_possible_delegations_never_members():
    c = classify(legacy("chatgpt", client_id="l"), ALLOWED)
    assert (c.kind, c.origin, c.principal) == (POSSIBLE, OMNI, "chatgpt")
    # Anything off the legacy shape is direct: another path, another host, a host no longer allowed.
    for redirect in (OMNI + "/other", OMNI + "/delegation/callback?x=1", "http://acp.omnilinkacp.com/delegation/callback"):
        odd = {**legacy("chatgpt", client_id="l"), "redirect_uris": [redirect]}
        assert classify(odd, ALLOWED).kind == DIRECT, redirect
    assert classify(legacy("chatgpt", client_id="l"), ("chatgpt.com",)).kind == DIRECT
    # The same shape on another allowed host is only ever a possible delegation *of that origin*.
    elsewhere = {**legacy("chatgpt", client_id="l"), "redirect_uris": ["https://chatgpt.com/delegation/callback"]}
    assert classify(elsewhere, ALLOWED) == gateways.Classification(POSSIBLE, "https://chatgpt.com", "chatgpt")

    fed = federate([{**legacy("chatgpt", client_id="l"), "grants": []}], ALLOWED)
    (gw,) = fed.gateways
    assert gw.members == [] and [m.client_id for m in gw.possible] == ["l"]
    assert gw.principals == [] and gw.active_grants() == []  # not counted as the gateway's
    assert fed.grouped("l")


def test_a_direct_client_claiming_the_gateway_with_another_redirect_origin_is_not_grouped():
    spoof = direct("OmniLink for chatgpt", client_id="s", software_id="omnilink-acp", software_version="9")
    c = classify(spoof, ALLOWED)
    assert c.kind == DIRECT and any("client_uri" in f for f in c.flags)
    # Even consistent claims on another origin never join the real gateway: the group key is the redirect origin.
    consistent = direct("OmniLink for x", client_id="t", software_id="omnilink-acp", client_uri="https://chatgpt.com")
    fed = federate([{**hosted("chatgpt", client_id="real"), "grants": []}, {**consistent, "grants": []}], ALLOWED)
    by_origin = {g.origin: [m.client_id for m in g.members] for g in fed.gateways}
    assert by_origin == {OMNI: ["real"], "https://chatgpt.com": ["t"]}


def test_a_client_uri_that_disagrees_with_the_redirect_origin_is_flagged():
    c = classify(hosted("chatgpt", client_id="m", client_uri="https://other.example"), ALLOWED)
    assert c.kind == DIRECT and c.flags == (f"its client_uri https://other.example does not match its redirect origin {OMNI}",)
    several = hosted("chatgpt", client_id="n", redirect_uris=[CALLBACK, "https://other.example/delegation/callback"])
    assert classify(several, ALLOWED).kind == DIRECT and "several origins" in classify(several, ALLOWED).flags[0]


def test_a_redirect_host_not_in_allowed_redirect_hosts_is_flagged():
    # Registration refuses such hosts; this is a client stored while the list was wider.
    c = classify(hosted("chatgpt", client_id="h"), ("chatgpt.com",))
    assert c.kind == DIRECT and any("acp.omnilinkacp.com is not in allowed_redirect_hosts" in f for f in c.flags)
    http = hosted("chatgpt", client_id="h", redirect_uris=["http://acp.omnilinkacp.com/delegation/callback"])
    assert classify(http, ALLOWED).kind == DIRECT


def test_offline_cli_links_are_direct_and_labelled_as_a_claim():
    cli = {"client_id": "cli", "client_name": "OmniLink for owner", "software_id": "omnilink-acp",
           "redirect_uris": ["http://127.0.0.1:53111/callback"]}
    c = classify(cli, ALLOWED + ("127.0.0.1",))
    assert c.kind == DIRECT and c.cli_link and c.flags == ()


def test_other_clients_are_direct_and_unflagged():
    for client in (direct(client_id="d"), direct("Claude", client_id="e", redirect="https://claude.ai/cb", software_id="x")):
        assert classify(client, ALLOWED) == gateways.Classification(DIRECT, origin_of_first(client), None)


def origin_of_first(client: dict) -> str:
    return gateways.origin_of(client["redirect_uris"][0])


# ------------------------------------------------------------------ statuses and history


def test_grant_statuses_active_revoked_superseded_and_expired(store):
    gid_old, _, _ = approve(store, legacy("chatgpt", client_id="old"))
    store.revoke_grant(gid_old, by="client")  # what OmniLink does after re-linking (RFC 7009)
    approve(store, hosted("chatgpt", client_id="new"))
    claude, _, _ = approve(store, hosted("claude", client_id="cl"))
    reauth, _, _ = approve(store, hosted("claude", client_id="cl"), supersedes=claude)
    gone, _, _ = approve(store, hosted("owner", client_id="ow"))
    store.revoke_grant(gone, by="owner")
    exp, _, _ = approve(store, hosted("claude-2", client_id="c2"))
    with store.update() as state:  # its refresh token lapses
        state["grants"][exp]["refresh_expires_at"] = time.time() - 1
    touch(store)

    (gw,) = federate(store.clients(), ALLOWED).gateways
    status = {m.client_id: [g.status for g in m.grants] for m in gw.members + gw.possible}
    assert status == {
        "new": [ACTIVE], "cl": [ACTIVE, SUPERSEDED], "ow": [REVOKED], "c2": [EXPIRED],
        "old": [SUPERSEDED],  # the legacy client was replaced by a newer verified registration
    }
    assert gw.principals == ["chatgpt", "claude", "claude-2", "owner"]
    old = next(m for m in gw.possible if m.client_id == "old")
    assert old.grants[0].by == "client" and old.grants[0].history[0]["text"] == "Revoked"
    assert next(m for m in gw.members if m.client_id == "ow").grants[0].by == "owner"


def test_ended_grant_records_keep_no_tokens_and_are_bounded(store):
    gid, access, refresh = approve(store, hosted("chatgpt", client_id="a"))
    store.revoke_grant(gid, by="owner")
    for _ in range(8):
        g, _, _ = approve(store, hosted("chatgpt", client_id="a"))
        store.revoke_grant(g)
    touch(store)
    client = store.get_client("a")
    raw = json.dumps(client)
    assert len(client["ended_grants"]) == 5
    for secret in (access, refresh, token_hash(access), token_hash(refresh)):
        assert secret not in raw
    assert not any(k in r for r in client["ended_grants"] for k in ("refresh_hash", "access", "used_refresh"))
    assert store.state["grants"] == {}  # ended grants are still dropped from the grants table


def test_clients_from_before_7b_with_no_history_still_show_a_status(store):
    store.save_client(legacy("chatgpt", client_id="older"))
    with store.update() as state:
        state["clients"]["older"]["authorized"] = True  # approved once; its grant ended before 7b
    (gw,) = federate(store.clients(), ALLOWED).gateways
    assert gw.possible[0].grants == [] and gw.possible[0].status == REVOKED


# ------------------------------------------------------------------ authorization isolation


def test_grouping_changes_no_scopes_devices_or_tokens(dash):
    store = dash.store
    member, member_access, member_refresh = approve(store, hosted("chatgpt", client_id="m"), devices=("hermes",))
    spoof, spoof_access, _ = approve(
        store, direct("OmniLink for chatgpt", client_id="s", software_id="omnilink-acp", client_uri=OMNI),
        devices=("hermes",),
    )

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, store)  # signing in records the authenticator code: a write of its own
            before = store.path.read_bytes()
            page = await http.get("/devices/endpoints")
            federate(store.clients(), ALLOWED)
            return before, page

    before, page = asyncio.run(scenario())
    after = store.path.read_bytes()
    assert after == before  # neither grouping nor showing the page wrote anything

    provider = ContextBridgeOAuthProvider(
        RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ, SCOPE_WRITE), allow_devices=("*",),
                       allowed_redirect_hosts=ALLOWED),
        store, ComputerAuditLog(store.path.parent / "a.jsonl", echo=False), offered_devices=lambda: ["hermes"],
    )
    for token, gid in ((member_access, member), (spoof_access, spoof)):
        access = asyncio.run(provider.load_access_token(token))
        # Exactly what the consent approved: a gateway member gets nothing extra, a spoof nothing less or more.
        assert access.scopes == [SCOPE_READ]
        assert access.claims == {
            "devices": ["hermes"],
            "device_scopes": {"hermes": [SCOPE_READ]},
            "account": "admin",
            "grant": gid,
            "grant_rev": 0,
        }
    for secret in (member_access, member_refresh, token_hash(member_access), token_hash(member_refresh)):
        assert secret not in page.text  # never on the dashboard


# ------------------------------------------------------------------ dashboard


def seed(store: OAuthStore) -> dict[str, str]:
    ids = {
        "chatgpt": approve(store, hosted("chatgpt", client_id="omni-chatgpt"), devices=("hermes", "raven"))[0],
        "claude": approve(store, hosted("claude", client_id="omni-claude"))[0],
        "legacy": approve(store, legacy("claude-code", client_id="omni-legacy"))[0],
        "direct": approve(store, direct(client_id="direct-chatgpt"))[0],
        "spoof": approve(store, direct("OmniLink for owner", client_id="spoof", software_id="omnilink-acp"))[0],
    }
    return ids


def test_endpoints_page_groups_gateways_apart_from_direct_connections(dash):
    ids = seed(dash.store)

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            return (await http.get("/devices/endpoints")).text

    page = asyncio.run(scenario())
    gw = section(page, 'id="gateways"', 'id="direct"')
    rest = page[page.index('id="direct"'):]
    assert "Connected gateways" in gw and "Origin allowed" in gw and "Gateway metadata matched" in gw
    assert '<span class="panel-title">acp.omnilinkacp.com</span>' in gw  # the card is titled by the verified host
    assert "delegated principals: chatgpt, claude (self-reported)" in gw
    assert "software_id omnilink-acp 0.1.0a1" in gw and "Self-reported by each client" in gw
    assert "Possible gateway delegations · no gateway metadata" in gw and "OmniLink for claude-code" in gw
    for key in ("chatgpt", "claude", "legacy"):
        assert f'id="{ids[key]}"' in gw and ids[key] not in rest
    for key in ("direct", "spoof"):
        assert f'id="{ids[key]}"' in rest and ids[key] not in gw
    assert "Claims OmniLink ACP · not verified" in rest and "Direct assistant access" in rest
    assert "Revoke all of this gateway's access (2)" in gw


def test_no_gateway_shows_an_empty_section(dash):
    approve(dash.store, direct(client_id="only"))

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            return (await http.get("/devices/endpoints")).text

    page = asyncio.run(scenario())
    assert "No gateway is connected" in page and 'id="only"' not in page  # panels are keyed by grant id
    assert "ChatGPT" in page[page.index('id="direct"'):]


# ------------------------------------------------------------------ revocation


def test_revoking_one_gateway_grant_leaves_the_rest(dash):
    ids = seed(dash.store)

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            done = await http.post("/devices/revoke-grant", data={"grant": ids["claude"], "confirm": "yes", "csrf": token})
            return done

    done = asyncio.run(scenario())
    assert done.status_code == 200 and "Revoked OmniLink for claude" in done.text
    grants = dash.store.state["grants"]
    assert grants[ids["claude"]]["revoked_at"] is not None
    assert all(grants[ids[k]]["revoked_at"] is None for k in ("chatgpt", "legacy", "direct", "spoof"))
    touch(dash.store)
    ended = dash.store.get_client("omni-claude")["ended_grants"][0]
    assert (ended["reason"], ended["by"]) == ("revoked", "owner")
    assert any(e["event"] == "oauth_grant_revoked" and e.get("grant") == ids["claude"] for e in dash.events())


def test_gateway_wide_revocation_asks_first_then_revokes_only_verified_members(dash):
    ids = seed(dash.store)

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            forged = await http.post("/devices/gateways/revoke", data={"origin": OMNI, "confirm": "yes", "csrf": "x"})
            ask = await http.post("/devices/gateways/revoke", data={"origin": OMNI, "csrf": token})
            untouched = all(g["revoked_at"] is None for g in dash.store.state["grants"].values())
            fingerprint = re.search(r'name="fingerprint" value="([^"]+)"', ask.text).group(1)
            done = await http.post(
                "/devices/gateways/revoke",
                data={"origin": OMNI, "confirm": "yes", "csrf": token, "fingerprint": fingerprint},
            )
            return forged, ask, untouched, done

    forged, ask, untouched, done = asyncio.run(scenario())
    assert forged.status_code == 303 and untouched  # nothing without a session token or before confirming
    assert ask.status_code == 200 and "Revoke all access of acp.omnilinkacp.com?" in ask.text
    assert "OmniLink for chatgpt · approved" in ask.text and "OmniLink for claude · approved" in ask.text
    assert "claude-code" not in ask.text and "ChatGPT" not in ask.text  # only verified members are listed
    assert "Not affected: direct assistant connections, and 1 possible delegation of this origin without gateway metadata" in ask.text
    assert "Revoked 2 grants of acp.omnilinkacp.com" in done.text
    touch(dash.store)
    active = {gid for gid, g in dash.store.state["grants"].items() if g["revoked_at"] is None}
    assert ids["chatgpt"] not in active and ids["claude"] not in active
    for key in ("legacy", "direct", "spoof"):  # possible delegations and direct clients are left alone
        assert ids[key] in active, key
    for client in ("omni-chatgpt", "omni-claude"):
        ended = dash.store.get_client(client)["ended_grants"][0]
        assert (ended["reason"], ended["by"]) == ("revoked", "owner")
    assert dash.store.get_client("omni-chatgpt") is not None  # kept, so it shows as revoked
    events = dash.events()
    per_grant = [e for e in events if e["event"] == "oauth_grant_revoked" and e.get("via") == "gateway"]
    assert sorted(e["grant"] for e in per_grant) == sorted([ids["chatgpt"], ids["claude"]])
    (summary,) = [e for e in events if e["event"] == "oauth_gateway_revoked"]
    assert summary["gateway"] == OMNI and sorted(summary["grants"]) == sorted([ids["chatgpt"], ids["claude"]])


def test_gateway_wide_revocation_refuses_a_set_the_owner_did_not_see(dash):
    ids = seed(dash.store)

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            stale = await http.post(
                "/devices/gateways/revoke",
                data={"origin": OMNI, "confirm": "yes", "csrf": token, "fingerprint": "not-what-was-shown"},
            )
            other = await http.post("/devices/gateways/revoke", data={"origin": "https://chatgpt.com", "confirm": "yes", "csrf": token})
            return stale, other

    stale, other = asyncio.run(scenario())
    assert "changed since you opened the page" in stale.text and other.status_code == 404
    assert all(g["revoked_at"] is None for g in dash.store.state["grants"].values())
    assert ids  # nothing revoked at all


# ------------------------------------------------------------------ discovery check


def test_discovery_check_runs_in_the_background_only_for_a_connected_gateway(dash):
    seed(dash.store)

    async def scenario():
        dash.release = asyncio.Event()
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            refused = await http.post("/devices/gateways/check", data={"origin": "https://chatgpt.com", "csrf": token})
            refused_private = await http.post("/devices/gateways/check", data={"origin": "https://10.0.0.1", "csrf": token})
            started = await http.post("/devices/gateways/check", data={"origin": OMNI, "csrf": token})  # returns at once
            dash.release.set()
            await dash.checker.wait()
            after = await http.get("/devices/endpoints")
            return refused, refused_private, started, after

    refused, refused_private, started, after = asyncio.run(scenario())
    assert refused.status_code == 404 and refused_private.status_code == 404
    assert "in the background" in started.text and "Checking issuer…" in started.text
    assert dash.fetch_calls == [OMNI]
    assert "Issuer verified" in after.text
    assert any(e["event"] == "oauth_gateway_checked" for e in dash.events())


def resolver(*addresses: str):
    async def resolve(host, port):
        resolve.calls.append((host, port))
        return list(addresses)

    resolve.calls = []
    return resolve


def run_fetch(handler, *, addresses=("93.184.216.34",), origin=OMNI, allowed=ALLOWED, **options):
    seen: list[httpx.Request] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)

    resolve = resolver(*addresses)
    result = asyncio.run(fetch_discovery(
        origin, allowed, resolve=resolve, transport=httpx.MockTransport(record), **options,
    ))
    return result, seen, resolve.calls


def test_discovery_fetch_checks_the_issuer_at_the_resolved_public_address():
    result, seen, _ = run_fetch(lambda r: httpx.Response(200, json={"issuer": OMNI + "/"}))
    assert result.ok and result.detail == "issuer matches the origin"
    (request,) = seen
    assert str(request.url) == "https://93.184.216.34" + gateways.DISCOVERY_PATH
    assert request.headers["host"] == "acp.omnilinkacp.com" and request.extensions["sni_hostname"] == "acp.omnilinkacp.com"

    wrong, _, _ = run_fetch(lambda r: httpx.Response(200, json={"issuer": "https://elsewhere.example"}))
    assert not wrong.ok and "issuer is https://elsewhere.example" in wrong.detail


def test_discovery_fetch_never_follows_redirects():
    result, seen, _ = run_fetch(lambda r: httpx.Response(302, headers={"location": "http://169.254.169.254/"}))
    assert not result.ok and "redirects are not followed" in result.detail and len(seen) == 1


@pytest.mark.parametrize("address", ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "::1", "fd00::1", "::ffff:10.0.0.1"])
def test_discovery_fetch_refuses_private_and_loopback_addresses(address):
    result, seen, _ = run_fetch(lambda r: httpx.Response(200, json={"issuer": OMNI}), addresses=("93.184.216.34", address))
    assert not result.ok and "private or reserved" in result.detail and seen == []
    allowed, _, _ = run_fetch(lambda r: httpx.Response(200, json={"issuer": OMNI}), addresses=(address,), allow_private=True)
    assert allowed.ok  # only when explicitly allowed


@pytest.mark.parametrize("origin", ["http://acp.omnilinkacp.com", "https://unlisted.example", OMNI + "/path"])
def test_discovery_fetch_only_contacts_allowed_https_origins(origin):
    result, seen, resolved = run_fetch(lambda r: httpx.Response(200, json={"issuer": origin}), origin=origin)
    assert not result.ok and seen == [] and resolved == []


@pytest.mark.parametrize("length", ["not-a-number", "-1", "1e9", "12, 12"])
def test_discovery_fetch_survives_a_malformed_content_length(length):
    """CB-05: a bad Content-Length is ignored; the streaming size cap still bounds what is read."""
    ok, _, _ = run_fetch(lambda r: httpx.Response(200, headers={"content-length": length}, content=b'{"issuer": "%s"}' % OMNI.encode()))
    assert ok.ok, ok.detail
    big, _, _ = run_fetch(lambda r: httpx.Response(200, headers={"content-length": length}, content=b"{" + b" " * 70_000 + b"}"))
    assert not big.ok and "too large" in big.detail


def test_discovery_fetch_bounds_size_and_time():
    big, _, _ = run_fetch(lambda r: httpx.Response(200, content=b"{" + b" " * 70_000 + b"}"))
    assert not big.ok and "too large" in big.detail

    async def slow(host, port):
        await asyncio.sleep(5)
        return ["93.184.216.34"]

    result = asyncio.run(fetch_discovery(OMNI, ALLOWED, resolve=slow, timeout=0.05))
    assert not result.ok and "no answer within" in result.detail


def test_a_grant_replaced_on_reconnect_reads_as_superseded(store):
    """Forward compatible with PR #91, which marks a grant a reconnect replaced with ``replaced``."""
    gid, _, _ = approve(store, hosted("chatgpt", client_id="a"))
    with store.update() as state:
        state["grants"][gid]["revoked_at"] = time.time()
        state["grants"][gid]["replaced"] = True
    (gw,) = federate(store.clients(), ALLOWED).gateways
    assert gw.members[0].grants[0].status == SUPERSEDED
    touch(store)
    assert store.get_client("a")["ended_grants"][0]["reason"] == "superseded"
