"""Consent limited to the devices a client asks for.

A client may name the devices it wants with ``devices`` on ``/authorize`` (space-separated,
like ``scope``). The consent page then offers only those, among the devices offered to remote
clients, and an approval naming any other device is held to them. A request can narrow the
owner's choice, never widen it. A client naming no devices sees the page as before."""

from __future__ import annotations

import json
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx
import pytest
from test_dashboard import public_key
from test_oauth import PUBLIC, REDIRECT, approve, exchange, pkce, register
from test_oauth import store  # noqa: F401  (the fixture)

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.server import SCOPE_READ, SCOPE_WRITE, build_router
from contextbridge.oauth.provider import MAX_REQUESTED_DEVICES, RemoteSettings, requested_devices
from contextbridge.oauth.remote import create_remote_server
from contextbridge.remote.registry import DeviceRegistry

FLEET = ["friday", "thanatos", "hermes", "omnilink"]


@pytest.fixture
def fleet(policy, tmp_path, store):
    """A gateway offering four devices to remote clients."""
    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    settings = RemoteSettings(
        public_url=PUBLIC,
        allow_scopes=(SCOPE_READ, SCOPE_WRITE),
        allow_devices=("*",),
        allowed_redirect_hosts=("claude.ai", "localhost"),
    )
    registry = DeviceRegistry(tmp_path / "devices.json")
    for name in FLEET:
        registry.register(name, public_key(), [SCOPE_READ, SCOPE_WRITE])
    server = create_remote_server(
        build_router(policy, audit=audit), audit=audit, settings=settings, store=store, registry=registry,
    )
    server.auth._offered_devices = lambda: list(FLEET)
    app = server.http_app()

    async def client() -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=PUBLIC)

    return SimpleNamespace(client=client, store=store, audit_path=audit_path)


async def authorize(http, client_id, *, devices=None, raw_query=None):
    verifier, challenge = pkce()
    params = {
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT, "code_challenge": challenge,
        "code_challenge_method": "S256", "state": "s1", "resource": PUBLIC + "/mcp", "scope": SCOPE_READ,
    }
    if devices is not None:
        params["devices"] = devices
    url = "/authorize?" + httpx.QueryParams(params).__str__() + (raw_query or "")
    return verifier, await http.get(url)


async def consent_page(http, answer):
    assert answer.status_code == 302, answer.text
    location = urlsplit(answer.headers["location"])
    assert location.path == "/consent", answer.headers["location"]
    return await http.get(f"/consent?{location.query}")


def offered(page) -> list[str]:
    return re.findall(r'name="device" value="([^"]+)"', page.text)


def test_the_page_offers_only_the_requested_devices_and_none_starts_checked(fleet):
    async def scenario():
        async with await fleet.client() as http:
            client_id = (await register(http)).json()["client_id"]
            page = await consent_page(http, (await authorize(http, client_id, devices="thanatos friday"))[1])
            plain = await consent_page(http, (await authorize(http, client_id))[1])
            return page, plain

    page, plain = anyio.run(scenario)
    assert offered(page) == ["thanatos", "friday"]
    assert "hermes" not in page.text and "omnilink" not in page.text
    assert 'name="device" value="thanatos" checked' not in page.text   # each device is still a deliberate tick
    assert "asked for these devices only" in page.text
    assert 'autocomplete="off"' in page.text                           # no ticks restored by the browser
    assert offered(plain) == FLEET and "asked for these devices only" not in plain.text


def test_an_approval_is_held_to_the_requested_devices(fleet):
    """A form naming more devices than requested (an edited page, or ticks a browser
    restored) grants only the requested ones; naming none of them grants nothing."""
    async def scenario():
        async with await fleet.client() as http:
            client_id = (await register(http)).json()["client_id"]
            verifier, answer = await authorize(http, client_id, devices="friday thanatos")
            page = await consent_page(http, answer)
            outside = await approve(http, page, fleet.store, devices=("hermes", "omnilink"))
            granted = await approve(http, page, fleet.store, devices=("friday", "hermes", "thanatos", "omnilink"))
            code = parse_qs(urlsplit(granted.headers["location"]).query)["code"][0]
            tokens = await exchange(http, client_id, verifier, code)
            return outside, granted, tokens

    outside, granted, tokens = anyio.run(scenario)
    assert outside.status_code == 400 and "Choose at least one permission and one device" in outside.text
    assert granted.status_code == 302 and tokens.status_code == 200, tokens.text
    (grant,) = fleet.store.state["grants"].values()
    assert fleet.store.view(grant)["devices"] == ["friday", "thanatos"]
    events = [json.loads(line) for line in fleet.audit_path.read_text().splitlines()]
    requested = [e for e in events if e["event"] == "oauth_authorization_requested"]
    assert requested[-1]["devices"] == ["friday", "thanatos"]
    assert [e for e in events if e["event"] == "oauth_consent_granted"][-1]["devices"] == ["friday", "thanatos"]


def test_a_request_never_widens_the_offer(fleet):
    """Devices not offered to remote clients stay out, even when requested by name; the
    page says which were asked for and are not available."""
    async def scenario():
        async with await fleet.client() as http:
            client_id = (await register(http)).json()["client_id"]
            some = await consent_page(http, (await authorize(http, client_id, devices="friday gone"))[1])
            none = await consent_page(http, (await authorize(http, client_id, devices="gone elsewhere"))[1])
            refused = await approve(http, none, fleet.store, devices=("friday",))
            return some, none, refused

    some, none, refused = anyio.run(scenario)
    assert offered(some) == ["friday"] and "not available here: gone" in some.text
    assert offered(none) == [] and "None of the devices this client asked for are available" in none.text
    assert refused.status_code == 400 and not fleet.store.state["grants"]


@pytest.mark.parametrize("query", [
    "&devices=",                                      # names nothing
    "&devices=%20%20",
    "&devices=friday&devices=thanatos",               # given twice
    "&devices=Friday",                                # not a device name
    "&devices=friday%2Cthanatos",                     # comma-separated
    "&devices=" + "%20".join(f"d{i}" for i in range(MAX_REQUESTED_DEVICES + 1)),
    "&devices=%3Cscript%3E",
])
def test_a_malformed_device_request_is_refused_back_to_the_client(fleet, query):
    async def scenario():
        async with await fleet.client() as http:
            client_id = (await register(http)).json()["client_id"]
            return (await authorize(http, client_id, raw_query=query))[1]

    answer = anyio.run(scenario)
    assert answer.status_code == 302
    location = urlsplit(answer.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == REDIRECT
    assert parse_qs(location.query)["error"] == ["invalid_request"]


def test_the_parameter_is_parsed_in_order_without_repeats():
    assert requested_devices(b"") is None
    assert requested_devices(b"scope=x") is None
    assert requested_devices(b"devices=thanatos+friday+thanatos") == ("thanatos", "friday")
    assert requested_devices(b"devices=friday%20%20thanatos") == ("friday", "thanatos")
    assert not isinstance(requested_devices(b"devices=friday"), Exception)
    for bad in (b"devices=", b"devices=a&devices=b", b"devices=UPPER", b"devices=-x", b"devices=a.b"):
        assert isinstance(requested_devices(bad), Exception), bad


def test_the_request_does_not_leak_into_the_next_one(fleet):
    """The requested devices belong to one request: a later request naming none sees every device."""
    async def scenario():
        async with await fleet.client() as http:
            client_id = (await register(http)).json()["client_id"]
            await authorize(http, client_id, devices="friday")
            return await consent_page(http, (await authorize(http, client_id))[1])

    assert offered(anyio.run(scenario)) == FLEET


def test_reauthorization_from_the_dashboard_stays_within_the_requested_devices(fleet):
    """A re-authorization the owner asked for from the dashboard still preselects the owner's
    choice, and a request naming fewer devices still narrows the page."""
    async def scenario():
        async with await fleet.client() as http:
            client_id = (await register(http)).json()["client_id"]
            verifier, answer = await authorize(http, client_id, devices="friday thanatos")
            page = await consent_page(http, answer)
            granted = await approve(http, page, fleet.store, devices=("friday", "thanatos"))
            code = parse_qs(urlsplit(granted.headers["location"]).query)["code"][0]
            assert (await exchange(http, client_id, verifier, code)).status_code == 200
            (grant_id,) = fleet.store.state["grants"]
            fleet.store.request_reauth(grant_id, [SCOPE_READ])
            both = await consent_page(http, (await authorize(http, client_id, devices="friday thanatos"))[1])
            one = await consent_page(http, (await authorize(http, client_id, devices="friday"))[1])
            return both, one

    both, one = anyio.run(scenario)
    assert offered(both) == ["friday", "thanatos"]
    assert 'value="friday" checked' in both.text and 'value="thanatos" checked' in both.text
    assert offered(one) == ["friday"] and 'value="friday" checked' in one.text
