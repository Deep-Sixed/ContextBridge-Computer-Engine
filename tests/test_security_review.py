"""Regression tests for the security review of PR #149 at 8b3f8eb (findings CB-01 to CB-04).

Each test failed on 8b3f8eb and passes with the fix; see docs/gateway-federation.md.
"""

from __future__ import annotations

import asyncio
import re
import time
from urllib.parse import parse_qs, urlsplit

import anyio
from test_dashboard import csrf, sign_in
from test_gateways import ALLOWED, OMNI, approve as store_approve, dash, direct, hosted, seed, store  # noqa: F401
from test_oauth import REDIRECT, MAX_CLIENTS, approve, exchange, register, remote, start_authorization  # noqa: F401

from contextbridge.oauth import gateways
from contextbridge.oauth.gateways import DiscoveryResult
from contextbridge.oauth.store import OAuthStore


def _active(store: OAuthStore, n: int, prefix: str = "busy") -> None:
    for i in range(n):
        # Each its own assistant: clients of one name would be reconnects, each replacing the one before.
        store_approve(store, direct(f"{prefix}-{i:02d}", client_id=f"{prefix}-{i:02d}"))


def _approved_then_revoked(store: OAuthStore, client_id: str) -> str:
    """A client the owner approved once (set up directly: each consent needs a fresh authenticator code)."""
    gid, _, _ = store_approve(store, direct(client_id=client_id, redirect=REDIRECT, token_endpoint_auth_method="none"))
    store.revoke_grant(gid)
    return client_id


# ------------------------------------------------------------------ CB-01


def test_cb01_unauthenticated_register_and_authorize_flood_cannot_block_registration(remote):
    """Opening /authorize needs no owner credentials, so an open consent request alone must not hold a slot."""

    async def scenario():
        async with await remote.client() as http:
            for n in range(MAX_CLIENTS):  # every slot: registered and with a consent request open
                client_id = (await register(http, name=f"Flood {n}")).json()["client_id"]
                await start_authorization(http, client_id)
            return await register(http, name="Legitimate")

    legitimate = anyio.run(scenario)
    assert legitimate.status_code == 201, legitimate.text
    assert len(remote.store.state["clients"]) == MAX_CLIENTS


def test_cb01_an_approved_clients_consent_request_and_issued_codes_still_protect(remote):
    """What stays protected: an approved client reconnecting, and a code the owner approved but not yet exchanged."""

    async def scenario():
        async with await remote.client() as http:
            # "returning": approved before, its grant since revoked, now back on the consent page.
            returning = _approved_then_revoked(remote.store, "returning")
            await start_authorization(http, returning)
            # "exchanging": approved just now, its code not yet exchanged.
            exchanging = (await register(http, name="Exchanging")).json()["client_id"]
            _, page = await start_authorization(http, exchanging)
            await approve(http, page, remote.store)
            _active(remote.store, MAX_CLIENTS - 2)
            refused = await register(http, name="Newcomer")
            return returning, exchanging, refused

    returning, exchanging, refused = anyio.run(scenario)
    assert refused.status_code == 400 and "too many registered clients" in refused.text
    assert remote.store.get_client(returning) is not None and remote.store.get_client(exchanging) is not None


# ------------------------------------------------------------------ CB-02


def test_cb02_restoring_a_client_at_approval_respects_other_protected_authorizations(remote):
    """The approval path that puts a pushed-out client back uses the same eligibility rule as registration."""

    async def scenario():
        async with await remote.client() as http:
            protected = _approved_then_revoked(remote.store, "reconnecting")  # older: first candidate by age
            time.sleep(0.01)
            plain = _approved_then_revoked(remote.store, "idle")
            await start_authorization(http, protected)  # the owner is being asked about it again right now
            waiting = (await register(http, name="Waiting")).json()["client_id"]
            verifier, page = await start_authorization(http, waiting)
            _active(remote.store, MAX_CLIENTS - 3)
            with remote.store.update() as state:  # a flood pushed the waiting (never-approved) client out ...
                del state["clients"][waiting]
            _active(remote.store, 1, prefix="late")  # ... and took its slot: the table is full again
            approved = await approve(http, page, remote.store)  # the owner approves it: it must come back
            code = parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
            tokens = await exchange(http, waiting, verifier, code)
            return protected, plain, waiting, tokens

    protected, plain, waiting, tokens = anyio.run(scenario)
    assert tokens.status_code == 200, tokens.text
    store = remote.store
    assert store.get_client(waiting) is not None
    assert store.get_client(protected) is not None  # its consent request in progress protected it
    assert store.get_client(plain) is None  # the unprotected ended client made room instead


# ------------------------------------------------------------------ CB-03


def test_cb03_gateway_revocation_refuses_when_the_grants_change_between_confirmation_and_execution(dash, monkeypatch):
    ids = seed(dash.store)
    real = gateways.federate
    armed = {"on": False}

    def federate_with_a_concurrent_approval(*args, **kwargs):
        result = real(*args, **kwargs)
        if armed["on"]:
            armed["on"] = False
            # Another process (the consent page) approves a new delegation of this gateway right now.
            other = OAuthStore(dash.store.path)
            armed["new"] = store_approve(other, hosted("claude-2", client_id="omni-claude-2"))[0]
        return result

    monkeypatch.setattr(gateways, "federate", federate_with_a_concurrent_approval)

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            ask = await http.post("/devices/gateways/revoke", data={"origin": OMNI, "csrf": token})
            fingerprint = re.search(r'name="fingerprint" value="([^"]+)"', ask.text).group(1)
            armed["on"] = True  # the change lands after the confirmation page was shown
            return await http.post(
                "/devices/gateways/revoke",
                data={"origin": OMNI, "confirm": "yes", "csrf": token, "fingerprint": fingerprint},
            )

    done = asyncio.run(scenario())
    assert "changed since you opened the page" in done.text
    live = {g for g, v in dash.store.state["grants"].items() if v["revoked_at"] is None}
    assert {ids["chatgpt"], ids["claude"], armed["new"]} <= live  # nothing revoked: not what was confirmed
    assert not any(e["event"] == "oauth_gateway_revoked" for e in dash.events())


# ------------------------------------------------------------------ CB-04


def test_cb04_the_dashboard_shows_four_separate_facts_never_one_verified_label(dash):
    seed(dash.store)

    async def scenario():
        dash.release = asyncio.Event()
        dash.release.set()
        async with dash.client() as http:
            await sign_in(http, dash.store)
            before = (await http.get("/devices/endpoints")).text
            token = csrf(before)
            await http.post("/devices/gateways/check", data={"origin": OMNI, "csrf": token})
            await dash.checker.wait()
            checked = (await http.get("/devices/endpoints")).text
            ask = await http.post("/devices/gateways/revoke", data={"origin": OMNI, "csrf": token})
            fingerprint = re.search(r'name="fingerprint" value="([^"]+)"', ask.text).group(1)
            await http.post("/devices/gateways/revoke", data={"origin": OMNI, "confirm": "yes", "csrf": token, "fingerprint": fingerprint})
            revoked = (await http.get("/devices/endpoints")).text
            return before, checked, revoked

    before, checked, revoked = asyncio.run(scenario())

    def card(page: str) -> str:
        return page[page.index('id="gateways"'):page.index("Possible gateway delegations")]

    for page in (before, checked, revoked):
        assert "Redirect origin verified" not in page and "Origin verified" not in page
        assert "Gateway metadata matched" in card(page) and "Origin allowed" in card(page)
    assert "Issuer not checked" in card(before) and "Issuer verified" not in card(before)
    assert "Issuer verified" in card(checked)
    assert "Authorization active" in card(before) and "No active authorization" in card(revoked)
    # Each is its own statement, not folded into one label.
    facts = re.findall(r'data-fact="([a-z-]+)"', card(before))
    assert facts[:4] == ["metadata", "origin", "issuer", "authorization"]


def test_cb04_a_failed_or_mismatched_issuer_check_is_not_shown_as_verified(dash):
    seed(dash.store)
    dash.checker._fetch = _failing_fetch

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            await http.post("/devices/gateways/check", data={"origin": OMNI, "csrf": token})
            await dash.checker.wait()
            return (await http.get("/devices/endpoints")).text

    page = asyncio.run(scenario())
    gw = page[page.index('id="gateways"'):page.index('id="direct"')]
    assert "Issuer not verified" in gw and "Issuer verified" not in gw


async def _failing_fetch(origin, allowed_hosts, **_):
    return DiscoveryResult(origin, False, "issuer is https://elsewhere.example, not " + origin, time.time())
