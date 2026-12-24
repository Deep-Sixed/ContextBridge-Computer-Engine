"""Named connections (PR #91) beside gateway delegations, client eviction and revoke listeners."""

from __future__ import annotations

import asyncio
import re

import anyio
from test_dashboard import csrf, sign_in
from test_gateways import approve as store_approve, dash, direct, hosted, store  # noqa: F401
from test_oauth import PASSPHRASE, approve, form_fields, next_code, register, remote, start_authorization  # noqa: F401

from contextbridge.computer.scopes import SCOPE_READ
from contextbridge.oauth.provider import ContextBridgeOAuthProvider, _Pending


def test_replacing_a_connection_tells_the_revoke_listeners(store):  # noqa: F811
    """Listeners stop what a grant has running (browser instances): a replaced grant must reach them too."""
    told: list = []
    store.add_revoke_listener(told.extend)
    old, _, _ = store_approve(store, direct(client_id="gpt-1"))
    assert told == []
    new, _, _ = store_approve(store, direct(client_id="gpt-2"))  # the same assistant, registered again
    assert told == [("gpt-1", old, 0)]
    grants = {g["grant_id"]: g for c in store.clients() for g in c["grants"]}
    assert grants[old]["superseded_by"] == new and grants[new]["revoked_at"] is None


def test_bulk_revocation_never_reaches_a_gateways_delegations(dash):  # noqa: F811
    delegated, _, _ = store_approve(dash.store, hosted("chatgpt", client_id="omni-1"))
    mine, _, _ = store_approve(dash.store, direct(client_id="gpt-1"))

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            page = await http.get("/devices/endpoints")
            form = {"csrf": csrf(page.text), "grant": delegated}
            replies = [
                await http.post(f"/devices/{action}", data={**form, "confirm": "yes", "grants": delegated, "label": "x"})
                for action in ("revoke-older", "revoke-assistant", "label")
            ]
            return page.text, replies

    page, replies = asyncio.run(scenario())
    assert [r.status_code for r in replies] == [404, 404, 400]
    active = dash.store.active_grant_owners()
    assert {g for _, g, _ in active} == {delegated, mine}
    panel = page[page.index(f'id="{delegated}"'):].split('class="grant"', 1)[0]
    assert "/devices/revoke-grant" in panel and "/devices/label" not in panel


def test_revoking_an_assistant_refuses_when_its_connections_changed_since_the_page(dash):  # noqa: F811
    first, _, _ = store_approve(dash.store, direct(client_id="gpt-1"))
    dash.store.set_label(first, "elsewhere")
    second, _, _ = store_approve(dash.store, direct(client_id="gpt-2"))

    def fields(page: str) -> dict[str, str]:
        return dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]*)"', page))

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            token = csrf((await http.get("/devices/endpoints")).text)
            ask = await http.post("/devices/revoke-assistant", data={"csrf": token, "grant": second})
            dash.store.set_label(first, "ChatGPT")  # the other one joins this connection meanwhile
            stale = await http.post("/devices/revoke-assistant", data=fields(ask.text))
            untouched = len(dash.store.active_grant_owners())
            done = await http.post("/devices/revoke-assistant", data=fields(stale.text))
            return stale, untouched, done

    stale, untouched, done = asyncio.run(scenario())
    assert "changed since you opened this page" in stale.text and untouched == 2
    assert "Revoked 2 connections of ChatGPT" in done.text
    assert dash.store.active_grant_owners() == set()


def test_consent_still_asks_which_connection_when_the_client_was_evicted_meanwhile(remote):  # noqa: F811
    kept, _, _ = store_approve(remote.store, direct("Claude", client_id="chris", redirect="https://claude.ai/cb"))

    async def scenario():
        async with await remote.client() as http:
            client_id = (await register(http)).json()["client_id"]
            _, page = await start_authorization(http, client_id)
            with remote.store.update() as state:  # a full table pushed the never-approved client out
                del state["clients"][client_id]
            unclear = await approve(http, page, remote.store)
            taken = await http.post("/consent", data={
                **form_fields(page.text), "scope": SCOPE_READ, "device": "local", "passphrase": PASSPHRASE,
                "totp": next_code(remote.store), "action": "approve", "connection": "new", "new_label": "claude",
            })
            return unclear, taken

    unclear, taken = anyio.run(scenario)
    assert unclear.status_code == taken.status_code == 400  # neither replaces the existing connection silently
    assert "Choose which connection this is" in unclear.text and "Choose which connection this is" in taken.text
    assert kept in {g for _, g, _ in remote.store.active_grant_owners()}


def test_a_gateway_relink_preselects_its_principal_and_a_direct_client_nothing(dash, policy, tmp_path):  # noqa: F811
    from test_gateways import ALLOWED
    from test_oauth import PUBLIC

    from contextbridge.computer.audit import ComputerAuditLog
    from contextbridge.oauth.provider import RemoteSettings

    provider = ContextBridgeOAuthProvider(
        RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ,), allow_devices=("*",), allowed_redirect_hosts=ALLOWED),
        dash.store, ComputerAuditLog(tmp_path / "a.jsonl", echo=False), offered_devices=lambda: [],
    )

    def rows(client: dict) -> str:
        pending = _Pending(
            client_id=client["client_id"], client_name=client["client_name"], client_scopes=(SCOPE_READ,),
            params=None, form_token="t", expires_at=0, client=client,
        )
        return provider._connection_rows(pending, None, "admin")

    store_approve(dash.store, hosted("chatgpt", client_id="omni-1"))
    store_approve(dash.store, direct(client_id="gpt-1"))
    relink, reconnect = hosted("chatgpt", client_id="omni-2"), direct(client_id="gpt-2")
    dash.store.save_client(relink)
    dash.store.save_client(reconnect)
    assert 'value="OmniLink for chatgpt" checked' in rows(relink)
    assert 'value="ChatGPT"' in rows(reconnect) and "checked" not in rows(reconnect)
