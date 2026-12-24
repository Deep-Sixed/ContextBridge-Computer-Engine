"""Removing a user account: nothing it approved works again, and its devices wait, blocked, for the admin."""

from __future__ import annotations

import asyncio
import json
import re
import time
from types import SimpleNamespace

import pytest
from test_accounts import EMAIL, PASSWORD, join, login, site  # noqa: F401  (site is a fixture)
from test_dashboard import csrf, public_key, sign_in
from test_device_transfer import SCOPES, ask, give
from test_ownership import RAVEN, users_agent
from test_remote import DEVICE, PY, connected_agent, events, gateway, wait_for
from test_user_access import DANA, add_device, asked, hosted, user_id

from contextbridge.computer.scopes import SCOPE_EXECUTE, SCOPE_READ
from contextbridge.computer.sync_state import SyncStates
from contextbridge.oauth.store import OAuthStateError, new_token
from contextbridge.ownership import ADMIN
from contextbridge.remote.hub import RemoteDenied
from contextbridge.remote.protocol import FEATURE_RELEASE
from contextbridge.remote.registry import DeviceRegistry, RegistryError


async def admin_page(http, store) -> str:
    await sign_in(http, store)
    return csrf((await http.get("/devices/accounts")).text)


async def change(http, token, action, target, **extra):
    return await http.post("/devices/accounts/change", data={"csrf": token, "action": action, "target": target, **extra})


def quarantined_rows(page: str) -> list[str]:
    section = page.partition("Quarantined devices")[2]
    return re.findall(r'class="name">([^<]+)<', section)


# ------------------------------------------------------------------ with a connected computer


def test_removal_ends_everything_and_the_device_waits_for_the_admin(tmp_path, workspace, policy):
    import psutil

    hers = tmp_path / "hers"
    (hers / "docs").mkdir(parents=True)
    (hers / "work").mkdir()
    (hers / "docs" / "notes.md").write_text("raven's notes\n", newline="\n")

    async def scenario():
        async with hosted(tmp_path, workspace, policy, SCOPES) as host, host.client() as raven, host.client() as admin:
            await join(raven, host)
            old = user_id(host)
            async with users_agent(tmp_path / "agent2", hers, host.gw, old) as record:
                _, token, refresh = give(host.store, account=old, client_id="ravens")
                async with host.assistant(token) as claude:
                    started = (await claude.call_tool("start_process", {
                        "command": f'{PY} -c "import time; time.sleep(600)"', "device": DEVICE})).structured_content
                page = await admin_page(admin, host.store)
                asked_first = await change(admin, page, "remove", old)
                assert host.accounts.user(old) and host.registry.get(record.device_id).quarantine is None
                removed = await change(admin, page, "remove", old, confirm="yes")
                await wait_for(lambda: not psutil.pid_exists(started["pid"])
                               or psutil.Process(started["pid"]).status() == psutil.STATUS_ZOMBIE)
                await wait_for(lambda: host.gw.hub.transfer_status(host.registry.get(record.device_id)) == "released")
                with pytest.raises(Exception, match="401|Unauthorized"):
                    async with host.assistant(token) as claude:
                        await claude.list_tools()
                signed_out = await raven.get("/account/devices")
                back_in = await login(raven)
                with pytest.raises(RemoteDenied, match="quarantined"):
                    await ask(host.gw, "get_system_info", {}, account=old)
                await ask(host.gw, "get_system_info", {})  # the admin's device of that name goes on working
                connected = host.gw.hub._connections.get(record.device_id) is not None

                # The same person is invited again: a new account, with nothing of the old one.
                await join(raven, host)
                new = user_id(host)
                home = await raven.get("/account/devices")
                ends = await raven.get("/account/devices/endpoints")

                # The admin gives the device to it.
                form = await admin.post("/devices/give", data={"csrf": page, "device_id": record.device_id})
                sent = await admin.post("/devices/give", data={
                    "csrf": page, "device_id": record.device_id, "confirm": "yes", "to": new})
                await wait_for(lambda: host.registry.by_name(DEVICE, new) is not None)
                info = await ask(host.gw, "get_system_info", {}, account=new)
                final = host.registry.get(record.device_id)
                return SimpleNamespace(
                    asked=asked_first, removed=removed, signed_out=signed_out, back_in=back_in, connected=connected,
                    old=old, new=new, home=home, ends=ends, form=form, sent=sent, info=info, final=final,
                    refresh=host.store.find_refresh(refresh), log=events(host.audit_path), state=json.dumps(host.store.state),
                )

    r = asyncio.run(scenario())
    assert "Remove account" in r.asked.text and "quarantined" in r.asked.text
    assert quarantined_rows(r.removed.text) == [DEVICE] and "1 device is quarantined" in r.removed.text
    assert r.signed_out.status_code == 303 and r.back_in.status_code == 401 and r.connected
    assert r.old != r.new and DEVICE not in r.home.text and "ravens" not in r.ends.text
    assert "still be" in r.form.text and "Site admin (you)" in r.form.text and "Transferring" in r.sent.text
    assert r.info and (r.final.owner, r.final.quarantine, r.final.transfer) == (r.new, None, None)
    assert r.refresh is None and r.old not in r.state
    names = [e["event"] for e in r.log if e["event"] in ("device_quarantined", "account_removed", "device_transferred")]
    assert names == ["device_quarantined", "account_removed", "device_transferred"]
    assert EMAIL not in json.dumps(r.log)


def test_a_quarantined_device_with_an_old_agent_still_refuses(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, users_agent(tmp_path / "agent2", workspace, gw, RAVEN) as record:
            gw.hub._connections[record.device_id].features -= {FEATURE_RELEASE}
            await ask(gw, "get_system_info", {}, account=RAVEN)
            gw.registry.quarantine_account(RAVEN)
            with pytest.raises(RemoteDenied, match="quarantined"):
                await ask(gw, "get_system_info", {}, account=RAVEN)
            gw.hub.check_transfers()
            await asyncio.sleep(0.7)
            return gw.hub.transfer_status(gw.registry.get(record.device_id)), gw.hub.online_tools(account=RAVEN)

    assert asyncio.run(scenario()) == ("unsupported", frozenset())


def test_a_transfer_to_the_removed_account_is_cancelled(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            conn = gw.hub.connection(DEVICE)
            conn.features -= {FEATURE_RELEASE}  # so it waits
            gw.registry.start_transfer(conn.device.device_id, owner=ADMIN, to=RAVEN)
            gw.hub.check_transfers()
            assert gw.registry.quarantine_account(RAVEN) == []
            gw.hub.check_transfers()
            return gw.registry.by_name(DEVICE), await ask(gw, "get_system_info", {})

    kept, info = asyncio.run(scenario())
    assert kept.owner == ADMIN and kept.blocked is None and info


# ------------------------------------------------------------------ the dashboard and the records


def test_the_admin_deletes_a_quarantined_device_and_reaches_no_other_that_way(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as dana, site.client() as admin:
            await join(raven, site)
            await join(dana, site, email=DANA)
            await add_device(raven, "tablet")
            await add_device(dana, "phone")
            page = await admin_page(admin, site.store)
            ids = {n: site.registry.by_name(n, user_id(site, e)).device_id for n, e in (("tablet", EMAIL), ("phone", DANA))}
            forged = await change(admin, "x", "remove", user_id(site), confirm="yes")
            own = await change(admin, page, "remove", next(a["id"] for a in site.accounts.all() if a["kind"] == "admin"), confirm="yes")
            early = await change(admin, page, "delete-device", ids["tablet"], confirm="yes")
            theirs = [await admin.post(f"/devices/{path}", data={
                "csrf": page, "device_id": ids["phone"], "confirm": "yes", "to": ADMIN}) for path in ("give", "keep")]
            still = [site.registry.get(i).blocked for i in ids.values()]
            await change(admin, page, "remove", user_id(site), confirm="yes")
            listed = await admin.get("/devices/accounts")
            await admin.post("/devices/give", data={
                "csrf": page, "device_id": ids["tablet"], "confirm": "yes", "to": user_id(site, DANA)})
            moving = await admin.get("/devices/accounts")
            kept = await admin.post("/devices/keep", data={"csrf": page, "device_id": ids["tablet"]})
            after_keep = site.registry.get(ids["tablet"])
            asks = await change(admin, page, "delete-device", ids["tablet"])
            present = site.registry.get(ids["tablet"]).active
            gone = await change(admin, page, "delete-device", ids["tablet"], confirm="yes")
            return (forged, own, early, theirs, still, listed, moving, kept, after_keep, asks, present, gone, ids,
                    await dana.get("/account/devices"))

    (forged, own, early, theirs, still, listed, moving, kept, after_keep, asks, present, gone, ids, danas) = asyncio.run(scenario())
    assert forged.status_code == 303 and own.status_code == early.status_code == 400
    assert [t.status_code for t in theirs] == [404, 409] and still == [None, None]
    assert quarantined_rows(listed.text) == ["tablet"] and EMAIL not in listed.text
    assert "Being transferred" in moving.text and "stays quarantined" in kept.text
    assert after_keep.quarantine and after_keep.transfer is None
    assert "Delete tablet?" in asks.text and present
    assert not site.registry.get(ids["tablet"]).active and quarantined_rows(gone.text) == []
    assert "phone" in danas.text and site.registry.get(ids["phone"]).active


def test_nothing_approved_before_a_removal_can_be_finished_after_it(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as dana, site.client() as admin:
            await join(raven, site)
            await join(dana, site, email=DANA)
            await add_device(raven, "tablet")
            await add_device(dana, "phone")
            old, other = user_id(site), user_id(site, DANA)
            _, hers, _ = give(site.store, account=old, client_id="ravens", devices=("tablet",), scopes=(SCOPE_READ,))
            _, danas, _ = give(site.store, account=other, client_id="danas", devices=("phone",), scopes=(SCOPE_READ,))
            mine, admins, _ = give(site.store, client_id="mine", devices=("hermes",), scopes=(SCOPE_READ,))
            code = new_token()
            site.store.save_client({"client_id": "late", "client_name": "L", "redirect_uris": ["https://claude.ai/cb"]})
            site.store.save_code(code, {"client_id": "late", "account": old, "scopes": [SCOPE_READ], "devices": ["tablet"],
                                        "expires_at": time.time() + 60})
            site.store.set_profile_name("p", "Hers", old)
            reset = site.accounts.reset_link(old)
            _, _, consent = await asked(raven)
            page = await admin_page(admin, site.store)
            ended = []
            site.store.add_revoke_listener(ended.extend)
            await change(admin, page, "remove", old, confirm="yes")
            used = await raven.post("/account/reset", data={"token": reset, "new": PASSWORD, "repeat": PASSWORD})
            asked_again = await raven.get(f"{consent}&as=account")
            with pytest.raises(OAuthStateError):
                site.store.create_grant(client_id="late", scopes=[SCOPE_READ], devices=[], resource=None, code=code,
                                        access_seconds=60, refresh_seconds=60, account=old)
            return (old, ended, used, asked_again, site.store.find_access(hers), site.store.find_access(danas),
                    site.store.find_access(admins), json.dumps(site.store.state))

    old, ended, used, asked_again, hers, danas, admins, state = asyncio.run(scenario())
    assert [c for c, _, _ in ended] == ["ravens"]  # a browser it left open is told to stop
    assert used.status_code == 404 and asked_again.status_code == 303 and hers is None and danas and admins
    assert old not in state and EMAIL not in state and "ravens" not in state
    with pytest.raises(OAuthStateError, match="site admin"):
        site.store.remove_account(ADMIN)


def test_an_interrupted_removal_leaves_the_devices_blocked_and_can_be_repeated(site, monkeypatch):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as admin:
            await join(raven, site)
            await add_device(raven, "tablet")
            old = user_id(site)
            page = await admin_page(admin, site.store)
            real, broken = type(site.store).remove_account, [True]

            def remove(self, account):
                if broken.pop() if broken else False:
                    raise OAuthStateError("disk full")
                return real(self, account)

            monkeypatch.setattr(type(site.store), "remove_account", remove)
            first = await change(admin, page, "remove", old, confirm="yes")
            between = site.registry.by_name("tablet", old).quarantine, site.accounts.get(old)
            second = await change(admin, page, "remove", old, confirm="yes")
            return first, between, second, site.registry.by_name("tablet", old).quarantine, site.accounts.get(old)

    first, (blocked, account), second, still, gone = asyncio.run(scenario())
    assert first.status_code == 400 and "disk full" in first.text and blocked and account
    assert second.status_code == 200 and still == blocked and gone is None


def test_quarantine_survives_everything_but_a_new_owner(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    device = registry.register("laptop", public_key(), [SCOPE_READ, SCOPE_EXECUTE], owner=RAVEN)
    registry.quarantine_account(RAVEN)
    assert registry.quarantine_account(RAVEN)[0].quarantine == registry.get(device.device_id).quarantine
    moving = registry.start_transfer(device.device_id, owner=RAVEN, to=ADMIN)
    assert moving.quarantine and "transferred" in moving.blocked
    assert "quarantined" in registry.cancel_transfer(device.device_id, owner=RAVEN).blocked
    moving = registry.start_transfer(device.device_id, owner=RAVEN, to=ADMIN)
    done = registry.complete_transfer(device.device_id, moving.transfer["id"])
    assert (done.owner, done.blocked) == (ADMIN, None) and registry.quarantined() == []
    with pytest.raises(RegistryError):
        registry.quarantine_account(ADMIN)


@pytest.mark.parametrize("on_disk", [True, False])
def test_the_sync_records_of_a_removed_account_are_deleted(tmp_path, on_disk):
    states = SyncStates(tmp_path / "sync" if on_disk else None)
    states.save("a" * 32, {"account": RAVEN}, {"x": {"src": [1, 1], "dst": [1, 1]}})
    states.save("b" * 32, {}, {"y": {"src": [1, 1], "dst": [1, 1]}})
    states.forget(RAVEN)
    assert states.load("a" * 32) == {} and states.load("b" * 32)
