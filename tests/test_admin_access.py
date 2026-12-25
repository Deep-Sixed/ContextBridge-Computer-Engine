"""Open as admin: the site admin reaches a user's devices only in a session the user sees, and only as it says."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from types import SimpleNamespace

import pytest
from test_accounts import EMAIL, PASSWORD, events, join, login, site  # noqa: F401  (site is a fixture)
from test_dashboard import csrf, sign_in
from test_device_transfer import SCOPES, give
from test_oauth import PASSPHRASE, next_code
from test_ownership import users_agent
from test_remote import DEVICE, connected_agent, wait_for  # noqa: F401
from test_remote import events as log_of
from test_user_access import DANA, add_device, hosted, user_id

from contextbridge.oauth import admin_records, totp
from contextbridge.oauth.admin_records import MAX_KEPT, AdminSessions
from contextbridge.oauth.store import hash_passphrase, token_hash
from contextbridge.oauth.usage import UsageCounter
from contextbridge.ownership import ADMIN


def later(store) -> None:
    """As if the codes used so far were from minutes ago: a test signs in more often than codes change."""
    with store.update() as state:
        state["owner"]["totp_last_counter"] = totp.counter_at() - 5


async def console(http, host) -> str:
    later(host.store)
    await sign_in(http, host.store)
    return csrf((await http.get("/devices/accounts")).text)


async def open_session(http, host, token, account, devices, **form):
    data = {"csrf": token, "account": account, "device": devices, "reason": "disk is full", "minutes": "30",
            "passphrase": PASSPHRASE, **form}
    if "totp" not in data:
        later(host.store)
        data["totp"] = next_code(host.store)
    return await http.post("/devices/accounts/open", data=data)


def access_buttons(page: str) -> dict[str, dict[str, str]]:
    """{action: its form's fields} of the admin access forms on a user's page."""
    found = {}
    for form in re.findall(r'<form method="post" action="/account/devices/admin-access">.*?</form>', page, re.S):
        fields = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', form))
        found[fields["action"]] = fields
    return found


# ------------------------------------------------------------------ on a real device


def test_a_session_opens_the_named_device_and_nothing_else_and_the_user_can_end_it(tmp_path, workspace, policy):
    hers = tmp_path / "hers"
    (hers / "docs").mkdir(parents=True)
    (hers / "work").mkdir()
    (hers / "docs" / "notes.md").write_text("raven's notes\n", newline="\n")
    listing = {"device": DEVICE, "path": str(hers / "docs")}

    async def scenario():
        async with hosted(tmp_path, workspace, policy, SCOPES) as host, host.client() as raven, host.client() as admin:
            await join(raven, host)
            owner = user_id(host)
            async with users_agent(tmp_path / "agent2", hers, host.gw, owner) as record:
                other = host.registry.register("phone", record.public_key[:-4] + "AAA=", list(SCOPES), owner=owner)
                token = await console(admin, host)
                view = await admin.get("/devices/accounts/view", params={"id": owner})
                before = await admin.get("/admin/devices/files", params=listing)
                opened = await open_session(admin, host, token, owner, [record.device_id])
                files = await admin.get("/admin/devices/files", params=listing)
                text = await admin.get("/admin/devices/files/view", params={"device": DEVICE, "path": str(hers / "docs" / "notes.md")})
                own = await admin.get("/devices/files", params={"device": DEVICE, "path": str(hers / "docs")})
                phone = await admin.get("/admin/devices/files", params={"device": "phone"})
                local = await admin.get("/admin/devices/files", params={"device": "local"})
                read_only = await admin.post("/admin/devices/files/mkdir", data={
                    "csrf": token, "device": DEVICE, "dir": str(hers / "work"), "name": "made"})
                script = await admin.get("/devices/files/transfer.js")

                # An assistant of the admin's gains nothing from it.
                _, mine, _ = give(host.store, devices=(DEVICE,))
                async with host.assistant(mine) as chatgpt:
                    seen = (await chatgpt.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})).structured_content

                page = await raven.get("/account/devices/usage")
                ended = await raven.post("/account/devices/admin-access", data=access_buttons(page.text)["end"])
                after = await admin.get("/admin/devices/files", params=listing)
                settings = await raven.get("/account/devices/settings")

                # With changes allowed; the uploads and copies of a session are its own.
                await open_session(admin, host, token, owner, [record.device_id], write="yes")
                made = await admin.post("/admin/devices/files/mkdir", data={
                    "csrf": token, "device": DEVICE, "dir": str(hers / "work"), "name": "made"})
                head = {"X-CSRF-Token": token}
                begun = (await admin.post("/admin/devices/files/upload/begin", headers=head, data={
                    "device": DEVICE, "dir": str(hers / "work"), "name": "fix.txt", "size": "3"})).json()
                await admin.post("/admin/devices/files/upload/chunk", headers=head, content=b"fix", params={
                    "device": DEVICE, "transfer": begun["transfer_id"], "offset": "0"})
                foreign = await raven.post("/account/devices/files/upload/cancel", headers={
                    "X-CSRF-Token": csrf(settings.text)}, data={"device": DEVICE, "transfer": begun["transfer_id"]})
                saved = await admin.post("/admin/devices/files/upload/commit", headers=head, data={
                    "device": DEVICE, "transfer": begun["transfer_id"], "sha256": hashlib.sha256(b"fix").hexdigest()})
                signed_out = await admin.post("/devices/logout", data={"csrf": token})
                await console(admin, host)
                gone = await admin.get("/admin/devices/files", params=listing)
                return SimpleNamespace(**{k: v for k, v in locals().items() if k not in ("host", "raven", "admin")},
                                       log=log_of(host.audit_path), path=host.audit_path)

    r = asyncio.run(scenario())
    assert DEVICE in r.view.text and "phone" in r.view.text and str(hers) not in r.view.text  # names, never paths
    assert r.before.status_code == 303 and r.opened.headers["location"] == "/admin/devices/files"
    assert "notes.md" in r.files.text and EMAIL in r.files.text and "/admin/devices/files/view?" in r.files.text
    assert "raven&#x27;s notes" in r.text.text and "raven" not in r.own.text.replace("Raven", "") and r.script.status_code == 200
    assert r.phone.status_code == r.local.status_code == 404
    assert r.read_only.status_code == 403 and r.seen["content"].startswith("alpha")
    assert "site admin has access" in r.page.text and "disk is full" in r.page.text and DEVICE in r.page.text
    assert "has ended" in r.ended.text and r.after.status_code == 303 and "ended by the user" in r.settings.text
    assert r.made.status_code < 400 and (hers / "work" / "made").is_dir()
    assert r.foreign.status_code >= 400 and r.saved.status_code == 200 and (hers / "work" / "fix.txt").read_text() == "fix"
    assert r.signed_out.status_code == 303 and r.gone.status_code == 303
    calls = [e for e in r.log if e["event"] == "requested" and e.get("admin_session")]
    assert calls and {e["account"] for e in calls} == {r.owner} and {e["admin_reason"] for e in calls} == {"disk is full"}
    assert all(e.get("admin_session") for e in r.log if e["event"] == "completed" and e["client"].startswith("admin_session:"))
    assert UsageCounter(r.path).summary(account=r.owner)["this_month"] == 1  # her own attempt above, none of the admin's
    names = [e["event"] for e in r.log if e["event"].startswith("admin_session_")]
    assert names == ["admin_session_started", "admin_session_ended"] * 2
    assert r.other.owner == r.owner


# ------------------------------------------------------------------ opening one


def test_opening_needs_the_passphrase_a_fresh_code_a_reason_and_the_users_own_devices(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as dana, site.client() as admin:
            await join(raven, site)
            await join(dana, site, email=DANA)
            await add_device(raven, "tablet")
            await add_device(dana, "phone")
            await add_device(raven, "hermes")  # the admin has one of that name
            hers, danas = user_id(site), user_id(site, DANA)
            tablet = site.registry.by_name("tablet", hers).device_id
            phone, mine = site.registry.by_name("phone", danas).device_id, site.registry.by_name("hermes").device_id
            token = await console(admin, site)
            used = next_code(site.store)
            assert site.store.verify_owner(PASSPHRASE, used) is None
            tries = [
                await open_session(admin, site, token, hers, [tablet], totp=used),
                await open_session(admin, site, token, hers, [tablet], passphrase="nope"),
                await open_session(admin, site, token, hers, [tablet], reason=" \u200b\n "),
                await open_session(admin, site, token, hers, [tablet], minutes="100000"),
                await open_session(admin, site, token, hers, [tablet], minutes="-5"),
                await open_session(admin, site, token, hers, []),
                await open_session(admin, site, token, hers, [tablet, phone]),
                await open_session(admin, site, token, hers, [mine]),
                await open_session(admin, site, token, ADMIN, [mine]),
                await open_session(admin, site, token, next(a["id"] for a in site.accounts.all() if a["kind"] == "admin"), [mine]),
            ]
            forged = await open_session(admin, site, "x", hers, [tablet])
            as_user = await open_session(raven, site, csrf((await raven.get("/account/devices/settings")).text), hers, [tablet])
            nothing = site.store.state.get("admin_sessions", {})
            good = await open_session(admin, site, token, hers, [tablet], reason="<b>why</b>")
            page = await raven.get("/account/devices")
            return tries, forged, as_user, dict(nothing), good, page

    tries, forged, as_user, nothing, good, page = asyncio.run(scenario())
    assert [t.status_code for t in tries] == [401, 401, 400, 400, 400, 400, 400, 400, 404, 404] and nothing == {}
    assert forged.status_code == as_user.status_code == 303 and forged.headers["location"] == "/devices"
    assert good.headers["location"] == "/admin/devices/files" and "&lt;b&gt;why&lt;/b&gt;" in page.text
    cookie = good.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert len(events(site, "admin_session_failed")) == 2


def test_a_user_who_asked_to_approve_is_waited_for(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as dana, site.client() as admin:
            await join(raven, site)
            await join(dana, site, email=DANA)
            await add_device(raven, "tablet")
            hers = user_id(site)
            tablet = site.registry.by_name("tablet", hers).device_id
            settings = await raven.get("/account/devices/settings")
            await raven.post("/account/devices/admin-access", data=access_buttons(settings.text)["require"])
            token = await console(admin, site)
            asked = await open_session(admin, site, token, hers, [tablet])
            early = await admin.get("/admin/devices/files")
            page = await raven.get("/account/devices/endpoints")
            [request] = AdminSessions(site.store).of(hers)
            # Neither the admin nor another user can answer for her.
            admins = await admin.post("/devices/admin-access", data={"csrf": token, "action": "approve", "id": request["id"]})
            other = csrf((await dana.get("/account/devices/settings")).text)
            danas = [await dana.post("/account/devices/admin-access", data={"csrf": other, "action": a, "id": request["id"]})
                     for a in ("approve", "end")]
            forged = await raven.post("/account/devices/admin-access", data={
                "csrf": "x", "action": "approve", "id": request["id"]})
            still = await admin.get("/admin/devices/files")
            approved = await raven.post("/account/devices/admin-access", data=access_buttons(page.text)["approve"])
            opened = await admin.get("/admin/devices/files")
            here = await admin.get("/devices/accounts")
            await admin.post("/admin/end", data={"csrf": token, "id": request["id"]})
            closed = await admin.get("/admin/devices/files")
            again = await raven.post("/account/devices/admin-access", data=access_buttons(page.text)["approve"])
            await open_session(admin, site, token, hers, [tablet])
            page = await raven.get("/account/devices")
            await raven.post("/account/devices/admin-access", data=access_buttons(page.text)["refuse"])
            refused = await admin.get("/admin/devices/files")
            history = await admin.get("/devices/accounts/view", params={"id": hers})
            return asked, early, admins, danas, forged, still, approved, opened, here, closed, again, refused, history

    (asked, early, admins, danas, forged, still, approved, opened, here, closed, again, refused, history) = asyncio.run(scenario())
    assert "Waiting for them" in asked.text and early.status_code == still.status_code == 303
    assert admins.status_code == 303 and [d.status_code for d in danas] == [409, 409] and forged.status_code == 303
    assert approved.status_code == 200 and opened.status_code == 200 and "Continue" in here.text
    assert closed.status_code == 303 and again.status_code == 409 and refused.status_code == 303
    assert "refused" in history.text and "ended by the admin" in history.text
    assert len(events(site, "admin_session_requested")) == 2 and len(events(site, "admin_session_refused")) == 1


# ------------------------------------------------------------------ how one ends


@pytest.mark.parametrize("how", ["time", "suspend", "remove", "leaves", "browser", "signed_out"])
def test_a_session_stops_when_it_should(site, monkeypatch, how):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as admin, site.client() as elsewhere:
            await join(raven, site)
            await add_device(raven, "tablet")
            hers = user_id(site)
            device = site.registry.by_name("tablet", hers)
            token = await console(admin, site)
            await open_session(admin, site, token, hers, [device.device_id], minutes="15")
            page = await admin.get("/admin/devices/files", params={"device": "tablet"})
            assert page.status_code == 409 and "tablet is offline" in page.text  # reachable, but not connected here
            http = admin
            if how == "time":
                real = time.time
                monkeypatch.setattr(admin_records.time, "time", lambda: real() + 15 * 60 + 1)
                await console(admin, site)
            elif how == "suspend":
                site.accounts.set_suspended(hers, True)
                site.accounts.set_suspended(hers, False)  # it does not come back with the account
            elif how == "remove":
                await admin.post("/devices/accounts/change", data={
                    "csrf": token, "action": "remove", "target": hers, "confirm": "yes"})
                assert site.store.state["admin_sessions"] == {}
            elif how == "leaves":
                site.registry.revoke(device.device_id)
                await add_device(raven, "tablet")  # another device of that name
            elif how == "browser":
                http = elsewhere
                await console(http, site)
            else:
                del admin.cookies["cb_owner" if "cb_owner" in admin.cookies else "__Host-cb_owner"]
            return await http.get("/admin/devices/files", params={"device": "tablet"})

    page = asyncio.run(scenario())
    assert page.status_code == (404 if how == "leaves" else 303) and "is offline" not in page.text


def test_a_running_copy_of_a_session_stops_with_it(site, monkeypatch):  # noqa: F811
    from contextbridge.oauth import remote

    made = []

    class Recorded(remote.DeviceFiles):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            made.append(self)

    monkeypatch.setattr(remote, "DeviceFiles", Recorded)

    async def scenario():
        async with site.client() as raven, site.client() as admin:
            await join(raven, site)
            await add_device(raven, "tablet")
            hers = user_id(site)
            token = await console(admin, site)
            await open_session(admin, site, token, hers, [site.registry.by_name("tablet", hers).device_id])
            await admin.get("/admin/devices/files")
            files = next(f for f in reversed(made) if f.client.startswith("admin_session:"))
            before = await files.caller_source()
            state = before.sees_all_jobs, before.allows("tablet", SCOPES[0]), before.allows("tablet", SCOPES[1]), before.allows("local", SCOPES[0])
            await admin.post("/devices/logout", data={"csrf": token})
            return state, await files.caller_source(), before.allows("tablet", SCOPES[0])

    state, after, allowed = asyncio.run(scenario())
    assert state == (False, True, False, False) and after is None and not allowed


def test_the_records_are_bounded_and_never_hold_the_secret(site):  # noqa: F811
    site.accounts.create_with_password(site.accounts.invite(EMAIL), "x", retention_days=90)
    sessions, hers = AdminSessions(site.store), user_id(site)
    for n in range(MAX_KEPT + 5):
        record, secret = sessions.request(hers, {"dev_1": "tablet"}, reason=f"r{n}", minutes=15, write=False)
        assert secret not in json.dumps(site.store.state)
        if n:
            sessions.end(record["id"], by="admin")
    kept = sessions.of(hers)
    assert len(kept) == MAX_KEPT and kept[-1]["reason"] == "r0"  # an open one is never dropped
    assert sessions.find("") is None and sessions.find("x") is None


def test_users_cannot_reach_the_admins_side(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven:
            await join(raven, site)
            await login(raven, PASSWORD)
            hers = user_id(site)
            token = csrf((await raven.get("/account/devices/settings")).text)
            return [
                await raven.get("/devices/accounts/view", params={"id": hers}),
                await raven.get("/account/devices/accounts/view", params={"id": hers}),
                await raven.post("/account/devices/accounts/open", data={"csrf": token}),
                await raven.post("/admin/end", data={"csrf": token, "id": "x"}),
                await raven.get("/admin/devices/files"),
            ]

    assert [r.status_code for r in asyncio.run(scenario())] == [303, 404, 404, 303, 303]


# ------------------------------------------------------------------ password reset links


def test_a_user_sees_every_reset_link_the_admin_makes_and_cannot_miss_a_used_one(site, monkeypatch):  # noqa: F811
    """Whoever opens the link can sign in as the user, past "Require my approval", so it is never hidden."""
    new = "another long secret 77"

    async def scenario():
        async with site.client() as raven, site.client() as admin:
            await join(raven, site)
            token, owner = await console(admin, site), user_id(site)
            clean = await raven.get("/account/devices")

            async def make():
                page = await admin.post("/devices/accounts/change", data={"csrf": token, "action": "reset", "target": owner})
                return re.search(r"/account/reset\?token=([\w-]+)", page.text)[1]

            await make()
            unused = [(await raven.get(f"/account/devices{p}")).text for p in ("", "/settings")]
            used = await admin.post("/account/reset", data={"token": await make(), "new": new, "repeat": new})
            await login(raven, password=new)
            pages = [(await raven.get(f"/account/devices{p}")).text for p in ("", "/endpoints", "/usage", "/settings")]
            monkeypatch.setattr("contextbridge.oauth.dashboard.RESET_SHOWN_SECONDS", 0)
            later_on = [(await raven.get(f"/account/devices{p}")).text for p in ("", "/settings")]
            return clean.text, unused, used, pages, later_on

    clean, unused, used, pages, later_on = asyncio.run(scenario())
    notice, listed = "changed with a reset link from the site admin", "Password reset links from the site admin"
    assert notice not in clean and listed not in clean and used.status_code == 303
    assert notice not in unused[0] + unused[1] and listed in unused[1] and "not used" in unused[1]
    assert all(notice in page for page in pages) and pages[3].count("password changed") == 1 and "not used" in pages[3]
    assert notice not in later_on[0] and "password changed" in later_on[1]  # the list stays


def test_adding_a_password_oneself_is_not_shown_as_the_admins_link(site):  # noqa: F811
    accounts = site.accounts
    token = accounts.invite(DANA)
    dana = accounts.create_with_google(token_hash(token), DANA, "sub-dana", retention_days=90)
    link = accounts.password_link(dana["id"], "sub-dana", epoch=dana["epoch"])
    accounts.reset_password(link, hash_passphrase(PASSWORD))
    assert accounts.get(dana["id"])["password"] and not accounts.get(dana["id"]).get("resets")
