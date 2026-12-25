"""What a user account can reach: its own devices, assistants, files and calls, and nobody else's."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
from contextlib import asynccontextmanager
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.exceptions import ToolError
from test_accounts import EMAIL, events, join, login, site, with_google  # noqa: F401  (site is a fixture)
from test_dashboard import csrf, grant, public_key, sign_in
from test_oauth import (
    PASSPHRASE,
    PUBLIC,
    REDIRECT,
    exchange,
    form_fields,
    next_code,
    register,
    start_authorization,
)
from test_ownership import users_agent
from test_remote import DEVICE, connected_agent, gateway, wait_for, write_agent_config

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import build_router
from contextbridge.oauth import explorer, totp
from contextbridge.oauth import remote as remote_module
from contextbridge.oauth.account_pages import safe_next
from contextbridge.oauth.accounts import Accounts
from contextbridge.oauth.dashboard import OwnerDashboard
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import (
    MAX_CLIENTS,
    MAX_USER_CLIENTS,
    OAuthStateError,
    OAuthStore,
    new_token,
)
from contextbridge.oauth.usage import UsageCounter, archive_counts
from contextbridge.ownership import ADMIN
from contextbridge.remote.agent import Agent, Identity, load_agent_config

DANA = "dana@example.com"


def user_id(site, email: str = EMAIL) -> str:
    return next(a["id"] for a in site.accounts.all() if a["email"] == email)


def fields(page: str) -> dict[str, str]:
    """Every hidden field of a page's first form."""
    form = re.search(r"<form.*?</form>", page, re.S).group(0)
    return dict(re.findall(r'type="hidden" name="([^"]+)"\s+value="([^"]*)"', form))


def offered(page: str) -> list[str]:
    return re.findall(r'name="device" value="([^"]+)"', page)


async def asked(http, *, name: str = "Claude", client_id: str = "", **extra):
    """(client id, verifier, the consent page's address) of an assistant that asks for access."""
    client_id = client_id or (await register(http, name=name, **extra)).json()["client_id"]
    verifier, page = await start_authorization(http, client_id)
    return client_id, verifier, str(page.request.url).removeprefix(PUBLIC)


async def add_device(http, name: str, *, key: str | None = None, **approval) -> tuple[httpx.Response, dict]:
    """The installer's part and the signed-in user's: (the approval's answer, what the installer then gets)."""
    started = (await http.post("/activate/start", json={"name": name, "public_key": key or public_key(), "info": {}})).json()
    page = await http.post("/activate", data={"user_code": started["user_code"], "action": "lookup"})
    done = await http.post("/activate", data={**fields(page.text), "scope": [SCOPE_READ, SCOPE_WRITE], "action": "approve", **approval})
    return done, (await http.post("/activate/poll", json={"device_code": started["device_code"]})).json()


async def approve(http, location: str, *, devices, label: str = "", **extra) -> httpx.Response:
    page = await http.get(f"{location}&as=account")
    return await http.post("/consent", data={
        **form_fields(page.text), **fields(page.text), "scope": [SCOPE_READ, SCOPE_WRITE], "device": devices,
        "action": "approve", **({"new_label": label} if label else {}), **extra,
    })


# ------------------------------------------------------------------ from invite to a working assistant


@asynccontextmanager
async def hosted(tmp_path, workspace, policy, scopes=(SCOPE_READ, SCOPE_WRITE)):
    """A gateway with accounts on, the admin's device connected, and its HTTP pages."""
    async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
        store = OAuthStore(tmp_path / "state" / "oauth.json")
        store.set_owner(PASSPHRASE, totp.new_secret())
        audit = ComputerAuditLog(gw.audit_path, echo=False)
        router = build_router(policy, audit=audit, hub=gw.hub)
        settings = RemoteSettings(PUBLIC, scopes, ("*",), ("claude.ai",))
        app = create_remote_server(
            router, audit=audit, settings=settings, store=store, registry=gw.registry, retention_days=90,
        ).http_app()
        transport = httpx.ASGITransport(app=app)

        def client(**kw) -> httpx.AsyncClient:
            return httpx.AsyncClient(transport=transport, base_url=PUBLIC, **kw)

        def assistant(token: str) -> Client:
            def factory(headers=None, auth=None, **kw):
                return client(headers=headers, auth=auth, timeout=30)

            return Client(StreamableHttpTransport(PUBLIC + "/mcp", auth=token, httpx_client_factory=factory))

        async with app.router.lifespan_context(app):
            yield SimpleNamespace(
                gw=gw, store=store, accounts=Accounts(store), client=client, assistant=assistant, router=router,
                registry=gw.registry, audit_path=gw.audit_path,
            )


def test_a_user_adds_a_device_and_an_assistant_and_neither_side_sees_the_other(tmp_path, workspace, policy):
    hers = tmp_path / "hers"
    (hers / "docs").mkdir(parents=True)
    (hers / "work").mkdir()
    (hers / "docs" / "notes.md").write_text("raven's notes\n", newline="\n")
    key = Identity("", DEVICE, "", Ed25519PrivateKey.generate())

    async def read(host, token):
        async with host.assistant(token) as client:
            listed = (await client.call_tool("list_devices", {})).structured_content["devices"]
            text = (await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})).structured_content
            try:
                await client.call_tool("get_system_info", {"device": "local"})
                local = "reached"
            except ToolError as exc:
                local = str(exc)
            return [d["device"] for d in listed], text["content"], local

    async def scenario():
        async with hosted(tmp_path, workspace, policy) as host, host.client() as http:
            await join(http, host)
            added, answer = await add_device(http, DEVICE, key=key.public_key)
            assert answer["status"] == "approved", added.text
            (tmp_path / "agent2").mkdir()
            config = load_agent_config(write_agent_config(tmp_path / "agent2", hers, host.gw.url))
            agent = Agent(
                config, Identity(answer["device_id"], DEVICE, answer["gateway_id"], key.private_key),
                audit=ComputerAuditLog(config.audit_path, route="agent", echo=False),
            )
            task = asyncio.create_task(agent.run())
            try:
                owner = user_id(host)
                await wait_for(lambda: host.gw.hub.connection(DEVICE, owner) is not None)

                # Her pages, and the same file by name through the Files page.
                home = await http.get("/account/devices")
                listing = await http.get("/account/devices/files", params={"device": DEVICE, "path": str(hers / "docs")})
                view = await http.get("/account/devices/files/view", params={"device": DEVICE, "path": str(hers / "docs" / "notes.md")})
                token = {"X-CSRF-Token": csrf((await http.get("/account/devices/settings")).text)}
                begun = await http.post("/account/devices/files/upload/begin", headers=token, data={
                    "device": DEVICE, "dir": str(hers / "work"), "name": "up.txt", "size": "2"})
                transfer = begun.json()["transfer_id"]
                await http.post("/account/devices/files/upload/chunk", headers=token, content=b"hi", params={
                    "device": DEVICE, "transfer": transfer, "offset": "0"})
                saved = await http.post("/account/devices/files/upload/commit", headers=token, data={
                    "device": DEVICE, "transfer": transfer, "sha256": hashlib.sha256(b"hi").hexdigest()})
                assert saved.status_code == 200, saved.text

                # Her assistant, approved on the consent page.
                client_id, verifier, location = await asked(http)
                chooser = await http.get(location)
                approved = await approve(http, location, devices=[DEVICE, "local"])
                code = parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
                tokens = (await exchange(http, client_id, verifier, code)).json()
                hers_seen = await read(host, tokens["access_token"])

                # The admin's assistant, by the same device name.
                mine_id, verifier, location = await asked(http, name="ChatGPT")
                mine = await http.get(f"{location}&as=admin")
                mine = await http.post("/consent", data={
                    **fields(mine.text), "passphrase": PASSPHRASE, "totp": next_code(host.store), "action": "identify"})
                choice = offered(mine.text)
                mine = await http.post("/consent", data={
                    **form_fields(mine.text), **fields(mine.text), "scope": SCOPE_READ, "device": DEVICE,
                    "new_label": "Mine", "action": "approve"})
                code = parse_qs(urlsplit(mine.headers["location"]).query)["code"][0]
                admin_token = (await exchange(http, mine_id, verifier, code)).json()["access_token"]
                mine_seen = await read(host, admin_token)

                pages = {p: (await http.get(f"/account/devices/{p}")).text for p in ("endpoints", "usage", "files/transfers")}
                # Suspension stops her assistant and her pages at once.
                host.accounts.set_suspended(owner, True)
                with pytest.raises(Exception, match="401|Unauthorized"):
                    await read(host, tokens["access_token"])
                stopped = await http.get("/account/devices")
                return (home, listing, view, chooser, hers_seen, choice, mine_seen, pages, stopped, owner, host.audit_path)
            finally:
                agent.stop()
                await asyncio.wait_for(task, 10)

    home, listing, view, chooser, hers_seen, choice, mine_seen, pages, stopped, owner, log = asyncio.run(scenario())
    assert "Online" in home.text and home.text.count(f'class="name">{DEVICE}<') == 1 and EMAIL in home.text
    assert "notes.md" in listing.text and "/account/devices/files/view?" in listing.text and not re.search('(href|action)="/devices', listing.text)
    assert "raven&#x27;s notes" in view.text and "alpha" not in view.text
    assert (hers / "work" / "up.txt").read_text() == "hi" and not (workspace / "work" / "up.txt").exists()
    assert DEVICE not in chooser.text and "Who is approving" in chooser.text
    assert hers_seen[:2] == ([DEVICE], "raven's notes\n") and "reached" != hers_seen[2]
    assert choice == ["local", DEVICE] and mine_seen[:2] == ([DEVICE], "alpha\nbeta\ngamma\n")
    assert "Claude" in pages["endpoints"] and "Mine" not in pages["endpoints"]
    assert stopped.status_code == 303 and stopped.headers["location"] == "/account"
    entries = [json.loads(line) for line in log.read_text().splitlines()]
    calls = [e for e in entries if e["event"] == "requested"]
    assert {e["account"] for e in calls} == {ADMIN, owner}  # so every call is counted for whoever made it
    usage = UsageCounter(log)
    ours, theirs = (usage.summary(account=a)["this_month"] for a in (ADMIN, owner))
    assert ours == 3 and theirs == len(calls) - 3 and f'<span class="big">{theirs:,}</span>' in pages["usage"]


# ------------------------------------------------------------------ nothing of anyone else's


def test_no_page_or_request_of_a_user_shows_or_changes_what_is_the_admins(site):  # noqa: F811
    """Every dashboard route, the admin's and the user's, asked by a signed-in user for the admin's things by name and id."""
    secret = grant(site.store, name="Admins ChatGPT")
    record = site.registry.by_name("hermes")
    routes = [
        (method, prefix + r.path) for r in OwnerDashboard.routes(SimpleNamespace(accounts=site.accounts, desktops=True, **{
            n: (lambda *a: None) for n in dir(OwnerDashboard) if n.startswith("_") and not n.startswith("__")
        })) for method in sorted(r.methods - {"HEAD"}) for prefix in ("", "/account")
    ]
    state = json.loads(site.store.path.read_text())

    async def scenario():
        answers = []
        async with site.client() as http:
            await join(http, site)
            await add_device(http, "tablet")
            token = csrf((await http.get("/account/devices/settings")).text)
            http.cookies.set("cb_owner", http.cookies["cb_user"])  # a user's session is not an admin's
            for method, path in routes:
                for device in ("hermes", record.device_id, f"{ADMIN}/hermes"):
                    asked_for = {"device": device, "path": "/", "open": secret}
                    data = {"csrf": token, **asked_for, "confirm": "yes", "grant": secret, "grants": secret,
                            "perm": f"{device}|{SCOPE_READ}", "action": "suspend", "target": user_id(site),
                            "dest_device": device, "dest_dir": "/", "name": "x", "size": "1", "origin": "https://chatgpt.com",
                            "passphrase": PASSPHRASE, "totp": "000000"}
                    sent = {"data": data, "headers": {"X-CSRF-Token": token}} if method == "POST" else {"params": asked_for}
                    if path.endswith(("logout", "/login")):
                        continue
                    answers.append((method, path, await http.request(method, path, **sent)))
        return answers

    answers = asyncio.run(scenario())
    assert len(answers) > 200
    for method, path, response in answers:
        # A refusal may repeat the name it was asked for; nothing else may hold it.
        text = re.sub(r"No (active|readable) device named &#x27;[^&]*&#x27;|\"error\":\"\S+ is not available|role=\"alert\">\S+ is not available", "", response.text)
        assert "hermes" not in text and "Admins ChatGPT" not in text and record.device_id not in text, (method, path)
        if path.startswith("/devices") and path != "/devices" and not path.endswith("transfer.js"):
            assert response.status_code in (303, 401, 403), (method, path, response.status_code)
    after = json.loads(site.store.path.read_text())
    assert after["grants"] == state["grants"] and after["clients"] == state["clients"] and after["codes"] == {}
    assert site.registry.by_name("hermes").device_id == record.device_id
    assert site.accounts.user(user_id(site)) and not events(site, "requested")


def test_consent_shows_and_grants_only_the_approvers_devices(site):  # noqa: F811
    grant(site.store, name="Claude", client_id="old")  # the admin's own Claude, the same assistant as below
    with site.store.update() as state:
        state["clients"]["old"]["redirect_uris"] = [REDIRECT]

    async def scenario():
        async with site.client() as raven, site.client() as dana:
            await join(raven, site)
            await join(dana, site, email=DANA)
            await add_device(raven, "tablet")
            await add_device(raven, "hermes")  # the admin's device has this name too
            await add_device(dana, "phone")
            _, _, location = await asked(raven)
            start = await raven.get(location)
            pages = {who: await http.get(f"{location}&as=account") for who, http in (("raven", raven), ("dana", dana))}
            admin_form = await raven.get(f"{location}&as=admin")
            crafted = await approve(dana, location, devices=["tablet", "hermes", "local"])
            borrowed = await raven.post("/consent", data={  # Raven's page, sent with Dana's session
                **form_fields(pages["dana"].text), **fields(pages["dana"].text), "device": "tablet", "scope": SCOPE_READ,
                "action": "approve"})
            no_proof = await raven.post("/consent", data={
                **form_fields(start.text), **fields(admin_form.text), "proof": "", "device": "hermes",
                "scope": SCOPE_READ, "action": "approve"})
            granted = await approve(raven, location, devices=["tablet", "hermes", "phone", "local"])
            return start, pages, admin_form, crafted, borrowed, no_proof, granted

    start, pages, admin_form, crafted, borrowed, no_proof, granted = asyncio.run(scenario())
    for page in (start, admin_form):
        assert not offered(page.text) and not re.search("hermes|tablet|phone|Which connection", page.text)
    assert sorted(offered(pages["raven"].text)) == ["hermes", "tablet"] and offered(pages["dana"].text) == ["phone"]
    assert "Which connection" not in pages["raven"].text  # the admin's connection of the same assistant is not shown
    assert crafted.status_code == 400 and borrowed.status_code == 400 and no_proof.status_code == 401
    assert granted.status_code == 302
    [code] = site.store.state["codes"].values()
    raven = user_id(site)
    assert code["account"] == raven
    assert set(code["devices"]) == {site.registry.by_name(n, raven).device_id for n in ("tablet", "hermes")}


def test_the_admins_proof_is_for_one_request_and_follows_the_passphrase(site):  # noqa: F811
    async def scenario():
        async with site.client() as http:
            _, _, one = await asked(http)
            _, _, two = await asked(http, name="Other")
            page = await http.get(f"{one}&as=admin")
            wrong = await http.post("/consent", data={**fields(page.text), "passphrase": "no", "totp": "1", "action": "identify"})
            shown = await http.post("/consent", data={
                **fields(page.text), "passphrase": PASSPHRASE, "totp": next_code(site.store), "action": "identify"})
            other = await http.get(f"{two}&as=admin")
            reused = await http.post("/consent", data={
                **fields(other.text), "proof": fields(shown.text)["proof"], "device": "hermes", "scope": SCOPE_READ,
                "action": "approve"})
            return wrong, shown, reused

    wrong, shown, reused = asyncio.run(scenario())
    assert wrong.status_code == 401 and "hermes" not in wrong.text
    assert "hermes" in shown.text and 'name="passphrase"' not in shown.text
    assert reused.status_code == 401 and not site.store.state["codes"]


def test_a_client_of_another_account_cannot_be_approved(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as dana:
            await join(raven, site)
            await join(dana, site, email=DANA)
            await add_device(raven, "tablet")
            await add_device(dana, "phone")
            client_id, _, location = await asked(raven)
            first = await approve(raven, location, devices=["tablet"])
            _, _, location = await asked(dana, client_id=client_id)
            return client_id, first, await approve(dana, location, devices=["phone"])

    client_id, first, second = asyncio.run(scenario())
    assert first.status_code == 302 and second.status_code == 409 and "belongs to another account" in second.text
    assert "tablet" not in second.text and site.store.get_client(client_id)["account"] == user_id(site)


# ------------------------------------------------------------------ adding a device


def test_a_device_belongs_to_whoever_approves_it(site):  # noqa: F811
    async def scenario():
        async with site.client() as http, site.client("198.51.100.9") as nobody:
            await join(http, site)
            same_name, answer = await add_device(http, "hermes")
            again, refused = await add_device(http, "hermes")
            forged, unchanged = await add_device(http, "tablet", csrf="x")
            stranger, waiting = await add_device(nobody, "phone", **{"as": "account"})
            as_admin, mine = await add_device(
                nobody, "desk", passphrase=PASSPHRASE, totp=next_code(site.store))
            return same_name, answer, again, refused, forged, unchanged, stranger, waiting, as_admin, mine

    same_name, answer, again, refused, forged, unchanged, stranger, waiting, as_admin, mine = asyncio.run(scenario())
    raven = user_id(site)
    assert same_name.status_code == 200 and answer["status"] == "approved"
    assert site.registry.by_name("hermes", raven).device_id == answer["device_id"] != site.registry.by_name("hermes").device_id
    assert again.status_code == 409 and "another name" in again.text and refused["status"] == "pending"
    assert forged.status_code == 400 and unchanged["status"] == "pending"
    assert stranger.status_code == 303 and stranger.headers["location"].startswith("/account?next=")
    assert waiting["status"] == "pending"
    assert as_admin.status_code == 200 and site.registry.get(mine["device_id"]).owner == ADMIN
    assert events(site, "device_enrolled")[0]["account"] == raven


def test_signing_in_returns_to_the_approval_and_nowhere_else(site):  # noqa: F811
    async def scenario():
        async with site.client() as http:
            await join(http, site)
            await http.post("/account/logout", data={"csrf": csrf((await http.get("/account/devices/settings")).text)})
            _, _, location = await asked(http)
            away = await http.get(f"{location}&as=account")
            form = await http.get(away.headers["location"])
            wanted = re.search(r'name="next" value="([^"]+)"', form.text).group(1).replace("&amp;", "&")
            back = await http.post("/account/login", data={"email": EMAIL, "password": "a quiet river at dusk", "next": wanted})
            evil = await http.post("/account/login", data={
                "email": EMAIL, "password": "a quiet river at dusk", "next": "https://evil.example/"})
            return away, location, back, evil, await http.get(back.headers["location"])

    away, location, back, evil, page = asyncio.run(scenario())
    assert away.status_code == 303 and back.headers["location"] == f"{location}&as=account"
    assert evil.headers["location"] == "/account" and "Approving as" in page.text
    for bad in ("//evil.example", "/account", "/consent?request=abcdefghijkl&as=admin", "/activate?code=A\r\nX: 1",
                "/consent?request=abcdefghijkl&as=account&x=//evil", None):
        assert safe_next(bad) == ""


def test_a_google_user_returns_to_the_approval_too(site):  # noqa: F811
    async def scenario():
        async with site.client() as http:
            await with_google(http, token=site.accounts.invite(EMAIL))
        async with site.client() as http:
            leave = await http.post("/account/google", data={"next": "/activate?code=BCDF-GHJK"})
            query = parse_qs(urlsplit(leave.headers["location"]).query)
            return await http.get("/account/google/callback", params={"state": query["state"][0], "code": query["nonce"][0]})

    done = asyncio.run(scenario())
    assert done.headers["refresh"] == "0; url=/activate?code=BCDF-GHJK"


def test_the_notice_comes_before_any_access(site, monkeypatch):  # noqa: F811
    from contextbridge.oauth import accounts as accounts_module

    async def scenario():
        async with site.client() as http:
            await join(http, site)
            await add_device(http, "tablet")
            monkeypatch.setattr(accounts_module, "NOTICE_VERSION", accounts_module.NOTICE_VERSION + 1)
            _, _, location = await asked(http)
            return await http.get("/account/devices"), await http.get(f"{location}&as=account"), await add_device(http, "phone")

    home, consent, (added, _) = asyncio.run(scenario())
    assert home.status_code == consent.status_code == 303 and added.status_code == 401
    assert site.registry.by_name("phone", user_id(site)) is None and site.registry.by_name("phone") is None


def test_a_running_copy_loses_its_caller_when_the_account_is_suspended(site, monkeypatch):  # noqa: F811
    """A copy asks for its caller again before every chunk; the dashboard's must stop answering."""
    made = []

    class Recorded(remote_module.DeviceFiles):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            made.append(self)

    monkeypatch.setattr(remote_module, "DeviceFiles", Recorded)

    async def scenario():
        async with site.client() as http:
            await join(http, site)
            await http.get("/account/devices")
        files = made[-1]
        before = await files.caller_source()
        site.accounts.set_suspended(files.account, True)
        return files, before, await files.caller_source()

    files, before, after = asyncio.run(scenario())
    assert files.account == user_id(site) == before.account and after is None


# ------------------------------------------------------------------ limits, names and counts


def client_of(store, account, n):
    code = new_token()
    client_id = f"{account}-{n}"
    store.save_client({"client_id": client_id, "client_name": f"A{n}", "redirect_uris": ["https://claude.ai/cb"]})
    store.save_code(code, {"client_id": client_id, "account": account, "scopes": [SCOPE_READ], "devices": [], "expires_at": 9e9})
    return store.create_grant(
        client_id=client_id, scopes=[SCOPE_READ], devices=[], resource=None, code=code, access_seconds=600,
        refresh_seconds=6000, account=account, label=f"A{n}",
    )[0]


def test_one_account_at_its_limit_stops_nobody_else(site):  # noqa: F811
    for email in (EMAIL, DANA):
        site.accounts.create_with_password(site.accounts.invite(email), "x", retention_days=90)
    raven, dana, store = user_id(site), user_id(site, DANA), site.store
    grants = [client_of(store, raven, n) for n in range(MAX_USER_CLIENTS)]
    with pytest.raises(OAuthStateError, match=f"limit {MAX_USER_CLIENTS}"):
        client_of(store, raven, "one-more")
    assert len(store.clients(raven)) == MAX_USER_CLIENTS
    client_of(store, dana, 0)
    for n in range(MAX_CLIENTS):
        client_of(store, ADMIN, n)  # her clients took none of these
    with pytest.raises(OAuthStateError, match=f"limit {MAX_CLIENTS}"):
        store.save_client({"client_id": "stranger", "client_name": "S", "redirect_uris": []})
    store.revoke_grant(grants[0], by="owner")
    store.revoke_grant(next(iter(store.clients(ADMIN)[0]["grants"]))["grant_id"], by="owner")
    client_of(store, raven, "next")  # in place of her own ended one
    assert len(store.clients(raven)) == MAX_USER_CLIENTS and len(store.clients(dana)) == 1
    assert [c["account"] for c in store.evicted_clients(raven)] == [raven]


def test_gateway_profile_names_are_each_accounts_own(site):  # noqa: F811
    store = site.store
    store.set_profile_name("profile-1", "Mine")
    store.set_profile_name("profile-1", "Hers", "acct_raven")
    assert store.profile_names() == {"profile-1": "Mine"} and store.profile_names("acct_raven") == {"profile-1": "Hers"}
    store.set_profile_name("profile-1", "", "acct_raven")
    assert store.profile_names() == {"profile-1": "Mine"} and store.profile_names("acct_raven") == {}


def test_calls_are_counted_per_account_and_survive_pruning(tmp_path):
    from datetime import date

    path, today = tmp_path / "audit.jsonl", date(2026, 12, 23)

    def line(day, account=None):
        who = {"account": account} if account else {}
        return json.dumps({"ts": f"{day}T10:00:00Z", "event": "requested", **who}) + "\n"

    path.write_text(line("2026-11-01") * 2 + line("2026-11-01", ADMIN) + line("2026-11-02", "acct_raven") * 4
                    + line("2026-12-02", "acct_raven") + line("2026-12-02", ADMIN) * 5)
    before = {a: UsageCounter(path).summary(today, account=a) for a in (ADMIN, "acct_raven", "acct_dana")}
    assert [m[1] for m in before[ADMIN]["months"]][-2:] == [3, 5]
    assert [m[1] for m in before["acct_raven"]["months"]][-2:] == [4, 1]
    archive_counts(path, "2026-12-01")
    path.write_text("".join(row for row in path.read_text().splitlines(True) if "2026-12" in row))
    assert before == {a: UsageCounter(path).summary(today, account=a) for a in before}


def test_the_admin_sees_counts_and_config_limits_apply_to_users(site):  # noqa: F811
    async def scenario():
        async with site.client() as raven, site.client() as admin:
            await join(raven, site)
            await add_device(raven, "tablet")
            await sign_in(admin, site.store)
            return await admin.get("/devices/accounts"), await admin.get("/devices"), await login(admin)

    accounts, devices, _ = asyncio.run(scenario())
    assert "1 device · 0 assistants · 0 calls this month" in accounts.text
    assert "tablet" not in devices.text

    def allows(*names):
        return RemoteSettings(PUBLIC, (SCOPE_READ,), names, ("claude.ai",)).device_allowed

    assert allows("*")("tablet", "acct_1") and allows("*/*")("tablet", "acct_1") and not allows("*/*")("hermes")
    assert not allows("tablet")("tablet", "acct_1") and allows("acct_1/tablet")("tablet", "acct_1")
    assert not allows("*/*")("tablet", "")




def test_a_user_gets_only_the_pages_named_for_users(site):  # noqa: F811
    """A page added to the admin's dashboard, the remote desktop for one, is not a user's by accident."""
    whole = SimpleNamespace(accounts=site.accounts, desktops=True, base="/account", _USER_PAGES=OwnerDashboard._USER_PAGES, **{
        n: getattr(OwnerDashboard, n) for n in dir(OwnerDashboard) if n.startswith("_") and callable(getattr(OwnerDashboard, n))
        and not n.startswith("__")
    })
    whole.routes = lambda: OwnerDashboard.routes(whole)
    every = {r.endpoint.__name__ for r in whole.routes()}
    users = {name for _, name, _ in OwnerDashboard.user_routes(whole)}
    assert users == OwnerDashboard._USER_PAGES  # nothing listed that does not exist
    assert every - users == {
        "_login", "_logout", "_passphrase", "_transfer_script", "_accounts", "_change_account", "_account_view",
        "_open_as_admin", "_end_admin_session", "_give", "_keep",
        "_desktop_page", "_desktop_open", "_desktop_session", "_desktop_close",
    }


def test_a_running_download_stops_when_the_account_is_suspended(tmp_path, workspace, policy):
    hers = tmp_path / "hers"
    (hers / "docs").mkdir(parents=True)
    (hers / "work").mkdir()
    big = hers / "docs" / "big.bin"
    big.write_bytes(b"x" * (4 * 1024 * 1024))

    async def scenario():
        async with hosted(tmp_path, workspace, policy) as host, host.client() as http:
            await join(http, host)
            owner = user_id(host)
            async with users_agent(tmp_path / "agent2", hers, host.gw, owner):
                files = explorer.DeviceFiles(
                    host.router, ComputerAuditLog(host.audit_path, echo=False), allow_scopes=(SCOPE_READ,), account=owner,
                    active=lambda: host.store.account_active(host.store.state, owner),
                )
                info = await files.call(DEVICE, "file_checksum", {"path": str(big)})
                got = 0
                with pytest.raises(explorer.ExplorerError, match="[Nn]ot authorized"):
                    async for data in explorer.stream_file(files, DEVICE, info, 0, info["size"] - 1, verify_whole=True):
                        got += len(data)
                        host.accounts.set_suspended(owner, True)
                return got, info["size"]

    got, size = asyncio.run(scenario())
    assert 0 < got < size / 2
