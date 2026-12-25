"""Devices, grants and calls belong to an account: names mean nothing across accounts, and ids decide."""

from __future__ import annotations

import asyncio
import json
import time
from contextlib import asynccontextmanager
from functools import partial
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastmcp import Client
from fastmcp.exceptions import ToolError
from test_dashboard import public_key
from test_oauth import PASSPHRASE, PUBLIC
from test_remote import (
    ALL_SCOPES,
    DEVICE,
    allow_scopes,
    connected_agent,
    events,
    gateway,
    wait_for,
    write_agent_config,
)

from contextbridge.computer.audit import CallAudit, ComputerAuditLog
from contextbridge.computer.copyjobs import (
    Caller,
    CallFailed,
    CopyError,
    CopyJobs,
    authorized_call,
)
from contextbridge.computer.policy import PolicyViolation
from contextbridge.computer.scopes import SCOPE_EXECUTE, SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import (
    AuthorizationError,
    DeviceRouter,
    build_router,
    create_computer_server,
)
from contextbridge.computer.wake import WakeError, WakeTarget
from contextbridge.oauth import totp
from contextbridge.oauth.accounts import Accounts
from contextbridge.oauth.provider import ContextBridgeOAuthProvider, RemoteSettings
from contextbridge.oauth.remote import remote_caller_for
from contextbridge.oauth.store import OAuthStateError, OAuthStore, new_token
from contextbridge.ownership import ADMIN, Devices
from contextbridge.remote.agent import Agent, Identity, load_agent_config
from contextbridge.remote.hub import AgentHub, RemoteDenied
from contextbridge.remote.registry import DeviceRegistry, RegistryError

RAVEN, DANA = "acct_raven", "acct_dana"


# ------------------------------------------------------------------ the registry


def test_a_name_is_unique_within_an_account_and_found_only_there(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    mine = registry.register("laptop", public_key(), [SCOPE_READ])
    hers = registry.register("laptop", public_key(), [SCOPE_READ], owner=RAVEN)
    with pytest.raises(RegistryError, match="already enrolled"):
        registry.register("laptop", public_key(), [SCOPE_READ], owner=RAVEN)
    assert registry.by_name("laptop").device_id == mine.device_id
    assert registry.by_name("laptop", RAVEN).device_id == hers.device_id
    assert registry.by_name("laptop", DANA) is None
    registry.register("tablet", public_key(), [SCOPE_READ], owner=RAVEN)
    assert not registry.name_taken("tablet")
    with pytest.raises(RegistryError):
        registry.revoke("tablet")  # a bare name is the admin's device
    registry.revoke("laptop")
    assert registry.get(hers.device_id).active and not registry.get(mine.device_id).active


def test_ids_become_names_only_for_the_owner(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    mine = registry.register("laptop", public_key(), [SCOPE_READ]).device_id
    hers = registry.register("laptop", public_key(), [SCOPE_READ], owner=RAVEN).device_id
    devices = Devices(registry)
    assert devices.names([mine, hers, "local", "dev_gone"], ADMIN) == {mine: "laptop", "local": "local"}
    assert devices.names([mine, hers, "local"], RAVEN) == {hers: "laptop"}
    assert devices.ids(["laptop", "local", "other"], RAVEN) == {"laptop": hers}


# ------------------------------------------------------------------ grants


@pytest.fixture
def state(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    store = OAuthStore(tmp_path / "oauth.json", Devices(registry))
    store.set_owner(PASSPHRASE, totp.new_secret())
    with store.update() as raw:
        for account in (RAVEN, DANA):
            raw["accounts"][account] = {"id": account, "kind": "user", "suspended_at": None, "created_at": time.time(),
                                        "epoch": 0}
    return store, registry


def approve(store, client_id, devices, account=ADMIN, *, label="ChatGPT", redirect="https://chatgpt.com/cb"):
    if store.get_client(client_id) is None:
        store.save_client({"client_id": client_id, "client_name": "ChatGPT", "redirect_uris": [redirect]})
    code = new_token()
    store.save_code(code, {
        "client_id": client_id, "account": account, "scopes": [SCOPE_READ, SCOPE_WRITE], "devices": list(devices),
        "expires_at": time.time() + 60,
    })
    record = store.get_code(code)
    return store.create_grant(
        client_id=client_id, scopes=record["scopes"], devices=record["devices"], device_ids=True, account=account,
        resource=PUBLIC + "/mcp", code=code, access_seconds=3600, refresh_seconds=86400, label=label,
    )


def claims_of(store, token):
    provider = ContextBridgeOAuthProvider(
        RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ, SCOPE_WRITE), allow_devices=("*",),
                       allowed_redirect_hosts=("chatgpt.com",)),
        store, ComputerAuditLog(None, echo=False), offered_devices=list,
    )
    access = asyncio.run(provider.load_access_token(token))
    return None if access is None else access.claims


def test_a_new_device_with_an_old_name_inherits_nothing(state):
    store, registry = state
    old = registry.register("laptop", public_key(), [SCOPE_READ])
    _, access, _ = approve(store, "c1", ["laptop"])
    assert claims_of(store, access)["devices"] == ["laptop"]
    registry.revoke(old.device_id)
    registry.register("laptop", public_key(), [SCOPE_READ])
    claims = claims_of(store, access)
    assert claims["devices"] == [] and claims["device_scopes"] == {}


def test_a_device_replaced_between_approval_and_token_is_not_granted(state):
    store, registry = state
    old = registry.register("laptop", public_key(), [SCOPE_READ])
    store.save_client({"client_id": "c1", "client_name": "ChatGPT", "redirect_uris": ["https://chatgpt.com/cb"]})
    store.save_code("code", {"client_id": "c1", "scopes": [SCOPE_READ], "devices": ["laptop"],
                             "expires_at": time.time() + 60})
    registry.revoke(old.device_id)
    registry.register("laptop", public_key(), [SCOPE_READ])
    record = store.get_code("code")
    _, access, _ = store.create_grant(
        client_id="c1", scopes=record["scopes"], devices=record["devices"], device_ids=True, resource=PUBLIC + "/mcp",
        code="code", access_seconds=60, refresh_seconds=60,
    )
    assert claims_of(store, access)["devices"] == []


def test_renaming_a_device_keeps_its_grants(state):
    store, registry = state
    device = registry.register("laptop", public_key(), [SCOPE_READ])
    _, access, _ = approve(store, "c1", ["laptop"])
    raw = json.loads(registry.path.read_text())
    raw["devices"][device.device_id]["name"] = "study"
    registry.path.write_text(json.dumps(raw))
    assert claims_of(store, access)["devices"] == ["study"]


def test_an_account_cannot_be_granted_or_keep_a_device_it_does_not_own(state):
    store, registry = state
    registry.register("laptop", public_key(), [SCOPE_READ])
    hers = registry.register("tablet", public_key(), [SCOPE_READ], owner=RAVEN)
    _, access, _ = approve(store, "c1", ["laptop", "tablet", "local"], RAVEN)
    claims = claims_of(store, access)
    assert claims["devices"] == ["tablet"] and claims["account"] == RAVEN
    raw = json.loads(registry.path.read_text())
    raw["devices"][hers.device_id]["owner"] = DANA  # as a transfer would leave it, had it missed this grant
    registry.path.write_text(json.dumps(raw))
    assert claims_of(store, access)["devices"] == []


def test_a_client_belongs_to_the_account_that_first_approved_it(state):
    store, registry = state
    registry.register("laptop", public_key(), [SCOPE_READ])
    registry.register("laptop", public_key(), [SCOPE_READ], owner=RAVEN)
    first, access, _ = approve(store, "c1", ["laptop"])
    with pytest.raises(OAuthStateError, match="belongs to another account"):
        approve(store, "c1", ["laptop"], RAVEN)
    # The same assistant and connection name, connected by someone else, replaces nothing of the admin's.
    approve(store, "c2", ["laptop"], RAVEN)
    assert store.state["grants"][first]["revoked_at"] is None and claims_of(store, access)["devices"] == ["laptop"]
    assert [c["client_id"] for c in store.clients(ADMIN)] == ["c1"]
    assert [c["client_id"] for c in store.clients(RAVEN)] == ["c2"]
    assert len(store.connections("c1")) == 1 and store.connections("c1")[0]["count"] == 1
    # Nor can one account's bulk revoke even see the other's grants.
    seen = []
    store.revoke_selected(lambda clients: seen.extend(c["client_id"] for c in clients) or [], account=RAVEN)
    assert seen == ["c2"]


def test_suspension_stops_tokens_at_once_and_is_reversible(state):
    store, registry = state
    registry.register("tablet", public_key(), [SCOPE_READ], owner=RAVEN)
    _, access, refresh = approve(store, "c1", ["tablet"], RAVEN)
    Accounts(store).set_suspended(RAVEN, True)
    assert claims_of(store, access) is None and store.find_refresh(refresh) is None
    Accounts(store).set_suspended(RAVEN, False)
    assert claims_of(store, access)["devices"] == ["tablet"] and store.find_refresh(refresh) is not None
    with store.update() as raw:
        del raw["accounts"][RAVEN]
    assert claims_of(store, access) is None and store.find_refresh(refresh) is None


def test_a_token_without_an_account_reaches_nothing():
    settings = RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ,), allow_devices=("*",),
                              allowed_redirect_hosts=())
    from types import SimpleNamespace

    token = SimpleNamespace(token="t", client_id="c", scopes=[SCOPE_READ], expires_at=None,
                            claims={"devices": ["local"], "device_scopes": {"local": [SCOPE_READ]}})
    caller, _ = remote_caller_for(settings, None, token)
    assert caller.account == ""  # not the admin's: every lookup by name then finds nothing


def test_allow_devices_names_the_admins_device_unless_it_says_whose():
    def allowed(*names):
        return RemoteSettings(public_url=PUBLIC, allow_scopes=(SCOPE_READ,), allow_devices=names,
                              allowed_redirect_hosts=()).device_allowed

    assert allowed("laptop")("laptop") and not allowed("laptop")("laptop", RAVEN)
    assert allowed(f"{RAVEN}/laptop")("laptop", RAVEN) and not allowed(f"{RAVEN}/laptop")("laptop")
    assert allowed("*")("laptop", RAVEN)


# ------------------------------------------------------------------ calls, with real agents


@asynccontextmanager
async def users_agent(tmp_path, workspace, gw, owner):
    """A connected agent with the same name as the admin's, enrolled for ``owner``."""
    tmp_path.mkdir(parents=True)
    config = load_agent_config(write_agent_config(tmp_path, workspace, gw.url))
    key = Identity("", DEVICE, "", Ed25519PrivateKey.generate())
    record = gw.registry.register(DEVICE, key.public_key, list(ALL_SCOPES), owner=owner)
    identity = Identity(record.device_id, DEVICE, gw.registry.gateway_id, key.private_key)
    agent = Agent(config, identity, audit=ComputerAuditLog(config.audit_path, route="agent", echo=False))
    task = asyncio.create_task(agent.run())
    await asyncio.wait_for(agent.connected.wait(), 5)
    await wait_for(lambda: gw.hub.connection(DEVICE, owner) is not None)
    try:
        yield record
    finally:
        agent.stop()
        await asyncio.wait_for(task, 10)


def as_account(router, gw, account):
    return Client(create_computer_server(
        None, audit=ComputerAuditLog(gw.audit_path, echo=False), router=router, authorize=allow_scopes(*ALL_SCOPES),
        account=lambda: account,
    ))


def test_two_devices_of_one_name_never_answer_for_each_other(tmp_path, workspace, policy):
    hers = tmp_path / "hers"
    (hers / "docs").mkdir(parents=True)
    (hers / "work").mkdir()
    (hers / "docs" / "notes.md").write_text("raven's notes\n", newline="\n")

    async def scenario():
        async with (
            gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw),
            users_agent(tmp_path / "agent2", hers, gw, RAVEN) as record,
        ):
            audit = ComputerAuditLog(gw.audit_path, echo=False)
            router = build_router(policy, audit=audit, hub=gw.hub)
            seen = {}
            for account in (ADMIN, RAVEN, DANA, ""):
                async with as_account(router, gw, account) as client:
                    listed = (await client.call_tool("list_devices", {})).structured_content["devices"]
                    tools = {t.name for t in await client.list_tools()}
                    try:
                        text = (await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE}))
                        text = text.structured_content["content"]
                    except ToolError as exc:
                        text = str(exc)
                    refused = []
                    for device in ("local", record.device_id, f"{RAVEN}/{DEVICE}"):
                        try:
                            await client.call_tool("get_system_info", {"device": device})
                        except ToolError as exc:
                            refused.append((device, str(exc)))
                    seen[account] = ([d["device"] for d in listed], "read_file" in tools, text, refused)

            # Below the middleware too: the router and the hub refuse a call that does not say whose it is.
            loose = CallAudit(audit, "r1", "read_file", "c", scopes=(SCOPE_READ,))
            with pytest.raises(RemoteDenied, match="whose it is"):
                await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, loose)
            return seen, record

    seen, record = asyncio.run(scenario())
    assert seen[ADMIN][:3] == (["local", DEVICE], True, "alpha\nbeta\ngamma\n")
    assert [d for d, _ in seen[ADMIN][3]] == [record.device_id, f"{RAVEN}/{DEVICE}"]  # its own local works
    assert seen[RAVEN][:3] == ([DEVICE], True, "raven's notes\n")
    assert [d for d, _ in seen[RAVEN][3]] == ["local", record.device_id, f"{RAVEN}/{DEVICE}"]
    for nobody in (DANA, ""):
        listed, tools, text, refused = seen[nobody]
        assert listed == [] and not tools and "Unknown device" in text and len(refused) == 3
    done = [e for e in events(tmp_path / "gateway-audit.jsonl") if e["event"] == "completed" and e["tool"] == "read_file"]
    assert [(e["account"], e["device"]) for e in done] == [(ADMIN, DEVICE), (RAVEN, DEVICE)]
    assert done[1]["device_id"] == record.device_id != done[0]["device_id"]


def test_a_transferred_devices_copies_end_for_good(policy, tmp_path):
    router = build_router(policy, audit=ComputerAuditLog(None, echo=False), hub=None)
    jobs = router.copies
    who = Caller("assistant", lambda device, scope: True, "test")

    async def scenario():
        async def source():
            return who

        made = [jobs.start(who, source, source_device="pc", source_path="a", destination_device=target,
                           destination_path=str(tmp_path / "b")) for target in ("local", "nas")]
        other = jobs.start(who, source, source_device="nas", source_path="a", destination_device="local",
                           destination_path=str(tmp_path / "c"))
        for job in (*made, other):
            await jobs.wait(job, 10)
        before = [job.state for job in (*made, other)]
        jobs.stop_device("pc", RAVEN)  # another account's device of that name
        same = [job.state for job in (*made, other)]
        jobs.stop_device("pc", ADMIN)
        for job in made:
            with pytest.raises(CopyError, match="cancelled"):
                jobs.resume(who, source, job.job_id)
        return before, same, [job.state for job in (*made, other)]

    before, same, after = asyncio.run(scenario())
    assert before == same == ["failed"] * 3 and after == ["cancelled", "cancelled", "failed"]


def test_copies_stay_within_one_account(tmp_path, workspace, policy):
    hers = tmp_path / "hers"
    (hers / "work").mkdir(parents=True)
    (hers / "secret.txt").write_text("hers")

    async def scenario():
        async with gateway(tmp_path) as gw, users_agent(tmp_path / "agent2", hers, gw, RAVEN):
            audit = ComputerAuditLog(gw.audit_path, echo=False)
            router = build_router(policy, audit=audit, hub=gw.hub)
            jobs = router.copies

            def caller(account, **kw):
                return Caller("assistant", lambda device, scope: True, "test", account=account, **kw)

            async def copy(account, source=DEVICE, target="local", later=None):
                who = caller(account)

                async def lookup():
                    return later or who

                return await jobs.wait(jobs.start(
                    who, lookup, source_device=source, source_path="secret.txt", destination_device=target,
                    destination_path="work/stolen.txt",
                ), 20)

            results = [
                await copy(ADMIN),  # the admin does not have a device of that name
                await copy(RAVEN),  # she cannot write to the gateway's own computer
                await copy(ADMIN, target=DEVICE, later=caller(RAVEN)),  # hers has the file, but a job never changes hands
                await copy(RAVEN, target=DEVICE),
            ]
            hers_job = results[-1]
            (hers / "work" / "a").mkdir()
            (hers / "work" / "a" / "x.txt").write_text("x")
            sync = await jobs.wait(jobs.start(
                caller(RAVEN), partial(asyncio.sleep, 0, caller(RAVEN)), source_device=DEVICE, source_path="work/a",
                destination_device=DEVICE, destination_path="work/b", mode="sync",
            ), 20)
            assert sync.state == "completed", sync.error
            [kept] = jobs.sync_states._memory.values()
            assert kept["account"] == RAVEN  # so removing her account can delete it
            for other in (caller(ADMIN, sees_all_jobs=True), caller(DANA, sees_all_jobs=True)):
                with pytest.raises(CopyError, match="No copy"):
                    jobs.get(other, hers_job.job_id)
                assert hers_job not in jobs.list(other)
            return results

    results = asyncio.run(scenario())
    assert [j.state for j in results] == ["failed", "failed", "failed", "completed"], [j.error for j in results]
    assert not (workspace / "work" / "stolen.txt").exists() and (hers / "work" / "stolen.txt").read_text() == "hers"


def test_an_upload_begun_on_one_device_is_unknown_on_its_namesake(tmp_path, workspace):
    hers = tmp_path / "hers"
    (hers / "work").mkdir(parents=True)

    async def scenario():
        async with (
            gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw),
            users_agent(tmp_path / "agent2", hers, gw, RAVEN),
        ):
            audit = ComputerAuditLog(gw.audit_path, echo=False)
            router = build_router(None, audit=audit, hub=gw.hub)

            async def call(account, tool, args):
                # The same client id on both sides, so only the account tells them apart.
                return await authorized_call(
                    router, audit, Caller("same", lambda d, s: True, "test", account=account), DEVICE, tool, args,
                )

            begun = await call(RAVEN, "upload_begin", {"path": "work/x.bin", "size": 3, "sha256": "0" * 64})
            tid = {"transfer_id": begun["transfer_id"]}
            with pytest.raises(CallFailed, match="no record of upload"):
                await call(ADMIN, "upload_status", tid)
            return await call(RAVEN, "upload_status", tid)

    assert asyncio.run(scenario())["received"] == 0


# ------------------------------------------------------------------ other paths, without agents


def test_the_router_gives_other_accounts_nothing_of_the_gateways_own_computer(policy, tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    hub = AgentHub(registry, ComputerAuditLog(None, echo=False))
    router = build_router(policy, audit=ComputerAuditLog(None, echo=False), hub=hub)
    assert router.available_tools(account=RAVEN) == frozenset() and router.describe(account=RAVEN) == []
    assert not router.connected("local", RAVEN) and not router.offers("local", "read_file", RAVEN)
    assert not router.device_allows("local", SCOPE_READ, RAVEN) and router.federated(account=RAVEN) == {}
    with pytest.raises(AuthorizationError):
        router.check("local", "read_file", account=RAVEN)
    from contextbridge.computer.audit import bind_call, unbind_call

    for account in (RAVEN, None, ""):
        binding = bind_call(CallAudit(ComputerAuditLog(None, echo=False), "r", "read_file", "c", account=account))
        try:
            with pytest.raises(PolicyViolation, match="not this caller's"):
                asyncio.run(router.call("local", "read_file", {"path": "docs/notes.md"}))
        finally:
            unbind_call(binding)


@pytest.mark.parametrize("account", [None, ""])
def test_a_call_that_names_no_account_never_reaches_the_admins_device(tmp_path, account):
    from contextbridge.computer.audit import bind_call, unbind_call

    audit = ComputerAuditLog(None, echo=False)
    registry = DeviceRegistry(tmp_path / "devices.json")
    registry.register(DEVICE, public_key(), [SCOPE_READ])
    hub = AgentHub(registry, audit)
    call = CallAudit(audit, "r", "read_file", "c", account=account, scopes=(SCOPE_READ,))
    with pytest.raises(RemoteDenied, match="does not say whose"):
        asyncio.run(hub.call(DEVICE, "read_file", {"path": "x"}, call))
    binding = bind_call(call)
    try:
        with pytest.raises(PolicyViolation, match="not this caller's"):
            asyncio.run(build_router(None, audit=audit, hub=hub).call(DEVICE, "read_file", {"path": "x"}))
    finally:
        unbind_call(binding)


def test_a_users_screen_request_goes_to_her_device_and_names_her_assistant(tmp_path, monkeypatch):
    """Consent names the caller, and accounts decide whose device is asked: one call must carry both."""
    from types import SimpleNamespace

    from contextbridge.computer.consent import client_key
    from contextbridge.computer.scopes import SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST

    audit = ComputerAuditLog(None, echo=False)
    registry = DeviceRegistry(tmp_path / "devices.json")
    scopes = [SCOPE_READ, SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST]
    registry.register(DEVICE, public_key(), scopes)
    hers = registry.register(DEVICE, public_key(), scopes, owner=RAVEN)
    hub, seen = AgentHub(registry, audit), []
    conn = SimpleNamespace(device=hers, tools=frozenset({"request_desktop_access"}), federated={}, features=frozenset())
    hub._connections[hers.device_id] = conn  # only her device is connected

    async def sent(name, tool, args, call):
        seen.append((hub.connection(name, call.account), call))
        return {"decision": "denied"}

    monkeypatch.setattr(hub, "call", sent)

    async def ask(account):
        server = create_computer_server(
            None, audit=audit, router=build_router(None, audit=audit, hub=hub), authorize=allow_scopes(*scopes),
            account=lambda: account, client_name=lambda client: "Raven's ChatGPT",
        )
        async with Client(server) as client:
            await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "help"})

    asyncio.run(ask(RAVEN))
    [(reached, call)] = seen
    assert reached is conn and call.account == RAVEN and call.device_id == hers.device_id
    assert call.caller_name == "Raven's ChatGPT" and call.caller_key == client_key("local", call.client)
    with pytest.raises(ToolError):  # the admin's device of that name is offline; hers is never tried instead
        asyncio.run(ask(ADMIN))
    assert len(seen) == 1


def test_a_computer_is_woken_only_for_its_account_and_through_its_accounts_relay(tmp_path):
    """Both accounts have a computer and a relay of the same names; each reaches its own only."""
    hub, sent = AgentHub(DeviceRegistry(tmp_path / "devices.json"), ComputerAuditLog(tmp_path / "a.jsonl", echo=False)), []
    ids = {}
    for account in (ADMIN, RAVEN):
        for name in ("pc", "nas"):
            ids[account, name] = hub.registry.register(name, public_key(), [SCOPE_EXECUTE], owner=account).device_id

    hub.registry.register("pc", public_key(), [SCOPE_EXECUTE], owner=DANA)  # not set up to be woken

    async def scenario():
        async def call(name, tool, args, call):
            sent.append((call.account, hub.registry.by_name(name, call.account).device_id, tool, args["mac"]))
            return {"packets_sent": 3}

        hub.call = call
        router = build_router(None, audit=hub.audit, hub=hub, wake_targets={
            "pc": WakeTarget("pc", "e0:3f:49:00:00:01", ("nas",)),
            f"{RAVEN}/pc": WakeTarget("pc", "e0:3f:49:00:00:02", ("nas",), account=RAVEN),
        })
        for account in (ADMIN, RAVEN):
            hub._connections[ids[account, "nas"]] = SimpleNamespace(
                device=hub.registry.get(ids[account, "nas"]), tools=frozenset({"send_wake_packet"}), federated={},
                connected_at=0.0, info={}, policy={}, release=None)

        def who(account):
            return Caller("c", lambda device, scope: scope == SCOPE_EXECUTE, account=account)

        for account in (RAVEN, ADMIN):
            assert (await router.waker.wake(who(account), "pc"))["state"] == "sent"
        refused = []
        for account, device in ((DANA, "pc"), (ADMIN, f"{RAVEN}/pc"), (RAVEN, "nas")):
            with pytest.raises((WakeError, PolicyViolation)) as error:
                await router.waker.wake(who(account), device)
            refused.append(str(error.value))
        shown = {a: [r["device"] for r in router.describe(account=a) if r.get("wakeable")] for a in (ADMIN, RAVEN, DANA)}
        listed = {}
        for account in (ADMIN, RAVEN, DANA):
            async with as_account(router, hub, account) as client:
                listed[account] = "wake_device" in {t.name for t in await client.list_tools()}
        del hub._connections[ids[RAVEN, "nas"]]  # the admin's relay of that name must not stand in for it
        with pytest.raises(WakeError, match="No relay"):
            await router.waker.wake(who(RAVEN), "pc")
        hub.registry.quarantine_account(RAVEN)
        with pytest.raises(PolicyViolation):
            await router.waker.wake(who(RAVEN), "pc")
        return refused, shown, listed

    hub.audit_path = tmp_path / "a.jsonl"
    refused, shown, listed = asyncio.run(scenario())
    assert sent == [
        (RAVEN, ids[RAVEN, "nas"], "send_wake_packet", "e0:3f:49:00:00:02"),
        (ADMIN, ids[ADMIN, "nas"], "send_wake_packet", "e0:3f:49:00:00:01"),
    ]
    assert all("not set up" in text for text in refused)
    assert shown == {ADMIN: ["pc"], RAVEN: ["pc"], DANA: []} and listed == {ADMIN: True, RAVEN: True, DANA: False}
    relayed = [e for e in events(tmp_path / "a.jsonl") if e.get("client") == "gateway" and e["event"] == "completed"]
    assert [e["account"] for e in relayed] == [RAVEN, ADMIN]


def test_sync_records_follow_the_device_not_its_name(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    hub = AgentHub(registry, ComputerAuditLog(None, echo=False))
    router = build_router(None, audit=ComputerAuditLog(None, echo=False), hub=hub)
    keys = []
    for owner in (ADMIN, RAVEN):
        registry.register("laptop", public_key(), [SCOPE_READ], owner=owner)
    for account in (ADMIN, RAVEN):
        job = type("J", (), {"source_device": "laptop", "destination_device": "laptop", "account": account})()
        keys.append(CopyJobs(router, ComputerAuditLog(None, echo=False))._sync_key(job, "/a", "/b"))
    assert keys[0] != keys[1]
    registry.revoke("laptop")
    registry.register("laptop", public_key(), [SCOPE_READ])
    job.account = ADMIN
    assert CopyJobs(router, ComputerAuditLog(None, echo=False))._sync_key(job, "/a", "/b") not in keys
