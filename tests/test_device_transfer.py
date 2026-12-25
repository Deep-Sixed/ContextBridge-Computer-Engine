"""Transferring a device to another account: nothing of the old owner stays, and it is blocked until that is so."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import time
from types import SimpleNamespace

import pytest
from fastmcp.exceptions import ToolError
from test_accounts import EMAIL, join
from test_browser import fake_worker  # noqa: F401  (fake_worker is a fixture)
from test_dashboard import csrf, public_key, sign_in
from test_direct import (  # noqa: F401  (pair is a fixture)
    CHUNK,
    pair,
    run_direct,
    sha,
    ticket_for,
)
from test_direct import begin as begin_upload
from test_direct import wait_for as direct_wait
from test_remote import DEVICE, PY, connected_agent, events, gateway, wait_for
from test_user_access import hosted, user_id

from contextbridge.computer.audit import (
    CallAudit,
    ComputerAuditLog,
    bind_call,
    unbind_call,
)
from contextbridge.computer.dispatch import Engine
from contextbridge.computer.scopes import SCOPE_EXECUTE, SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.transfer import Uploads
from contextbridge.oauth.store import OAuthStore, new_token
from contextbridge.ownership import ADMIN, Devices
from contextbridge.remote.hub import DeviceUnavailable, RemoteDenied
from contextbridge.remote.protocol import FEATURE_RELEASE
from contextbridge.remote.registry import DeviceRegistry, RegistryError

RAVEN = "acct_raven"
SCOPES = (SCOPE_READ, SCOPE_WRITE, SCOPE_EXECUTE)


def give(store, *, account=ADMIN, devices=(DEVICE,), client_id="chatgpt", scopes=SCOPES) -> tuple[str, str, str]:
    """(grant id, access token, refresh token) of an assistant ``account`` approved."""
    code = new_token()
    store.save_client({"client_id": client_id, "client_name": client_id, "redirect_uris": ["https://claude.ai/cb"]})
    store.save_code(code, {"client_id": client_id, "account": account, "expires_at": time.time() + 60})
    return store.create_grant(
        client_id=client_id, scopes=list(scopes), devices=list(devices), resource=None, code=code, access_seconds=600,
        refresh_seconds=6000, account=account, label=client_id,
    )


async def ask(gw, tool, args, account=ADMIN, scope=SCOPE_READ, owner="a" * 64):
    call = CallAudit(ComputerAuditLog(gw.audit_path, echo=False), new_token()[:16], tool, "c", device=DEVICE,
                     scopes=(scope,), account=account, transfer_owner=owner)
    return await gw.hub.call(DEVICE, tool, args, call)


def begin(gw, to=RAVEN):
    record = gw.registry.start_transfer(gw.registry.by_name(DEVICE).device_id, owner=ADMIN, to=to)
    gw.hub.check_transfers()
    return record


# ------------------------------------------------------------------ the whole way, from the dashboard


def test_a_transferred_device_keeps_nothing_running_and_no_access_for_its_old_owner(tmp_path, workspace, policy):
    async def scenario():
        async with hosted(tmp_path, workspace, policy, SCOPES) as host, host.client() as raven, host.client() as admin:
            await join(raven, host)
            owner = user_id(host)
            grant, token, _ = give(host.store, devices=(DEVICE, "local"))
            other = new_token()  # approved, but its assistant has not collected its token yet
            host.store.save_client({"client_id": "late", "client_name": "Late", "redirect_uris": ["https://claude.ai/cb"]})
            host.store.save_code(other, {
                "client_id": "late", "scopes": [SCOPE_READ], "devices": [DEVICE, "local"], "expires_at": time.time() + 60})
            async with host.assistant(token) as chatgpt:
                started = (await chatgpt.call_tool("start_process", {
                    "command": f'{PY} -c "import time; print(\'secret-output\', flush=True); time.sleep(600)"', "device": DEVICE,
                })).structured_content
                upload = (await chatgpt.call_tool("upload_begin", {
                    "path": str(workspace / "work" / "half.bin"), "size": 10, "device": DEVICE})).structured_content
                await chatgpt.call_tool("upload_chunk", {
                    "transfer_id": upload["transfer_id"], "offset": 0, "device": DEVICE,
                    "data": base64.b64encode(b"half").decode()})
                assert list((workspace / "work").glob(".half.bin.*"))
                waiting = asyncio.create_task(chatgpt.call_tool("run_command", {
                    "command": f'{PY} -c "import time; time.sleep(500)"', "timeout_seconds": 500, "device": DEVICE}))
                await wait_for(lambda: any(
                    e["event"] == "started" and e["tool"] == "run_command" for e in events(host.audit_path)))

                await sign_in(admin, host.store)
                page = csrf((await admin.get("/devices")).text)
                form = await admin.post("/devices/give", data={"csrf": page, "device": DEVICE})
                assert host.registry.by_name(DEVICE).transfer is None  # nothing happens before it is confirmed
                sent = await admin.post("/devices/give", data={"csrf": page, "device": DEVICE, "confirm": "yes", "to": owner})
                with pytest.raises(ToolError, match="being transferred"):
                    await waiting
                await wait_for(lambda: host.registry.by_name(DEVICE, owner) is not None)

                denied = []
                for device in (DEVICE, host.registry.by_name(DEVICE, owner).device_id):
                    with pytest.raises(ToolError) as refused:
                        await chatgpt.call_tool("read_file", {"path": "docs/notes.md", "device": device})
                    denied.append(str(refused.value))
                still = (await chatgpt.call_tool("get_system_info", {"device": "local"})).structured_content

            assert host.store.clients(owner) == []
            _, hers, _ = give(host.store, account=owner, client_id="ravens")
            async with host.assistant(hers) as claude:
                sessions = (await claude.call_tool("list_sessions", {"device": DEVICE})).structured_content
                with pytest.raises(ToolError, match="Unknown session"):
                    await claude.call_tool("read_process_output", {"session_id": started["session_id"], "device": DEVICE})
                text = (await claude.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})).structured_content
            home = {n: (await http.get(p)).text for n, http, p in (
                ("raven", raven, "/account/devices"), ("admin", admin, "/devices"))}
            return SimpleNamespace(
                grant=host.store.state["grants"][grant], late=host.store.get_code(other), started=started, form=form,
                sent=sent, denied=denied, still=still, sessions=sessions, text=text, home=home, owner=owner,
                registry=host.registry, log=events(host.audit_path),
            )

    import psutil

    r = asyncio.run(scenario())
    assert EMAIL in r.form.text and "Transferring" in r.sent.text
    assert not psutil.pid_exists(r.started["pid"]) and "secret-output" not in json.dumps(r.sessions)
    assert not list((workspace / "work").glob(".half.bin.*"))
    assert len(r.denied) == 2 and not any("alpha" in text for text in r.denied) and r.still
    assert r.text["content"].startswith("alpha")
    assert r.grant["devices"] == ["local"] and list(r.grant["device_scopes"]) == ["local"] and not r.grant["revoked_at"]
    assert "transferred to another account" in r.grant["history"][0]["text"]
    assert r.late["devices"] == ["local"] and list(r.late["device_scopes"]) == ["local"]
    names = {n: re.findall(r'class="name">([^<]+)<', page) for n, page in r.home.items()}
    assert names == {"raven": [DEVICE], "admin": ["local"]} or names == {"raven": [DEVICE], "admin": []}
    done = [e for e in r.log if e["event"] == "device_transferred"]
    assert [(e["account"], e["previous"]) for e in done] == [(r.owner, ADMIN)]


# ------------------------------------------------------------------ waiting, cancelling and starting over


def test_an_offline_device_stays_blocked_until_it_connects_and_confirms(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw:
            released = []
            gw.hub.on_device_released = released.append
            async with connected_agent(tmp_path, workspace, gw) as remote:
                config, identity = remote.config, remote.identity
            await wait_for(lambda: gw.hub.connection(DEVICE) is None)
            begin(gw)
            [row] = gw.hub.describe()
            with pytest.raises(RemoteDenied, match="being transferred"):
                await ask(gw, "get_system_info", {})
            assert row["transfer"] == "offline" and gw.registry.by_name(DEVICE, RAVEN) is None and not released

            from contextbridge.remote.agent import Agent

            agent = Agent(config, identity, audit=ComputerAuditLog(config.audit_path, route="agent", echo=False))
            task = asyncio.create_task(agent.run())
            try:
                await wait_for(lambda: gw.registry.by_name(DEVICE, RAVEN) is not None)
                info = await ask(gw, "get_system_info", {}, account=RAVEN)
                with pytest.raises(DeviceUnavailable):
                    await ask(gw, "get_system_info", {})
            finally:
                agent.stop()
                await asyncio.wait_for(task, 10)
            return info, released

    info, released = asyncio.run(scenario())
    assert info and [d.owner for d in released] == [ADMIN]


def test_an_agent_that_cannot_confirm_keeps_the_device_blocked_until_cancelled(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            conn = gw.hub.connection(DEVICE)
            conn.features -= {FEATURE_RELEASE}
            gw.hub.on_device_released = lambda device: None
            begin(gw)
            await asyncio.sleep(1.2)  # two monitor passes
            [row] = gw.hub.describe()
            with pytest.raises(RemoteDenied, match="being transferred"):
                await ask(gw, "get_system_info", {})
            tools = gw.hub.online_tools()
            with pytest.raises(RegistryError, match="already being"):
                begin(gw)
            gw.registry.cancel_transfer(conn.device.device_id, owner=ADMIN)
            gw.hub.check_transfers()
            return row, tools, await ask(gw, "get_system_info", {})

    row, tools, info = asyncio.run(scenario())
    assert row["transfer"] == "unsupported" and not tools and info


def test_a_late_answer_to_a_cancelled_attempt_never_completes_the_next(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw) as remote:
            gw.hub.on_device_released = lambda device: None
            conn, sent = gw.hub.connection(DEVICE), []

            async def hold(message):
                sent.append(message)  # the agent never hears of it

            conn.send = hold
            first = begin(gw)
            await asyncio.sleep(0)
            gw.registry.cancel_transfer(first.device_id, owner=ADMIN)
            gw.hub.check_transfers()
            begin(gw)
            await asyncio.sleep(0)
            ops = [m["op"] for m in sent if m["type"] == "release"]
            await remote.agent._send({"type": "released", "op": ops[0]})
            await remote.agent._send({"type": "released"})
            await asyncio.sleep(0.8)
            blocked = gw.registry.by_name(DEVICE).transfer is not None
            await remote.agent._send({"type": "released", "op": ops[1]})
            await wait_for(lambda: gw.registry.by_name(DEVICE, RAVEN) is not None)
            return ops, blocked

    ops, blocked = asyncio.run(scenario())
    assert len(set(ops)) == 2 and blocked


def test_a_failed_or_interrupted_last_step_is_finished_later(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            tries = []

            def released(device):
                tries.append(gw.registry.by_name(DEVICE).transfer is not None)
                if len(tries) < 3:
                    raise OSError("disk full")

            gw.hub.on_device_released = released
            begin(gw)
            await wait_for(lambda: len(tries) == 1)
            with pytest.raises(RemoteDenied, match="being transferred"):
                await ask(gw, "get_system_info", {})
            assert gw.registry.by_name(DEVICE, RAVEN) is None
            await wait_for(lambda: gw.registry.by_name(DEVICE, RAVEN) is not None)
            return tries

    assert asyncio.run(scenario()) == [True, True, True]


def test_a_call_waiting_to_be_sent_when_the_transfer_begins_never_leaves(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            gw.hub.on_device_released = lambda device: None
            conn, frames = gw.hub.connection(DEVICE), []
            real = conn.ws.send

            async def send(frame):
                frames.append(json.loads(frame)["type"])
                await real(frame)

            conn.ws.send = send
            async with conn._send_lock:  # another frame is on its way
                call = asyncio.create_task(ask(gw, "get_system_info", {}))
                await asyncio.sleep(0.05)
                begin(gw)
            with pytest.raises(RemoteDenied, match="being transferred"):
                await call
            await wait_for(lambda: gw.registry.by_name(DEVICE, RAVEN) is not None)
            return frames

    assert asyncio.run(scenario()) == ["release"]


def test_the_agent_starts_no_call_while_it_lets_go(tmp_path, workspace):
    """Not even one accepted before that was still waiting for its turn."""
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, max_concurrent_calls=1) as remote:
            gw.hub.on_device_released = lambda device: None
            engine, ran, hold = remote.agent.engine, [], asyncio.Event()
            loop, real = asyncio.get_running_loop(), engine.execute

            def execute(tool, args):
                ran.append(tool)
                asyncio.run_coroutine_threadsafe(hold.wait(), loop).result(20)
                return real(tool, args)

            engine.execute = execute
            calls = [asyncio.create_task(ask(gw, "get_system_info", {})) for _ in range(3)]
            await wait_for(lambda: len(ran) == 1)
            await asyncio.sleep(0.2)
            begin(gw)
            await asyncio.sleep(1)
            waited = gw.registry.by_name(DEVICE, RAVEN) is None  # a call is still running there
            hold.set()
            await wait_for(lambda: gw.registry.by_name(DEVICE, RAVEN) is not None)
            await asyncio.gather(*calls, return_exceptions=True)
            await asyncio.sleep(0.3)
            return waited, ran

    waited, ran = asyncio.run(scenario())
    assert waited and len(ran) == 1


# ------------------------------------------------------------------ the records


def test_the_registry_moves_a_device_only_by_its_own_transfer(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    mine = registry.register("laptop", public_key(), [SCOPE_READ])
    registry.register("laptop", public_key(), [SCOPE_READ], owner=RAVEN)
    with pytest.raises(RegistryError, match="already has a device"):
        registry.start_transfer(mine.device_id, owner=ADMIN, to=RAVEN)
    with pytest.raises(RegistryError, match="no such device"):
        registry.start_transfer(mine.device_id, owner=RAVEN, to="acct_dana")
    with pytest.raises(RegistryError, match="already belongs"):
        registry.start_transfer(mine.device_id, owner=ADMIN, to=ADMIN)
    moving = registry.start_transfer(mine.device_id, owner=ADMIN, to="acct_dana")
    with pytest.raises(RegistryError, match="already enrolled"):  # the name is kept for it
        registry.register("laptop", public_key(), [SCOPE_READ], owner="acct_dana")
    for account in (RAVEN, "acct_dana"):
        with pytest.raises(RegistryError, match="not being"):
            registry.cancel_transfer(mine.device_id, owner=account)
    with pytest.raises(RegistryError, match="no longer in progress"):
        registry.complete_transfer(mine.device_id, "0" * 32)
    moved = registry.complete_transfer(mine.device_id, moving.transfer["id"])
    assert (moved.owner, moved.transfer, moved.public_key) == ("acct_dana", None, mine.public_key)
    assert DeviceRegistry(tmp_path / "devices.json").by_name("laptop") is None
    with pytest.raises(RegistryError):
        registry.complete_transfer(mine.device_id, moving.transfer["id"])


def test_a_grant_never_regains_a_device_that_comes_back(tmp_path):
    registry = DeviceRegistry(tmp_path / "devices.json")
    device = registry.register("laptop", public_key(), [SCOPE_READ, "browser:act"])
    store = OAuthStore(tmp_path / "oauth.json")
    store.devices = Devices(registry)
    ended = []
    store.add_revoke_listener(ended.extend)
    grant, token, _ = give(store, devices=("laptop", "local"), scopes=(SCOPE_READ, "browser:act"))
    store.request_reauth(grant, ["read"], {"laptop": [SCOPE_READ], "local": [SCOPE_READ]})
    assert store.drop_device(device.device_id, RAVEN) == 0  # another account's grants are not touched
    assert store.drop_device(device.device_id, ADMIN) == 1 and store.drop_device(device.device_id, ADMIN) == 0
    assert ended == [("chatgpt", grant, 0)]  # its browser there is told to stop
    assert registry.by_name("laptop") and store.find_access(token)  # the device is the admin's again, say
    assert device.device_id not in json.dumps(store.state["grants"][grant])


# ------------------------------------------------------------------ what the agent ends


def test_an_engine_lets_go_of_every_browser_and_command(tmp_path, workspace, make_policy, fake_worker):  # noqa: F811
    policy = make_policy(
        browser={"enabled": True, "allowed_sites": ["example.com"], "max_instances": 2},
        commands={"mode": "allowlist", "allow": [PY]},
    )
    engine = Engine(policy, transfer_dir=tmp_path / "state", browser_worker_cmd=fake_worker)
    audit = ComputerAuditLog(None, echo=False)
    try:
        for owner in ("1" * 64, "2" * 64):
            binding = bind_call(CallAudit(audit, "r", "browser_snapshot", "c", transfer_owner=owner))
            try:
                engine.execute("browser_snapshot", {})
            finally:
                unbind_call(binding)
        assert engine.browser.active_count() == 2
        ran = []
        import threading

        thread = threading.Thread(target=lambda: ran.append(
            engine.execute("run_command", {"command": f'{PY} -c "import time; time.sleep(60)"', "timeout_seconds": 60})))
        thread.start()
        deadline = time.monotonic() + 10
        while not engine.running._trees and time.monotonic() < deadline:
            time.sleep(0.02)
        assert engine.release() is True
        thread.join(10)
        assert engine.browser.active_count() == 0 and ran and ran[0]["elapsed_ms"] < 30_000 and not ran[0]["timed_out"]
        assert engine.execute("list_sessions", {})["sessions"] == [] and engine.release() is True
    finally:
        engine.shutdown()


def test_a_direct_transfer_is_stopped_on_the_device_that_leaves(pair):  # noqa: F811
    a, b = pair
    data = os.urandom(CHUNK * 40)
    (a[0] / "work" / "slow.bin").write_bytes(data)
    tid = begin_upload(b, len(data), sha(data))
    real = b[1].uploads.chunk

    def slow(*args, **kwargs):
        time.sleep(0.02)
        return real(*args, **kwargs)

    b[1].uploads.chunk = slow
    run_direct(a, b, ticket_for(a, b, "work/slow.bin", a[0] / "work" / "slow.bin", tid))
    direct_wait(lambda: b[1].execute("upload_status", {"transfer_id": tid})["received"] >= CHUNK)
    assert b[1].release() is True and a[1].release() is True
    assert not b[1].direct._sessions and not b[1].direct.holds(tid)
    time.sleep(0.2)
    assert not list((b[0] / "work").iterdir())


def test_desktop_access_ends_with_the_transfer(tmp_path, policy):
    engine, ended = Engine(policy, transfer_dir=tmp_path / "state"), []
    engine.access = SimpleNamespace(end_all=ended.append, shutdown=lambda: None)
    try:
        assert engine.release() is True and ended == ["device_transferred"]
    finally:
        engine.shutdown()


def test_only_this_devices_uploads_are_dropped(tmp_path, policy, workspace):
    """Two agents of one OS user keep their upload records in one folder."""
    audit, folder = ComputerAuditLog(None, echo=False), tmp_path / "uploads"
    first, second = Uploads(policy, folder), Uploads(policy, folder)
    first.device, second.device = "dev_1", "dev_2"
    binding = bind_call(CallAudit(audit, "r", "upload_begin", "c", transfer_owner="1" * 64))
    try:
        first.begin(str(workspace / "work" / "one.bin"), 3)
        kept = second.begin(str(workspace / "work" / "two.bin"), 3)
        assert first.release() is True
        assert [p.name for p in folder.glob("*.json")] == [f"{kept['transfer_id']}.json"]
        assert [p.name.split(".")[1] for p in (workspace / "work").glob(".*.bin.*")] == ["two"]
    finally:
        unbind_call(binding)




def test_the_registry_keeps_what_an_agent_runs_now(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            conn = gw.hub.connection(DEVICE)
            gw.registry.note_info(conn.device.device_id, {"agent_version": "0.0.1"})  # as after an upgrade
            assert gw.registry.by_name(DEVICE).info == {"agent_version": "0.0.1"}
            gw.hub._disconnect(conn, "replaced", "reconnect")
            await wait_for(lambda: gw.registry.by_name(DEVICE).info.get("agent_version") != "0.0.1")
            stamp = gw.registry._stamp
            gw.registry.note_info(conn.device.device_id, conn.info)  # nothing new: nothing written
            return conn.info, DeviceRegistry(gw.registry.path).by_name(DEVICE).info, stamp == gw.registry._stamp

    connected, stored, unwritten = asyncio.run(scenario())
    assert stored == connected and unwritten
