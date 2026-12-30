"""Signing in once for the owner's remote desktop, milestone R2b (docs/remote-desktop-design.md)."""

from __future__ import annotations

import asyncio
import json
import re
import time

import pytest
from test_dashboard import csrf
from test_oauth import PASSPHRASE, next_code
from test_remote import events, wait_for
from test_remote_desktop import DEVICE, close_reason, frames, link, run, setup, viewer
from test_remote_input import controlled

from contextbridge.computer import remote_desktop as R
from contextbridge.oauth import store as store_module
from contextbridge.oauth import totp
from contextbridge.oauth.store import OAuthStore
from contextbridge.remote.protocol import FEATURE_DESKTOP_TRUST

WSL = "100.64.0.10"


def later_code(s) -> str:
    """Let the next code count, whatever was used before."""
    with s.store.update() as state:
        state["owner"]["totp_last_counter"] = min(state["owner"]["totp_last_counter"], totp.counter_at() - 2)
    return next_code(s.store)


async def login(s, *, trust: bool) -> None:
    form = {"passphrase": PASSPHRASE, "totp": later_code(s), **({"trust": "on"} if trust else {})}
    assert (await s.http.post("/devices/login", data=form)).status_code == 303


def session_ends(s) -> None:
    """The 15-minute sign-in is over; the trust cookie stays."""
    s.http.cookies.delete("cb_owner")


async def click_connect(s, page: str = "/devices/computers"):
    text = (await s.http.get(page)).text
    return await s.http.post("/devices/desktop/open", data={"csrf": csrf(text), "device": DEVICE})


async def connect(s, page: str = "/devices/computers", *, address=None):
    opened = await click_connect(s, page)
    assert opened.status_code == 303, opened.text
    url = await link(s, opened.headers["location"])
    ws = await viewer(s, **({"address": address} if address else {}))
    await ws.send(json.dumps({"type": "ticket", "secret": url.split("#")[1]}))
    return ws, opened.headers["location"]


async def trusted(s) -> None:
    """Sign in with the box ticked and connect once, then let the sign-in run out."""
    await login(s, trust=True)
    ws, _ = await connect(s, "/devices")
    await frames(ws, 1)
    await wait_for(lambda: any(t["machines"] for t in s.store.trusted_computers().values()))
    await ws.send(json.dumps({"type": "bye"}))
    await wait_for(lambda: s.service._session is None)
    await wait_for(lambda: s.http and not any(x.state != "ended" for x in sessions(s)))
    session_ends(s)


def sessions(s):
    return s.gw.hub.on_remote_desktop.__self__._sessions.values()


def test_after_one_sign_in_connect_needs_no_code_and_no_click(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, mode="control", unattended=True) as s:
            controlled(s)
            await trusted(s)
            home = await s.http.get("/devices")
            assert home.status_code == 303 and home.headers["location"] == "/devices/computers"
            ws, _ = await connect(s)
            await frames(ws, 3)
            assert s.ui.prompts == [] and len(s.ui.banners) == 2 and "p70" in s.ui.text()
            decided = [e for e in events(s.agent_audit) if e["event"] == "remote_desktop_decided"]
            assert [e["button"] for e in decided] == ["unattended", "unattended"]
            trust = next(iter(s.store.trusted_computers()))
            opened = [e for e in events(s.gw.audit_path) if e["event"] == "remote_desktop_opened"]
            assert [e["trusted_computer"] for e in opened] == [trust, trust]
            token = s.http.cookies["cb_trust"]
            for path in (s.gw.audit_path, s.agent_audit, s.store.path):
                assert token not in path.read_text()

    run(scenario())


def test_without_unattended_someone_still_has_to_allow(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            await trusted(s)
            ws, _ = await connect(s)
            await frames(ws, 1)
            assert len(s.ui.prompts) == 2

    run(scenario())


def test_another_machine_is_refused_by_the_device_until_a_new_sign_in(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await trusted(s)
            ws, page = await connect(s, address=WSL)  # the owner's own user, but not a machine it was used from
            assert await close_reason(ws) == (4000, "other_machine")
            await wait_for(lambda: s.service._session is None)
            assert len(s.ui.banners) == 1  # nothing was shown
            await wait_for(lambda: all(x.state == "ended" for x in sessions(s)))
            text = (await s.http.get(page)).text
            assert "trusted under the Tailscale name" in text and "/devices?signin=1" in text
            await login(s, trust=False)
            ws, _ = await connect(s, "/devices", address=WSL)
            await frames(ws, 1)
            await wait_for(lambda: set(next(iter(s.store.trusted_computers().values()))["machines"]) == {"nP70", "nWSL"})
            await ws.send(json.dumps({"type": "bye"}))
            await wait_for(lambda: s.service._session is None)
            session_ends(s)
            ws, _ = await connect(s, address=WSL)
            await frames(ws, 1)

    run(scenario())


def test_trust_alone_opens_nothing_before_its_first_connection(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await login(s, trust=True)
            session_ends(s)
            refused = await click_connect(s)
            assert refused.status_code == 401 and "Sign in once more" in refused.text and not list(sessions(s))

    run(scenario())


def test_a_trusted_computer_gets_nothing_else(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await trusted(s)
            page = (await s.http.get("/devices/computers")).text
            token = csrf(page)
            assert PASSPHRASE not in page and "/devices/endpoints" not in page and "/devices/remove" not in page
            allowed = {"/devices/computers", "/devices/desktop/open", "/devices/desktop/session", "/devices/desktop/close",
                       "/devices/trust/remove", "/devices/login"}
            from contextbridge.oauth.dashboard import TRANSFER_SCRIPT

            routes = [r for r in s.app.routes if getattr(r, "path", "").startswith("/devices")]
            checked = 0
            for route in routes:
                if route.path in allowed | {TRANSFER_SCRIPT, "/devices"}:
                    continue
                for method in route.methods - {"HEAD"}:
                    data = {"csrf": token, "device": DEVICE, "path": "x", "name": "x"}
                    got = await s.http.request(method, route.path, **({"data": data} if method == "POST" else {"params": data}))
                    assert got.status_code in (303, 401), (method, route.path, got.status_code)
                    if got.status_code == 303:
                        assert got.headers["location"] in ("/devices", "/devices/settings"), route.path
                    checked += 1
            assert checked > 30 and s.gw.hub.connection(DEVICE) is not None
            for bad in ("", "x", "é"):
                assert (await s.http.post("/devices/desktop/open", data={"csrf": bad, "device": DEVICE})).headers[
                    "location"] == "/devices"
            assert not any(x.state != "ended" for x in sessions(s))

    run(scenario())


def test_removing_the_trust_ends_its_session_within_a_second(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await trusted(s)
            ws, _ = await connect(s)
            await frames(ws, 1)
            trust = next(iter(s.store.trusted_computers()))
            await login(s, trust=False)
            settings = (await s.http.get("/devices/settings")).text
            assert "Trusted computers" in settings and "p70 · this computer" in settings
            began = time.monotonic()
            await s.http.post("/devices/trust/remove", data={"csrf": csrf(settings), "trust": trust})
            assert await close_reason(ws) == (4000, "untrusted") and time.monotonic() - began < 1
            assert not s.store.trusted_computers()
            session_ends(s)
            assert "Sign in" in (await s.http.get("/devices")).text

    run(scenario())


def test_trust_removed_by_another_process_ends_the_session_too(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await trusted(s)
            ws, _ = await connect(s)
            await frames(ws, 1)
            OAuthStore(s.store.path).change_passphrase("another long passphrase")
            assert await close_reason(ws) == (4000, "untrusted")

    run(scenario())


def test_a_computer_can_only_give_up_its_own_trust(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await trusted(s)
            other, _ = s.store.trust_computer()
            page = (await s.http.get("/devices/computers")).text
            await s.http.post("/devices/trust/remove", data={"csrf": csrf(page), "trust": other})
            assert len(s.store.trusted_computers()) == 2
            own = re.search(r'name="trust" value="([0-9a-f]+)"', page)[1]
            await s.http.post("/devices/trust/remove", data={"csrf": csrf(page), "trust": own})
            assert set(s.store.trusted_computers()) == {other}

    run(scenario())


def test_trust_lapses_and_a_passphrase_change_removes_it(tmp_path, monkeypatch):
    store = OAuthStore(tmp_path / "oauth.json")
    store.set_owner(PASSPHRASE, totp.new_secret())
    trust, token = store.trust_computer()
    assert store.find_trusted(token)[0] == trust and store.find_trusted("") is store.find_trusted(token + "x") is None
    real = time.time()
    monkeypatch.setattr(store_module.time, "time", lambda: real + 29 * 86400)
    store.use_trusted(trust)
    monkeypatch.setattr(store_module.time, "time", lambda: real + 58 * 86400)
    assert store.find_trusted(token)
    monkeypatch.setattr(store_module.time, "time", lambda: real + 60 * 86400)
    assert store.find_trusted(token) is None
    store.trust_computer()
    store.change_passphrase("another long passphrase")
    assert not store.trusted_computers()
    store.trust_computer()
    store.set_owner(PASSPHRASE, totp.new_secret())
    assert not store.trusted_computers()
    for _ in range(store_module.MAX_TRUSTED + 3):
        trust, _ = store.trust_computer()
    assert len(store.trusted_computers()) == store_module.MAX_TRUSTED and trust in store.trusted_computers()


def test_an_older_device_still_needs_the_code(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await trusted(s)
            conn = s.gw.hub.connection(DEVICE)
            conn.features = conn.features - {FEATURE_DESKTOP_TRUST}
            assert (await click_connect(s)).status_code == 401
            await login(s, trust=False)
            page = (await s.http.get("/devices")).text
            assert f"/devices/desktop?device={DEVICE}" in page
            assert (await click_connect(s, "/devices")).status_code == 401
            assert not any(x.state != "ended" for x in sessions(s))

    run(scenario())


def test_ticking_the_box_with_a_code_trusts_the_computer(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            await login(s, trust=False)
            form = (await s.http.get(f"/devices/desktop?device={DEVICE}")).text
            assert 'name="trust"' in form and "must allow it" not in form
            data = {"csrf": csrf(form), "device": DEVICE, "trust": "on"}
            assert (await s.http.post("/devices/desktop/open", data={**data, "totp": "1"})).status_code == 401
            assert not s.store.trusted_computers()
            opened = await s.http.post("/devices/desktop/open", data={**data, "totp": later_code(s)})
            assert opened.status_code == 303 and s.http.cookies["cb_trust"] and len(s.store.trusted_computers()) == 1

    run(scenario())


@pytest.mark.parametrize("here", [True, False])
def test_stop_refuses_only_when_pressed_at_the_device(tmp_path, workspace, monkeypatch, here):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, mode="control", unattended=True) as s:
            backend = controlled(s)
            await login(s, trust=True)
            ws, _ = await connect(s, "/devices")
            await frames(ws, 1)
            backend.person = here
            await asyncio.to_thread(s.ui.stop, "stop_button")
            assert await close_reason(ws) == (4000, "stop_button" if here else "disconnected")
            await wait_for(lambda: s.service._session is None)
            assert (s.service._refused_until > time.time()) is here

    run(scenario())


def test_a_locked_unattended_computer_is_not_shown(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, unattended=True) as s:
            s.ui.desktop.update(usable=False, locked=True, reason="the desktop is locked")
            await login(s, trust=True)
            opened = await click_connect(s, "/devices")
            await wait_for(lambda: all(x.state == "ended" for x in sessions(s)))
            assert "the desktop is locked" in (await s.http.get(opened.headers["location"])).text and not s.ui.banners

    run(scenario())


def test_the_device_refuses_a_malformed_list_of_machines():
    async def scenario():
        from test_remote_desktop import FakeUI

        from contextbridge.computer.policy import RemoteDesktopPolicy

        said = []

        async def report(message):
            said.append(message["reason"])

        service = R.RemoteDesktop(RemoteDesktopPolicy("view", unattended=True), FakeUI(), device="d", report=report)
        for i, machines in enumerate(([], "nP70", [1], [""], ["x"] * 51)):
            service.handle({"op": "open", "session": str(i) * 32, "mode": "view", "ticket_sha256": "0" * 64,
                            "machines": machines})
        await asyncio.sleep(0.1)
        assert said == ["the request was malformed"] * 5

    asyncio.run(scenario())
