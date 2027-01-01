"""The owner's remote desktop, milestone R1 (docs/remote-desktop-design.md).

A real gateway hub, agent, local listener and capture process; Tailscale and the screen's own prompt are faked.
"""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
import sys
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx
import pytest
from test_dashboard import csrf, sign_in
from test_oauth import PASSPHRASE, PUBLIC, next_code
from test_remote import DEVICE, connected_agent, events, gateway, wait_for
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidStatus

from contextbridge import doctor
from contextbridge.computer import remote_desktop as R
from contextbridge.computer import tailnet_serve as T
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.browser import validate_url
from contextbridge.computer.consent import ALLOW, DENY, DENY_TODAY, TIMEOUT
from contextbridge.computer.dispatch import ENGINE_TOOLS
from contextbridge.computer.policy import BrowserPolicy, PolicyError, PolicyViolation, RemoteDesktopPolicy, load_policy
from contextbridge.computer.scopes import ALL_SCOPES
from contextbridge.computer.server import build_router
from contextbridge.oauth import totp
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore
from contextbridge.remote import desktop_sessions as G
from contextbridge.remote.protocol import FEATURE_REMOTE_DESKTOP
from helpers import free_port

HOST = "thanatos.tail1234.ts.net:8443"
LOGIN = "ann@example.com"
VIEWER_IP = "100.64.0.9"
USABLE = {"usable": True, "interactive": True, "state": "active", "locked": False, "session_id": 1, "user": r"PC\ann"}


def tailscale(**peer):
    return {
        "BackendState": "Running",
        "Self": {"ID": "nThanatos", "DNSName": "thanatos.tail1234.ts.net.", "UserID": 7, "TailscaleIPs": ["100.64.0.1"]},
        "User": {"7": {"LoginName": LOGIN}, "8": {"LoginName": "eve@example.com"}},
        "Peer": {
            "a": {"ID": "nP70", "DNSName": "p70.tail1234.ts.net.", "UserID": 7, "TailscaleIPs": [VIEWER_IP], "Relay": "nyc",
                  "CurAddr": "192.168.1.5:41641", **peer},
            "b": {"ID": "nEve", "DNSName": "eve.tail1234.ts.net.", "UserID": 8, "TailscaleIPs": ["100.64.0.8"], "CurAddr": "1.2.3.4:1"},
            "w": {"ID": "nWSL", "DNSName": "p70-wsl.tail1234.ts.net.", "UserID": 7, "TailscaleIPs": ["100.64.0.10"]},
            "c": {"ID": "nCI", "DNSName": "ci.tail1234.ts.net.", "UserID": 7, "Tags": ["tag:ci"], "TailscaleIPs": ["100.64.0.7"]},
        },
    }


def serving(port=8796, **changes):
    return {"TCP": {"8443": {"HTTPS": True}},
            "Web": {HOST: {"Handlers": {"/": {"Proxy": f"http://127.0.0.1:{port}"}}}}, **changes}


class FakeUI:
    def __init__(self):
        self.answer, self.desktop, self.prompts, self.banners = ALLOW, dict(USABLE), [], []
        self.stop = self.text = self.hold = None

    def session(self):
        return dict(self.desktop)

    def hotkey_available(self):
        return True

    def ask(self, prompt, timeout, cancelled):
        self.prompts.append(prompt)
        while self.hold and not cancelled():
            time.sleep(0.02)
        return self.answer

    def show_session_bar(self, status, on_stop, *, title):
        self.status, self.stop = status, on_stop
        self.text = lambda: status().headline
        banner = SimpleNamespace(closed=False, title=title, told=[])
        banner.let_through, banner.solid = lambda: banner.told.append("let_through"), lambda: banner.told.append("solid")
        banner.close = lambda: setattr(banner, "closed", True)
        self.banners.append(banner)
        return banner


def pattern(fps=30):
    pytest.importorskip("av")
    return [sys.executable, "-m", "contextbridge.computer.stream_worker", "pattern", str(fps), "4000"]


@asynccontextmanager
async def setup(tmp_path, workspace, monkeypatch, *, command=None, on=True, mode="view", unattended=False):
    """A dashboard on a hub with one connected agent whose remote desktop is on."""
    port, ui, tail = free_port(), FakeUI(), SimpleNamespace(state=tailscale())
    monkeypatch.setattr(R, "supported", lambda: True)
    from contextbridge.computer import consent_windows

    monkeypatch.setattr(consent_windows, "WindowsConsentUI", lambda: ui)
    config = {"remote_desktop": {"mode": mode, "port": port, "unattended": unattended}} if on else {}
    async with gateway(tmp_path) as gw:
        store = OAuthStore(tmp_path / "state" / "oauth.json")
        store.set_owner(PASSPHRASE, totp.new_secret())
        audit = ComputerAuditLog(gw.audit_path, echo=False)
        server = create_remote_server(
            build_router(None, audit=audit, hub=gw.hub), audit=audit, store=store, registry=gw.registry,
            settings=RemoteSettings(public_url=PUBLIC, allow_scopes=tuple(ALL_SCOPES), allow_devices=("*",),
                                    allowed_redirect_hosts=("chatgpt.com",), client_ip_header="CF-Connecting-IP"))
        async with connected_agent(tmp_path, workspace, gw, **config) as running:
            service = running.agent.remote_desktop
            if service is not None:
                service._served = lambda p: T.find_served(tail.state, serving(p), p)
                service._tailnet = lambda: tail.state
                service._command = tuple(command or pattern())
            app = server.http_app()
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url=PUBLIC) as http:
                yield SimpleNamespace(gw=gw, ui=ui, tail=tail, port=port, http=http, store=store, service=service, app=app,
                                      agent=running.agent, agent_audit=running.config.audit_path)


async def signed_in(s) -> str:
    await sign_in(s.http, s.store)
    # The code used to sign in can't open a session too; let the next one count.
    s.store.state["owner"]["totp_last_counter"] -= 2
    with s.store.update() as state:
        state["owner"]["totp_last_counter"] = min(state["owner"]["totp_last_counter"], totp.counter_at() - 2)
    return csrf((await s.http.get("/devices")).text)


async def ask(s, token) -> str:
    opened = await s.http.post("/devices/desktop/open", data={"csrf": token, "device": DEVICE, "totp": next_code(s.store)})
    assert opened.status_code == 303, opened.text
    return opened.headers["location"]


async def link(s, page: str) -> str:
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        text = (await s.http.get(page)).text
        found = re.search(r'content="0;url=([^"]+)"', text)
        if found:
            return found[1]
        assert "did not connect" not in text, text
        await asyncio.sleep(0.05)
    raise AssertionError("never ready")


def viewer(s, *, path="/stream", origin=f"https://{HOST}", login=LOGIN, address=VIEWER_IP, host=HOST, **extra):
    """A connection as Tailscale Serve would pass it on."""
    headers = {"Host": host, "Tailscale-User-Login": login, "X-Forwarded-For": address, **extra}
    return connect(f"ws://{host}{path}", host="127.0.0.1", port=s.port, origin=origin, max_size=None, compression=None,
                   additional_headers={k: v for k, v in headers.items() if v is not None and k != "Host"}, proxy=None)


async def frames(ws, count: int, *, answer=True) -> list[tuple[int, bytes]]:
    got = []
    while len(got) < count:
        raw = await asyncio.wait_for(ws.recv(), 10)
        if isinstance(raw, bytes):
            got.append((raw[0], raw[9:]))
            if answer:
                await ws.send(json.dumps({"type": "shown", "t": int.from_bytes(raw[1:9], "big")}))
    return got


async def start(s, token=None):
    """An open session: (websocket context, ws, welcome)."""
    token = token or await signed_in(s)
    url = await link(s, await ask(s, token))
    ws = await viewer(s)
    await ws.send(json.dumps({"type": "ticket", "secret": url.split("#")[1]}))
    welcome = json.loads(await asyncio.wait_for(ws.recv(), 5))
    assert welcome["type"] == "welcome"
    return ws, welcome, url


async def close_reason(ws) -> tuple[int, str]:
    with pytest.raises(ConnectionClosed) as closed:
        while True:
            await asyncio.wait_for(ws.recv(), 12)
    return closed.value.rcvd.code, closed.value.rcvd.reason


def run(work):
    asyncio.run(asyncio.wait_for(work, 50))


# ------------------------------------------------------------------------------------------------- end to end

def test_the_owner_watches_the_screen_and_disconnects(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            token = await signed_in(s)
            assert "/devices/desktop?device=thanatos" in (await s.http.get("/devices")).text
            ws, welcome, url = await start(s, token)
            assert url.startswith(f"https://{HOST}/#") and welcome["device"] == DEVICE
            got = await frames(ws, 45)
            assert got[0][0] == R.KEY and got[0][1].startswith(b"\0\0\0\1") and {k for k, _ in got[1:]} == {R.DELTA}
            assert "p70" in s.ui.text() and s.ui.banners[0].title == R.BANNER_TITLE
            figures = dict(s.ui.status().figures)
            assert list(figures) == ["Connection", "Latency", "Bitrate", "FPS", "Time left"]
            assert figures["Connection"] == "Direct" and figures["Time left"].endswith(" min")
            prompt = s.ui.prompts[0]
            assert "person" in prompt.heading and "not an AI" in prompt.paragraphs[0]

            await s.http.post("/devices/desktop/close", data={"csrf": token, "session": s.service._session.session_id})
            assert await close_reason(ws) == (4000, "disconnected")
            await wait_for(lambda: s.service._session is None)
            assert s.ui.banners[0].closed
            with pytest.raises(OSError):  # the listener is gone with the session
                await asyncio.open_connection("127.0.0.1", s.port)
            ended = [e for e in events(s.agent_audit) if e["event"] == "remote_desktop_ended"][0]
            assert ended["reason"] == "disconnected" and ended["viewer"] == "p70" and ended["routes"] == ["direct"]
            assert ended["frames_shown"] >= 40
            names = [e["event"] for e in events(s.gw.audit_path)]
            assert {"remote_desktop_opened", "remote_desktop_connected", "remote_desktop_ended"} <= set(names)
            secret = url.split("#")[1]
            for log in (s.gw.audit_path, s.agent_audit):
                assert secret not in log.read_text() and welcome["resume"] not in log.read_text()

    run(scenario())


def test_the_viewer_hears_the_route_latency_and_a_pong(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await ws.send(json.dumps({"type": "ping", "t": 12.5}))
            seen, said = {}, []
            s.tail.state = tailscale(CurAddr="", PeerRelay="")
            until = time.monotonic() + 2.6
            while time.monotonic() < until:
                raw = await asyncio.wait_for(ws.recv(), 5)
                if isinstance(raw, bytes):
                    await ws.send(json.dumps({"type": "shown", "t": int.from_bytes(raw[1:9], "big")}))
                else:
                    said.append(message := json.loads(raw))
                    seen[message["type"]] = message
            assert seen["pong"]["t"] == 12.5
            assert seen["stats"]["route"] == "derp" and seen["stats"]["region"] == "nyc"
            assert 0 < seen["stats"]["latency_ms"] < 2000 and seen["stats"]["encoder"]
            assert s.service._session.routes == ["direct", "derp:nyc"]
            await ws.close()

    run(scenario())


def test_a_dropped_viewer_resumes_from_the_same_computer_only(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, welcome, url = await start(s)
            await frames(ws, 3)
            await ws.close()
            s.tail.state["Peer"]["d"] = {"DNSName": "other.", "UserID": 7, "TailscaleIPs": ["100.64.0.10"], "CurAddr": "x"}
            for address, kind, secret in (("100.64.0.10", "resume", welcome["resume"]), (VIEWER_IP, "resume", "wrong"),
                                          (VIEWER_IP, "ticket", url.split("#")[1])):
                bad = await viewer(s, address=address)
                await bad.send(json.dumps({"type": kind, "secret": secret}))
                assert (await close_reason(bad))[0] == 4001
            again = await viewer(s)
            await again.send(json.dumps({"type": "resume", "secret": welcome["resume"]}))
            fresh = json.loads(await asyncio.wait_for(again.recv(), 5))
            assert fresh["type"] == "welcome" and fresh["resume"] != welcome["resume"]
            assert (await frames(again, 3))[0][0] == R.KEY
            assert len(s.ui.prompts) == 1

    run(scenario())


# ------------------------------------------------------------------------------------------------ who may view

@pytest.mark.parametrize("changes, status", [
    ({"login": None}, 403),  # a tagged machine, Funnel, or not through Serve
    ({"login": "eve@example.com"}, 403),
    ({"host": "127.0.0.1:1"}, 403),
    ({"address": None}, 403),
    ({"Tailscale-Funnel-Request": "?1"}, 403),
    ({"origin": "https://evil.example"}, 403),
    ({"origin": None}, 403),
    ({"path": "/other"}, 404),
])
def test_a_connection_serve_does_not_vouch_for_is_refused(tmp_path, workspace, monkeypatch, changes, status):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, command=[sys.executable, "-c", "pass"]) as s:
            await link(s, await ask(s, await signed_in(s)))
            with pytest.raises(InvalidStatus) as refused:
                await viewer(s, **changes)
            assert refused.value.response.status_code == status
            assert s.service._session.state == "ready"  # the ticket is untouched

    run(scenario())


def test_the_page_carries_its_protections(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, command=[sys.executable, "-c", "pass"]) as s:
            await link(s, await ask(s, await signed_in(s)))
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{s.port}", trust_env=False) as http:
                good = {"Host": HOST, "Tailscale-User-Login": LOGIN, "X-Forwarded-For": VIEWER_IP}
                page = await http.get("/", headers=good)
                assert page.status_code == 200 and "ContextBridge</title>" in page.text  # hidden from capture_screen
                policy = page.headers["content-security-policy"]
                assert f"wss://{HOST}" in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy
                assert page.headers["cache-control"] == "no-store"
                assert (await http.get("/viewer.js", headers=good)).status_code == 200
                assert (await http.get("/", headers={"Host": HOST})).status_code == 403

    run(scenario())


def test_wrong_tickets_and_unknown_machines_open_nothing(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, command=[sys.executable, "-c", "pass"]) as s:
            token = await signed_in(s)
            page = await ask(s, token)
            await link(s, page)
            for _ in range(R.MAX_BAD_TICKETS):
                ws = await viewer(s)
                await ws.send(json.dumps({"type": "ticket", "secret": "guess"}))
                assert (await close_reason(ws))[0] in (4001, 4000)
            await wait_for(lambda: s.service._session is None)
            assert not s.ui.banners
            assert "Too many wrong tickets" in (await s.http.get(page)).text

            # Serve's word alone isn't enough: Tailscale must know the address as this user's machine.
            s.store.state["owner"]["totp_last_counter"] = 0
            with s.store.update() as state:
                state["owner"]["totp_last_counter"] = totp.counter_at() - 2
            url = await link(s, await ask(s, token))
            for_eve = await viewer(s, address="100.64.0.8")
            await for_eve.send(json.dumps({"type": "ticket", "secret": url.split("#")[1]}))
            await close_reason(for_eve)
            await wait_for(lambda: s.service._session is None)
            assert not s.ui.banners

    run(scenario())


def test_a_link_is_handed_out_once_and_only_to_the_sign_in_that_asked(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, command=[sys.executable, "-c", "pass"]) as s:
            page = await ask(s, await signed_in(s))
            await wait_for(lambda: s.service._session is not None and s.service._session.state == "ready")
            await asyncio.sleep(0.2)
            mine = dict(s.http.cookies)
            s.http.cookies.clear()
            assert (await s.http.get(page)).status_code == 303
            s.http.cookies.update(mine)
            assert await link(s, page)
            assert "Each link works once" in (await s.http.get(page)).text

    run(scenario())


def test_opening_needs_a_fresh_code_and_the_csrf_token(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            await sign_in(s.http, s.store)
            token = csrf((await s.http.get("/devices")).text)
            owner = s.store.state["owner"]
            used = totp.code_at(owner["totp_secret"], owner["totp_last_counter"])
            again = await s.http.post("/devices/desktop/open", data={"csrf": token, "device": DEVICE, "totp": used})
            assert again.status_code == 401 and "already used" in again.text
            forged = await s.http.post("/devices/desktop/open", data={"device": DEVICE, "totp": "000000"})
            assert forged.status_code == 303 and forged.headers["location"] == "/devices"
            for _ in range(10):
                last = await s.http.post("/devices/desktop/open", data={"csrf": token, "device": DEVICE, "totp": "000000"})
            assert last.status_code == 429
            assert not s.ui.prompts

    run(scenario())


# --------------------------------------------------------------------------------------- the person at the device

@pytest.mark.parametrize("answer, says", [(DENY, "chose Deny"), (TIMEOUT, "nobody at the device answered")])
def test_no_allow_means_no_session(tmp_path, workspace, monkeypatch, answer, says):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            s.ui.answer = answer
            page = await ask(s, await signed_in(s))
            await wait_for(lambda: s.service._session is None and s.ui.prompts)
            await asyncio.sleep(0.2)
            assert says in (await s.http.get(page)).text
            assert (s.service._refused_until > time.time()) is (answer == DENY)

    run(scenario())


def test_a_locked_computer_shows_no_prompt(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            s.ui.desktop = {**USABLE, "usable": False, "locked": True, "reason": "the session is locked"}
            page = await ask(s, await signed_in(s))
            await wait_for(lambda: s.service._session is None)
            await asyncio.sleep(0.2)
            assert "the session is locked" in (await s.http.get(page)).text and not s.ui.prompts

    run(scenario())


def test_stop_ends_video_within_a_second_and_starts_a_cooldown(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            token = await signed_in(s)
            ws, _, _ = await start(s, token)
            await frames(ws, 5)
            began = time.monotonic()
            await asyncio.to_thread(s.ui.stop, "stop_button")  # as the banner's own thread does
            assert await close_reason(ws) == (4000, "stop_button")
            assert time.monotonic() - began < 1.5
            await wait_for(lambda: s.service._session is None)
            with s.store.update() as state:
                state["owner"]["totp_last_counter"] = totp.counter_at() - 2
            page = await ask(s, token)
            await asyncio.sleep(0.4)
            assert "try again in 5 minutes" in (await s.http.get(page)).text and len(s.ui.prompts) == 1

    run(scenario())


@pytest.mark.parametrize("change, reason", [({"locked": True}, "locked"), ({"user": r"PC\bob"}, "session_changed")])
def test_locking_or_changing_user_ends_the_session(tmp_path, workspace, monkeypatch, change, reason):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await frames(ws, 2)
            s.ui.desktop.update(change)
            assert await close_reason(ws) == (4000, reason)

    run(scenario())


# -------------------------------------------------------------------------------------------------- what ends it

def test_signing_out_ends_it(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            token = await signed_in(s)
            ws, _, _ = await start(s, token)
            await s.http.post("/devices/logout", data={"csrf": token})
            assert await close_reason(ws) == (4000, "signed_out")

    run(scenario())


def test_a_lost_gateway_ends_it_when_the_lease_runs_out(tmp_path, workspace, monkeypatch):
    monkeypatch.setattr(R, "LEASE_SECONDS", 2.0)
    monkeypatch.setattr(G, "RENEW_SECONDS", 0.5)

    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await frames(ws, 90)  # about 3 s: renewed past one lease
            await s.gw.hub.close()
            began = time.monotonic()
            answering = asyncio.create_task(frames(ws, 10_000))
            with pytest.raises(ConnectionClosed) as closed:
                await answering
            assert closed.value.rcvd.reason == "gateway_lost" and time.monotonic() - began < 4

    run(scenario())


def test_a_stalled_viewer_holds_few_frames_and_catches_up(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await frames(ws, 10)
            await asyncio.sleep(2)  # nothing acknowledged
            flow = s.service._flow
            assert len(flow.sent) + flow.granted <= R.MAX_WINDOW and s.service._outgoing.qsize() < 20
            held = len(flow.sent)
            assert flow.kbit < 8000
            old = time.perf_counter_ns() // 1000
            for _ in range(held + 2):  # answer what was held, then the picture is current again
                raw = await asyncio.wait_for(ws.recv(), 5)
                while isinstance(raw, str):
                    raw = await asyncio.wait_for(ws.recv(), 5)
                stamp = int.from_bytes(raw[1:9], "big")
                await ws.send(json.dumps({"type": "shown", "t": stamp}))
            assert stamp > old - 500_000

    run(scenario())


def test_killing_the_worker_ends_it_and_the_agent_stays(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await frames(ws, 2)
            s.service._worker._tree.proc.kill()
            assert await close_reason(ws) == (4000, "capture_stopped")
            assert s.gw.hub.connection(DEVICE) is not None

    run(scenario())


def test_the_worker_ends_when_the_agent_is_gone():
    worker = subprocess.Popen(pattern(), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        worker.stdin.write(b"r 3\n")
        worker.stdin.flush()
        assert worker.stdout.read(R.HEADER.size)
        worker.stdin.close()
        worker.stdout.close()
        worker.wait(10)
    finally:
        worker.kill()


def test_what_a_viewer_sends_never_becomes_input(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            ws, _, _ = await start(s)
            await wait_for(lambda: s.service._worker is not None)
            told = []
            s.service._worker.tell = told.append
            for message in ({"type": "key", "code": "KeyA"}, {"type": "click", "x": 1, "y": 1}, {"type": "shown", "t": "1"},
                            {"type": "shown", "t": 1}, {"type": "rtt", "t": -5}, [], "x"):
                await ws.send(json.dumps(message))
            await ws.send("not json")
            await asyncio.sleep(0.3)
            assert all(re.fullmatch(r"[fb] \d+", t) for t in told)
            await frames(ws, 1)

    run(scenario())


# ------------------------------------------------------------------------------------------------ off, and no tools

def test_a_device_with_it_off_is_never_asked(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch, on=False) as s:
            assert s.service is None and FEATURE_REMOTE_DESKTOP not in s.gw.hub.connection(DEVICE).features
            token = await signed_in(s)
            assert "/devices/desktop" not in (await s.http.get("/devices")).text
            refused = await s.http.post("/devices/desktop/open", data={"csrf": token, "device": DEVICE, "totp": "1"})
            assert refused.status_code == 404
            # A gateway that sends it anyway breaks the protocol and is dropped; nothing opens.
            await s.gw.hub.connection(DEVICE).send({"type": "remote_desktop", "op": "open", "session": "a" * 32})
            await wait_for(lambda: any(e["event"] == "gateway_disconnected" for e in events(s.agent_audit)))

    run(scenario())


def test_the_device_refuses_control_reuse_and_malformed_requests():
    async def scenario():
        said = []

        async def report(message):
            said.append(message)

        service = R.RemoteDesktop(RemoteDesktopPolicy("view"), FakeUI(), device="d", report=report,
                                  served=lambda port: (_ for _ in ()).throw(T.TailscaleUnavailable("no serve")))
        good = {"op": "open", "session": "a" * 32, "mode": "view", "ticket_sha256": "0" * 64}
        for change in ({"mode": "control"}, {"ticket_sha256": "xyz"}, {}, {}):
            session = good["session"] if not change else str(len(said)) * 32
            service.handle({**good, "session": session, **change})
            await asyncio.sleep(0.2)
        service.handle({"op": "open", "session": 5})
        await asyncio.sleep(0.05)
        assert [m["reason"] for m in said] == ["this device allows viewing only (remote_desktop.mode)",
                                               "the request was malformed", "no serve", "this session was already used"]

    asyncio.run(scenario())


def test_no_tool_or_scope_mentions_it():
    assert not [n for n in ENGINE_TOOLS if "remote_desktop" in n]
    assert not [n for n in ALL_SCOPES if "remote" in n]


def test_the_managed_browser_refuses_the_dashboard_and_viewer_addresses(tmp_path, workspace, monkeypatch):
    policy = BrowserPolicy(enabled=True, allowed_sites=("*.ts.net", "thanatos.tail1234.ts.net"), allow_private_networks=True)
    with pytest.raises(PolicyViolation, match="remote desktop"):
        validate_url(policy, f"https://{HOST}/", resolve_dns=False)

    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            assert s.gw.hub.dashboard_host and s.gw.hub.dashboard_host in PUBLIC
            told = []
            s.agent.engine.browser = SimpleNamespace(refuse_host=told.append, shutdown=lambda: None,
                                                     on_gateway_disconnected=lambda: 0)
            s.agent._refuse_dashboard(s.gw.hub.dashboard_host)
            assert told == [s.gw.hub.dashboard_host]

    run(scenario())


def test_policy_defaults_to_off_and_checks_its_settings(workspace):
    base = {"filesystem": {"roots": [str(workspace)]}}
    assert load_policy(base).remote_desktop.mode == "off"
    assert load_policy({**base, "remote_desktop": {"mode": False}}).remote_desktop.mode == "off"
    found = load_policy({**base, "remote_desktop": {"mode": "view", "max_fps": 60}})
    assert found.remote_desktop.max_fps == 60 and found.summary()["remote_desktop"] == "view"
    assert load_policy({**base, "remote_desktop": {"mode": "control"}}).summary()["remote_desktop"] == "control"
    for bad in ({"mode": "on"}, {"port": 80}, {"max_minutes": 481}, {"max_fps": True}, {"unattended": 1}, {"unattended": "yes"}):
        with pytest.raises(PolicyError, match="remote_desktop"):
            load_policy({**base, "remote_desktop": bad})


# -------------------------------------------------------------------------------------------------- Tailscale

def test_serve_must_be_private_https_and_ours():
    assert T.find_served(tailscale(), serving(), 8796) == T.Served(HOST, LOGIN)
    for config, why in (
        ({}, "tailscale serve --bg --https=8443 http://127.0.0.1:8796"),
        (serving(9999), "not set up"),
        (serving(AllowFunnel={HOST: True}), "Funnel"),
        (serving(TCP={"8443": {"HTTP": True}}), "without HTTPS"),
    ):
        with pytest.raises(T.TailscaleUnavailable, match=re.escape(why)):
            T.find_served(tailscale(), config, 8796)
    stopped, tagged = tailscale(), tailscale()
    stopped["BackendState"], tagged["Self"]["Tags"] = "Stopped", ["tag:x"]
    for state in (stopped, tagged, {}):
        with pytest.raises(T.TailscaleUnavailable):
            T.find_served(state, serving(), 8796)


def test_routes_and_viewers():
    assert T.find_viewer(tailscale(), VIEWER_IP) == T.Viewer("p70", "direct", machine="nP70")
    assert T.find_viewer(tailscale(CurAddr="", PeerRelay="100.64.0.3:1"), VIEWER_IP).route == "peer_relay"
    assert T.find_viewer(tailscale(CurAddr=""), VIEWER_IP) == T.Viewer("p70", "derp", "nyc", "nP70")
    for address in ("100.64.0.8", "100.64.0.7", "100.64.0.99", ""):  # another user, a tagged machine, nobody
        assert T.find_viewer(tailscale(), address) is None


def test_the_gateway_sends_the_ticket_only_to_a_tailscale_address():
    good = f"https://{HOST}/"
    assert G._VIEWER_URL.fullmatch(good)
    for bad in ("http://a.b.ts.net/", "https://evil.example/", "https://a.b.ts.net.evil.example/", "https://x@a.b.ts.net/",
                good + "#x", good + "?u=https://evil", "https://a.b.ts.net:8443"):
        assert not G._VIEWER_URL.fullmatch(bad)
    assert G._facts({"viewer": "p\n70", "routes": ["direct", "<b>", 3], "sent_bytes": -1, "frames_shown": 4, "x": 1}) == {
        "viewer": "p70", "routes": ["direct"], "frames_shown": 4}


def test_doctor_says_what_is_missing():
    on = RemoteDesktopPolicy("view")
    state = dict(status=tailscale, serve=serving)
    assert doctor.remote_desktop_findings(RemoteDesktopPolicy())[0].status == doctor.INFO
    assert doctor.remote_desktop_findings(on, supported=False, **state)[0].status == doctor.FAIL
    assert doctor.remote_desktop_findings(on, supported=True, **state)[0].status == doctor.OK
    missing = doctor.remote_desktop_findings(on, supported=True, status=tailscale, serve=dict)[0]
    assert missing.status == doctor.FAIL and "tailscale serve" in missing.summary


# ------------------------------------------------------------------------------------------------- flow control

def test_the_bar_shows_what_the_viewer_shows():
    now = [1000.0]
    service = R.RemoteDesktop(RemoteDesktopPolicy("control"), FakeUI(), device="d", report=None, clock=lambda: now[0])
    session = R.Session("a" * 32, b"", 240, 0, True)
    session.deadline, session.viewer = 1000 + 90 * 60, T.Viewer("p70", "derp", "nyc")
    assert service._bar_status(session) == R.SessionStatus("p70 is controlling this computer", (
        ("Connection", "DERP"), ("Latency", "\u2013"), ("Bitrate", "\u2013"), ("FPS", "\u2013"), ("Time left", "90 min")))
    session.measured += [(998.0, 1_000_000, 10), (1000.0, 3_000_000, 68)]
    service._flow.ages.append((999.9, 0.0134))
    assert dict(service._bar_status(session).figures) == {
        "Connection": "DERP", "Latency": "13 ms", "Bitrate": "8.0 Mbit/s", "FPS": "29", "Time left": "90 min"}
    session.control, session.viewer = False, None
    status = service._bar_status(session)
    assert status.headline == "The owner is watching this screen" and status.figures[0][1] == "Finding a route"


def test_the_window_and_bitrate_follow_the_viewer():
    flow = R.Flow(30, 12_000)
    assert flow.restart() == R.MIN_WINDOW and flow.grant() == 0
    now = 100.0
    for _ in range(5):  # keeping up: the bitrate climbs to the limit
        for i in range(30):
            flow.sent[int((now + i / 30) * 1e6)] = now
            assert flow.shown(int((now + i / 30) * 1e6), now + i / 30 + 0.02)
        now += 1
        flow.adjust(now)
    assert flow.kbit > 8000 and flow.latency_ms(now) == pytest.approx(20, abs=2)
    flow.rtt = 0.2
    flow.adjust(now)
    assert flow.window == 8  # enough frames under way for a 200 ms round trip
    before = flow.kbit
    for i in range(10):
        flow.sent[i] = now
    flow.ages.clear()
    flow.adjust(now + 1)
    assert flow.kbit == round(before * 1.08 * 0.5) or flow.kbit <= before  # nothing came back: slow down
    assert not flow.shown(123456, now)


def test_deny_today_lasts_until_midnight(tmp_path, workspace, monkeypatch):
    async def scenario():
        async with setup(tmp_path, workspace, monkeypatch) as s:
            s.ui.answer = DENY_TODAY
            await ask(s, await signed_in(s))
            await wait_for(lambda: s.service._session is None and s.ui.prompts)
            assert 0 < s.service._refused_until - time.time() <= 86400 + 3600

    run(scenario())


def test_a_refusal_outlives_a_restart_of_the_agent(tmp_path):
    def service():
        return R.RemoteDesktop(RemoteDesktopPolicy("view"), FakeUI(), device="d", report=None, state=tmp_path)

    assert service()._refused_until == 0
    service()._refuse_until(time.time() + 300)
    assert 290 < service()._refused_until - time.time() <= 300
    saved = tmp_path / "remote-desktop-refused.json"
    for damaged in ("", "{}", '{"until": 9e12}', '{"until": NaN}'):
        saved.write_text(damaged)
        assert 0 < service()._refused_until - time.time() <= R.COOLDOWN_SECONDS


def test_capture_goes_on_while_a_frame_is_encoded_and_only_the_newest_is_kept(monkeypatch):
    from contextbridge.computer import stream_worker as W

    def pictures(source, fps, *_):
        for number in range(8):
            time.sleep(0.02)
            yield number
        raise OSError("the screen is gone")

    monkeypatch.setattr(W, "frames", pictures)
    capture = W.Capture("pattern", 30)
    assert capture.take()[0] == 0
    time.sleep(0.07)  # a slow encode
    later, taken = capture.take()
    assert later >= 2 and time.perf_counter_ns() // 1000 - taken < 40_000
    with pytest.raises(OSError, match="gone"):
        while True:
            capture.take()
    capture.close()
    assert not capture._thread.is_alive()


def test_the_encoded_bitrate_follows_a_change_both_ways_without_a_keyframe(monkeypatch):
    pytest.importorskip("av")
    from contextbridge.computer import stream_worker as W

    monkeypatch.setattr(W, "ENCODERS", tuple(e for e in W.ENCODERS if e[0] == "libx264"))
    monkeypatch.setattr(W, "time", SimpleNamespace(monotonic=time.monotonic, sleep=lambda seconds: None))  # unpaced
    source = W.frames("pattern", 30)
    pictures = [next(source) for _ in range(60)]
    source.close()
    encoder = W.Encoder(pictures[0].width, pictures[0].height, 30, 4000)
    keys = 0
    for kbit in (4000, 12_000, 2000, 8000, 1500):
        sizes = []
        for picture in pictures:
            for is_key, data in encoder.encode(picture, key=False, kbit=kbit):
                sizes.append(len(data))
                keys += is_key
        assert len(sizes) == 60  # zero latency: every picture comes straight out
        measured = sum(sizes[30:]) * 8 / 1000  # the second second, once the change has settled
        assert measured == pytest.approx(kbit, rel=0.25), f"asked for {kbit} kbit/s, got {measured:.0f}"
    assert keys == 1  # only the first frame: Flow.adjust changes the bitrate every second, and keyframes are large


def test_each_agent_on_a_computer_remembers_its_own_refusals(tmp_path, workspace, monkeypatch):
    from contextbridge.remote import agent as A

    monkeypatch.setattr(R, "supported", lambda: True)
    for name, state in (("own", tmp_path / "own-state"), ("shared", None)):
        fake = SimpleNamespace(audit=None, _send=None, _ai_is_asking=lambda: False, config=SimpleNamespace(
            name=name, state_dir=state, policy=SimpleNamespace(remote_desktop=RemoteDesktopPolicy("view"))))
        A.Agent._attach_remote_desktop(fake)
        folder = fake.remote_desktop._refusal.parent
        assert (folder == state) is (state is not None)


@pytest.mark.parametrize("fps", [30, 10, 2])  # pictures really delivered; the encoder is always opened for 30
def test_small_bitrate_changes_wait_where_each_costs_a_keyframe(monkeypatch, fps):
    pytest.importorskip("av")
    from contextbridge.computer import stream_worker as W

    now = [100.0]
    monkeypatch.setattr(W, "time", SimpleNamespace(monotonic=lambda: now[0]))

    class Picture(SimpleNamespace):
        def reformat(self, **_):
            return self

    def in_force(name, *asked):
        """The bitrate in force at the end of each second, for a (kbit, keyframe asked for) or kbit per second."""
        encoder = W.Encoder(1920, 1080, 30, 8000)
        encoder.name = name
        encoder._context = SimpleNamespace(width=1920, height=1080, time_base=None, bit_rate=8_000_000,
                                           encode=lambda picture: [])
        rates = []
        for second in asked:
            kbit, key = second if isinstance(second, tuple) else (second, False)
            for _ in range(fps):
                encoder.encode(Picture(), key=key, kbit=kbit)
                now[0] += 1 / fps
            rates.append(encoder._context.bit_rate // 1000)
        return rates

    climb = 8640, 9331, 10_078, 10_884  # as Flow.adjust asks
    assert in_force("h264_nvenc", *climb) == [8000, 8000, 10_078, 10_078]  # one change, not four
    assert in_force("libx264", *climb) == list(climb)  # free there, so at once
    assert in_force("h264_nvenc", 5600) == [5600]  # a slow route is answered at once
    assert in_force("h264_nvenc", 8640, 8640, 8640, 8640) == [8000, 8000, 8640, 8640]  # 2 seconds, however few pictures
    assert in_force("h264_nvenc", *(9600, 8000) * 5) == [8000] * 10  # going to and fro never settles
    assert in_force("h264_nvenc", 8640, (8640, True)) == [8000, 8640]  # nothing extra with a keyframe
