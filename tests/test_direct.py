"""Direct device-to-device transfers (computer/direct.py; design: docs/p2p-transfers.md)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import ssl
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contextbridge.computer import copyjobs, direct
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.copyjobs import Caller, CopyJobs
from contextbridge.computer.direct import (
    DirectRefused,
    DirectService,
    parse_networks,
    transport_for,
)
from contextbridge.computer.dispatch import DIRECT_TOOLS, Engine
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy

CHUNK = 64 * 1024
LOOPBACK = ["127.0.0.1"]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Key:
    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()

    @property
    def public(self) -> str:
        raw = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._key.sign(payload)).decode()


def make_device(tmp_path: Path, name: str, *, enabled=True, networks=("127.0.0.0/8",), addresses=LOOPBACK, key=None):
    root = tmp_path / name
    (root / "work").mkdir(parents=True, exist_ok=True)
    policy = load_policy({
        "filesystem": {"roots": [str(root)], "writable_roots": [str(root / "work")],
                       "max_read_bytes": CHUNK, "max_write_bytes": CHUNK},
        "direct_transfers": {"enabled": enabled, "networks": list(networks)} if enabled else {},
    })
    engine = Engine(policy, transfer_dir=tmp_path / f"state-{name}")
    key = key or Key()
    if enabled:
        engine.direct = DirectService(engine, device_id=f"dev-{name}", sign=key.sign, addresses=lambda: list(addresses))
    return root, engine, key


@pytest.fixture
def pair(tmp_path):
    a = make_device(tmp_path, "a")
    b = make_device(tmp_path, "b")
    yield a, b
    for _, engine, _ in (a, b):
        engine.shutdown()


def ticket_for(a, b, path: str, data_path: Path, transfer_id: str, **override) -> dict:
    st = data_path.stat()
    ticket = {
        "ticket_id": os.urandom(16).hex(), "operation": "copy_file", "expires_at": time.time() + 55,
        "source": {"device_id": "dev-a", "public_key": a[2].public, "path": path, "size": st.st_size,
                   "modified_ns": st.st_mtime_ns, "sha256": sha(data_path.read_bytes())},
        "receiver": {"device_id": "dev-b", "public_key": b[2].public, "transfer_id": transfer_id,
                     "owner": direct.owner_digest(None)},
    }
    for key, value in override.items():
        ticket[key] = value
    return ticket


def begin(b, size: int, digest: str, path="work/out.bin") -> str:
    return b[1].execute("upload_begin", {"path": path, "size": size, "sha256": digest})["transfer_id"]


def wait_for(fn, *, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("timed out")


def run_direct(a, b, ticket, *, before_send=None):
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    listening = b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})
    if before_send is not None:
        before_send()
    a[1].execute("direct_send", {"ticket_id": ticket["ticket_id"], "endpoints": listening["endpoints"],
                                 "receiver_certificate": listening["certificate"]})
    return listening


def finished(engine, tid):
    state = engine.execute("direct_status", {"ticket_id": tid})["state"]
    return state if state in ("done", "failed", "aborted") else None


# ------------------------------------------------------------------ networks and configuration


def test_only_private_networks_can_be_configured():
    assert parse_networks(["192.168.1.0/24", "10.0.0.0/8", "fd00::/8"], tailscale=False)
    for public in (["8.8.8.0/24"], ["0.0.0.0/0"], ["2606:4700::/32"], ["::/0"]):
        with pytest.raises(PolicyViolation):
            parse_networks(public, tailscale=False)
    with pytest.raises(PolicyViolation, match="tailscale: true"):
        parse_networks(["100.64.0.0/10"], tailscale=False)
    assert parse_networks(["100.100.0.0/16"], tailscale=True)


def test_addresses_are_used_only_inside_private_allowed_networks():
    nets = parse_networks(["192.168.1.0/24"], tailscale=False)
    assert transport_for("192.168.1.20", nets, tailscale=False) == "direct_lan"
    assert transport_for("192.168.2.20", nets, tailscale=False) is None  # private, but not listed
    assert transport_for("8.8.8.8", nets, tailscale=False) is None  # public: never
    assert transport_for("0.0.0.0", nets, tailscale=False) is None and transport_for("::", nets, tailscale=False) is None
    assert transport_for("100.101.102.103", nets, tailscale=False) is None
    assert transport_for("100.101.102.103", nets, tailscale=True) == "direct_tailscale"


def test_direct_transfers_are_off_by_default_and_need_a_network(tmp_path):
    root, engine, _ = make_device(tmp_path, "off", enabled=False)
    assert not DIRECT_TOOLS & engine.tools
    with pytest.raises(PolicyError, match="needs at least one private network"):
        load_policy({"filesystem": {"roots": [str(root)]}, "direct_transfers": {"enabled": True}})
    with pytest.raises(PolicyError, match="not a private network"):
        load_policy({"filesystem": {"roots": [str(root)]}, "direct_transfers": {"enabled": True, "networks": ["1.2.3.0/24"]}})
    on = load_policy({"filesystem": {"roots": [str(root)], "writable_roots": [str(root / "work")]},
                      "direct_transfers": {"enabled": True, "networks": ["192.168.0.0/16"]}})
    assert DIRECT_TOOLS <= Engine(on, transfer_dir=tmp_path / "s").tools


# ------------------------------------------------------------------ a direct transfer


def test_a_file_moves_directly_encrypted_and_verified(pair):
    a, b = pair
    data = os.urandom(CHUNK * 5 + 11)
    (a[0] / "work" / "big.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    ticket = ticket_for(a, b, "work/big.bin", a[0] / "work" / "big.bin", tid)
    listening = run_direct(a, b, ticket)
    assert listening["endpoints"] == [{"address": "127.0.0.1", "port": listening["endpoints"][0]["port"]}]
    assert wait_for(lambda: finished(a[1], ticket["ticket_id"])) == "done"
    status = a[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})
    assert status["transport"] == "direct_lan" and status["bytes"] == len(data)
    assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == len(data)
    assert not (b[0] / "work" / "out.bin").exists()  # nothing is placed until the gateway commits
    b[1].execute("upload_commit", {"transfer_id": tid})
    assert (b[0] / "work" / "out.bin").read_bytes() == data


def test_a_direct_transfer_resumes_from_what_the_receiver_has(pair):
    a, b = pair
    data = os.urandom(CHUNK * 3)
    (a[0] / "work" / "r.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    b[1].execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": base64.b64encode(data[:CHUNK]).decode()})
    ticket = ticket_for(a, b, "work/r.bin", a[0] / "work" / "r.bin", tid)
    run_direct(a, b, ticket)
    assert wait_for(lambda: finished(a[1], ticket["ticket_id"])) == "done"
    assert a[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})["bytes"] == 2 * CHUNK  # not the first chunk
    b[1].execute("upload_commit", {"transfer_id": tid})
    assert (b[0] / "work" / "out.bin").read_bytes() == data


# ------------------------------------------------------------------ tickets


def test_tickets_are_checked_and_single_use(pair):
    a, b = pair
    data = b"ticket"
    (a[0] / "work" / "t.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    src = a[0] / "work" / "t.bin"
    with pytest.raises(DirectRefused, match="expired"):
        a[1].execute("direct_prepare", {"ticket": ticket_for(a, b, "work/t.bin", src, tid, expires_at=time.time() - 1)})
    with pytest.raises(DirectRefused, match="too long"):
        a[1].execute("direct_prepare", {"ticket": ticket_for(a, b, "work/t.bin", src, tid, expires_at=time.time() + 3600)})
    with pytest.raises(DirectRefused, match="another device"):
        b[1].execute("direct_prepare", {"ticket": ticket_for(a, b, "work/t.bin", src, tid)})  # b is not the source
    ticket = ticket_for(a, b, "work/t.bin", src, tid)
    a[1].execute("direct_prepare", {"ticket": ticket})
    with pytest.raises(DirectRefused, match="already used"):
        a[1].execute("direct_prepare", {"ticket": ticket})
    with pytest.raises(DirectRefused, match="malformed"):
        a[1].execute("direct_prepare", {"ticket": {**ticket, "ticket_id": "../../x"}})


def test_a_changed_source_file_or_foreign_upload_is_refused(pair):
    a, b = pair
    (a[0] / "work" / "c.bin").write_bytes(b"v1")
    tid = begin(b, 2, sha(b"v1"))
    ticket = ticket_for(a, b, "work/c.bin", a[0] / "work" / "c.bin", tid)
    (a[0] / "work" / "c.bin").write_bytes(b"v2!")
    with pytest.raises(DirectRefused, match="changed"):
        a[1].execute("direct_prepare", {"ticket": ticket})
    other = ticket_for(a, b, "work/c.bin", a[0] / "work" / "c.bin", "f" * 32)
    with pytest.raises(Exception, match="No upload|not owned"):
        b[1].execute("direct_listen", {"ticket": other, "source_certificate": direct.ephemeral_certificate("x")[0]})


def test_the_source_path_must_still_be_allowed(pair):
    a, b = pair
    (a[0] / ".env").write_text("SECRET=1", encoding="utf-8")
    tid = begin(b, 8, sha(b"SECRET=1"))
    ticket = ticket_for(a, b, ".env", a[0] / ".env", tid)
    with pytest.raises(PolicyViolation):
        a[1].execute("direct_prepare", {"ticket": ticket})


# ------------------------------------------------------------------ authentication


def test_an_impostor_source_is_refused_and_nothing_is_written(pair, tmp_path):
    a, b = pair
    data = os.urandom(5000)
    (a[0] / "work" / "i.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    ticket = ticket_for(a, b, "work/i.bin", a[0] / "work" / "i.bin", tid)
    ticket["source"]["public_key"] = Key().public  # the gateway names another key than a signs with
    run_direct(a, b, ticket)
    assert wait_for(lambda: finished(a[1], ticket["ticket_id"])) == "failed"
    receiver = b[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})
    assert receiver["state"] == "failed" and "not the source device" in receiver["error"]
    assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == 0


def test_an_impostor_receiver_gets_no_data(pair):
    a, b = pair
    data = os.urandom(5000)
    (a[0] / "work" / "j.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    ticket = ticket_for(a, b, "work/j.bin", a[0] / "work" / "j.bin", tid)
    ticket["receiver"]["public_key"] = Key().public
    run_direct(a, b, ticket)
    assert wait_for(lambda: finished(a[1], ticket["ticket_id"])) == "failed"
    status = a[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})
    assert "not the receiving device" in status["error"] and status["bytes"] == 0
    assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == 0


def test_a_connection_without_the_pinned_certificate_is_refused(pair):
    a, b = pair
    data = b"pinned"
    (a[0] / "work" / "p.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    ticket = ticket_for(a, b, "work/p.bin", a[0] / "work" / "p.bin", tid)
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    listening = b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})
    endpoint = listening["endpoints"][0]

    async def intruder() -> str:
        own = direct.ephemeral_certificate("intruder")
        ctx = direct._tls_context(server=False, own=own, peer_pem=listening["certificate"])
        try:
            reader, writer = await asyncio.open_connection(endpoint["address"], endpoint["port"], ssl=ctx, server_hostname=None)
            writer.write(json.dumps({"t": "hello", "role": "source", "ticket_id": ticket["ticket_id"], "signature": "x"}).encode() + b"\n")
            await writer.drain()
            return (await asyncio.wait_for(reader.read(100), 5)).decode() or "closed"
        except (ssl.SSLError, ConnectionError, OSError) as exc:
            return type(exc).__name__

    outcome = asyncio.run(intruder())
    assert "hello" not in outcome  # never got the receiver's greeting
    assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == 0
    # The real source can still connect afterwards: a failed TLS handshake is not the one connection.
    a[1].execute("direct_send", {"ticket_id": ticket["ticket_id"], "endpoints": listening["endpoints"],
                                 "receiver_certificate": listening["certificate"]})
    assert wait_for(lambda: finished(a[1], ticket["ticket_id"])) == "done"


def test_endpoints_outside_the_source_networks_are_not_used(pair):
    a, b = pair
    (a[0] / "work" / "e.bin").write_bytes(b"e")
    tid = begin(b, 1, sha(b"e"))
    ticket = ticket_for(a, b, "work/e.bin", a[0] / "work" / "e.bin", tid)
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    sent = a[1].execute("direct_send", {"ticket_id": ticket["ticket_id"], "endpoints": [{"address": "8.8.8.8", "port": 443}],
                                        "receiver_certificate": prepared["certificate"]})
    assert sent["started"] is False and "allowed networks" in sent["reason"]
    status = a[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})
    assert status["state"] == "failed" and status["failure"] == "connectivity"  # the gateway may use the relay


# ------------------------------------------------------------------ stopping


def test_abort_stops_all_writes_on_the_receiver(tmp_path):
    a = make_device(tmp_path, "a")
    b = make_device(tmp_path, "b")
    try:
        data = os.urandom(CHUNK * 40)
        (a[0] / "work" / "slow.bin").write_bytes(data)
        tid = begin(b, len(data), sha(data))
        ticket = ticket_for(a, b, "work/slow.bin", a[0] / "work" / "slow.bin", tid)
        original = b[1].uploads.chunk

        def slow_chunk(*args, **kwargs):
            time.sleep(0.02)
            return original(*args, **kwargs)

        b[1].uploads.chunk = slow_chunk
        run_direct(a, b, ticket)
        wait_for(lambda: b[1].execute("upload_status", {"transfer_id": tid})["received"] >= 2 * CHUNK)
        b[1].execute("direct_abort", {"ticket_id": ticket["ticket_id"]})
        a[1].execute("direct_abort", {"ticket_id": ticket["ticket_id"]})
        after = b[1].execute("upload_status", {"transfer_id": tid})["received"]
        time.sleep(0.3)
        assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == after < len(data)
        assert b[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})["state"] == "aborted"
    finally:
        a[1].shutdown()
        b[1].shutdown()


def test_an_unused_listener_closes_by_itself(pair, monkeypatch):
    monkeypatch.setattr(direct, "LISTEN_SECONDS", 0.2)
    a, b = pair
    (a[0] / "work" / "u.bin").write_bytes(b"u")
    tid = begin(b, 1, sha(b"u"))
    ticket = ticket_for(a, b, "work/u.bin", a[0] / "work" / "u.bin", tid)
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    listening = b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})
    assert wait_for(lambda: finished(b[1], ticket["ticket_id"])) == "failed"
    port = listening["endpoints"][0]["port"]

    async def connect() -> bool:
        try:
            _, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 1)
            writer.close()
            return True
        except (OSError, TimeoutError):
            return False

    assert asyncio.run(connect()) is False


def test_a_device_without_an_allowed_address_does_not_listen(tmp_path):
    a = make_device(tmp_path, "a")
    b = make_device(tmp_path, "b", addresses=["8.8.8.8", "0.0.0.0"])
    try:
        (a[0] / "work" / "n.bin").write_bytes(b"n")
        tid = begin(b, 1, sha(b"n"))
        ticket = ticket_for(a, b, "work/n.bin", a[0] / "work" / "n.bin", tid)
        prepared = a[1].execute("direct_prepare", {"ticket": ticket})
        listening = b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})
        assert listening["endpoints"] == [] and "no address" in listening["reason"]
        assert not b[1].direct.holds(tid)
    finally:
        a[1].shutdown()
        b[1].shutdown()


# ------------------------------------------------------------------ copy jobs choose and fall back


class DirectDevices:
    """A router with two enrolled devices, ``a`` and ``b``, each with a direct-transfer service."""

    def __init__(self, tmp_path: Path, *, b_enabled=True, b_addresses=LOOPBACK) -> None:
        self.devices = {
            "a": make_device(tmp_path, "a"),
            "b": make_device(tmp_path, "b", enabled=b_enabled, addresses=b_addresses),
        }
        self.calls: list[tuple[str, str]] = []
        self.callers: list[tuple[str, str, str | None]] = []  # device, tool, client the call ran as
        self.registry_keys: dict[str, str] = {}  # override the key the "registry" reports for a device
        self.unreachable: set[str] = set()

    def engine(self, name):
        return self.devices[name][1]

    def device_identity(self, device, account="admin"):
        if device not in self.devices:
            return None
        return f"dev-{device}", self.registry_keys.get(device, self.devices[device][2].public)

    def offers(self, device, tool, account="admin"):
        return tool in self.engine(device).tools

    def device_allows(self, device, scope):
        return True

    def check(self, device, tool, needs, account="admin"):
        from contextbridge.computer.server import AuthorizationError

        if tool not in self.engine(device).tools:
            raise AuthorizationError(f"Tool '{tool}' is not enabled on device '{device}'.")

    async def call(self, device, tool, args):
        from contextbridge.computer.audit import current_call
        from contextbridge.remote.hub import DeviceUnavailable

        call = current_call()
        self.calls.append((device, tool))
        self.callers.append((device, tool, call.client if call is not None else None))
        if device in self.unreachable:
            raise DeviceUnavailable(f"Device '{device}' is offline.")
        return await asyncio.to_thread(self.engine(device).execute, tool, args)

    def close(self):
        for name in self.devices:
            self.engine(name).shutdown()


@pytest.fixture
def jobs_for(tmp_path, monkeypatch):
    monkeypatch.setattr(copyjobs, "DIRECT_POLL_SECONDS", 0.02)
    made = []

    def _make(**kw):
        router = DirectDevices(tmp_path, **kw)
        made.append(router)
        return router, CopyJobs(router, ComputerAuditLog(tmp_path / "audit.jsonl", echo=False))

    yield _make
    for router in made:
        router.close()


def copy(jobs, caller=None, source=None, **kw):
    caller = caller or Caller("assistant", lambda d, s: True, "test")

    async def go():
        async def src():
            return caller

        job = jobs.start(caller, source or src, source_device="a", source_path=kw.pop("source_path", "work/f.bin"),
                         destination_device="b", destination_path=kw.pop("destination_path", "work/f.bin"), **kw)
        return await jobs.wait(job, 60)

    return asyncio.run(go())


def test_a_copy_between_enrolled_devices_goes_direct_and_commits_once(jobs_for):
    router, jobs = jobs_for()
    data = os.urandom(CHUNK * 4 + 3)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    job = copy(jobs)
    out = job.public()
    assert job.state == "completed", job.error
    assert out["transport"] == "direct_lan" and "fallback" not in out
    assert (router.devices["b"][0] / "work" / "f.bin").read_bytes() == data
    tools = [t for _, t in router.calls]
    assert tools.count("upload_commit") == 1 and "upload_chunk" not in tools and "read_file_bytes" not in tools


def test_no_allowed_address_falls_back_to_the_relay(jobs_for):
    router, jobs = jobs_for(b_addresses=["8.8.8.8"])
    data = os.urandom(CHUNK + 5)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    job = copy(jobs)
    out = job.public()
    assert job.state == "completed" and out["transport"] == "relay" and "no address" in out["fallback"]
    assert (router.devices["b"][0] / "work" / "f.bin").read_bytes() == data


def test_a_direct_transfer_that_breaks_continues_on_the_relay_without_a_second_commit(jobs_for, monkeypatch):
    router, jobs = jobs_for()
    data = os.urandom(CHUNK * 6)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    receiver = router.engine("b")
    original = receiver.uploads.chunk
    count = {"n": 0}

    def break_after_two(*args, **kwargs):
        count["n"] += 1
        if count["n"] == 3 and threading_name() == "contextbridge-direct":
            raise ConnectionResetError("cable pulled")
        return original(*args, **kwargs)

    receiver.uploads.chunk = break_after_two
    job = copy(jobs)
    out = job.public()
    assert job.state == "completed", job.error
    assert out["transport"] == "relay" and out["fallback"]
    assert (router.devices["b"][0] / "work" / "f.bin").read_bytes() == data
    tools = [t for _, t in router.calls]
    assert tools.count("upload_commit") == 1 and tools.count("upload_begin") == 1 and "direct_abort" in tools


def threading_name() -> str:
    import threading

    return threading.current_thread().name


def test_revoking_access_during_a_direct_transfer_stops_it(jobs_for):
    router, jobs = jobs_for()
    data = os.urandom(CHUNK * 30)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    receiver = router.engine("b")
    original = receiver.uploads.chunk

    def slow(*args, **kwargs):
        time.sleep(0.02)
        return original(*args, **kwargs)

    receiver.uploads.chunk = slow
    allowed = {"write": True}
    caller = Caller("assistant", lambda d, s: s.endswith("read") or allowed["write"], "test")
    polls = {"n": 0}

    async def source():
        polls["n"] += 1
        if polls["n"] > 8:
            allowed["write"] = False  # the owner removes write on b mid-transfer
        return caller

    job = copy(jobs, caller=caller, source=source)
    assert job.state == "failed" and "computer:write" in job.error
    assert not (router.devices["b"][0] / "work" / "f.bin").exists()
    tools = [t for _, t in router.calls]
    assert "direct_abort" in tools and "upload_commit" not in tools


def test_devices_without_direct_transfers_use_the_relay_without_trying(jobs_for):
    router, jobs = jobs_for(b_enabled=False)
    data = os.urandom(5000)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    job = copy(jobs)
    assert job.state == "completed" and job.public()["transport"] == "relay" and "fallback" not in job.public()
    assert not any(t.startswith("direct_") for _, t in router.calls)


def test_folder_copies_report_their_transports(jobs_for):
    router, jobs = jobs_for()
    tree = router.devices["a"][0] / "work" / "tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "one.bin").write_bytes(os.urandom(3000))
    (tree / "sub" / "two.bin").write_bytes(os.urandom(3000))
    job = copy(jobs, source_path="work/tree", destination_path="work/tree-copy", recursive=True)
    assert job.state == "completed" and job.public()["transports"] == {"direct_lan": 2}


def test_the_dashboard_shows_the_transport():
    from contextbridge.oauth.explorer import transfers_listing

    base = {"job_id": "j1", "state": "completed", "size": 10, "bytes_done": 10, "sha256": "ab",
            "source_device": "a", "source_path": "x", "destination_device": "b", "destination_path": "y"}
    assert "via Direct LAN" in transfers_listing([{**base, "transport": "direct_lan"}], "c")
    assert "via Direct Tailscale" in transfers_listing([{**base, "transport": "direct_tailscale"}], "c")
    relay = transfers_listing([{**base, "transport": "relay", "fallback": "no address"}], "c")
    assert "via Gateway Relay (direct failed: no address)" in relay
    many = transfers_listing([{**base, "files": {"done": 3, "total": 3, "skipped": 0, "failed": 0},
                               "transports": {"direct_lan": 2, "relay": 1}}], "c")
    assert "Direct LAN: 2 · Gateway Relay: 1" in many


# ------------------------------------------------------------------ hardening (independent review of #116)


def renew_both(a, b, ticket):
    """What the gateway does after re-authorizing the caller: both sides' leases run LEASE_SECONDS from now."""
    a[1].execute("direct_renew_source", {"ticket_id": ticket["ticket_id"]})
    b[1].execute("direct_renew_receiver", {"ticket_id": ticket["ticket_id"]})


def short_leases(monkeypatch, a, b, ticket, seconds=0.4):
    """A ``before_send`` step for run_direct: shorten both sides' leases to ``seconds`` once both are set up.

    Shortened from the start, a lease also has to cover setup (certificates, listening), and on a slow machine
    it can run out there: the watcher then fails the sessions before anything is sent.
    """
    def shorten():
        monkeypatch.setattr(direct, "LEASE_SECONDS", seconds)
        renew_both(a, b, ticket)

    return shorten


def slow_writes(engine, seconds=0.02):
    original = engine.uploads.chunk

    def slow(*args, **kwargs):
        time.sleep(seconds)
        return original(*args, **kwargs)

    engine.uploads.chunk = slow


def test_both_devices_sign_the_whole_ticket(pair):
    """A gateway (or anyone between it and a device) cannot give the two sides different authorizations."""
    a, b = pair
    data = os.urandom(5000)
    (a[0] / "work" / "w.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    ticket = ticket_for(a, b, "work/w.bin", a[0] / "work" / "w.bin", tid)
    other = json.loads(json.dumps(ticket))
    other["expires_at"] = ticket["expires_at"] - 1  # same id, same devices, a different authorization
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    listening = b[1].execute("direct_listen", {"ticket": other, "source_certificate": prepared["certificate"]})
    a[1].execute("direct_send", {"ticket_id": ticket["ticket_id"], "endpoints": listening["endpoints"],
                                 "receiver_certificate": listening["certificate"]})
    assert wait_for(lambda: finished(b[1], ticket["ticket_id"])) == "failed"
    receiver = b[1].execute("direct_status", {"ticket_id": ticket["ticket_id"]})
    assert receiver["failure"] == "authentication"
    assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == 0
    assert direct.ticket_digest(ticket) != direct.ticket_digest(other)


def test_a_ticket_for_another_owner_is_refused(pair):
    a, b = pair
    (a[0] / "work" / "o.bin").write_bytes(b"o")
    tid = begin(b, 1, sha(b"o"))
    ticket = ticket_for(a, b, "work/o.bin", a[0] / "work" / "o.bin", tid)
    ticket["receiver"]["owner"] = direct.owner_digest("someone else")
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    with pytest.raises(DirectRefused, match="another owner"):
        b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})


def test_a_lapsed_lease_stops_the_transfer_on_the_device_itself(pair, monkeypatch):
    """No renewal (gateway gone, caller revoked): both devices stop by themselves, and nothing more is written."""
    monkeypatch.setattr(direct, "WATCH_SECONDS", 0.05)
    a, b = pair
    data = os.urandom(CHUNK * 40)
    (a[0] / "work" / "l.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    slow_writes(b[1], 0.05)  # at least 2 s in all
    ticket = ticket_for(a, b, "work/l.bin", a[0] / "work" / "l.bin", tid)
    # Set up and start under the normal lease: a slow machine must not let it lapse before any data moves.
    run_direct(a, b, ticket)
    wait_for(lambda: b[1].execute("upload_status", {"transfer_id": tid})["received"] >= 2 * CHUNK)
    # The gateway's last renewal, with a short lease, and then no more: it lapses partway through.
    monkeypatch.setattr(direct, "LEASE_SECONDS", 0.4)
    renew_both(a, b, ticket)
    assert wait_for(lambda: finished(b[1], ticket["ticket_id"])) == "failed"
    assert wait_for(lambda: finished(a[1], ticket["ticket_id"])) in ("failed", "aborted")
    # Whichever lease lapses first (the source's is renewed a moment earlier) stops it; the other side may only
    # see the connection drop. The gateway treats the authorization failure as the cause either way.
    sides = [e.execute("direct_status", {"ticket_id": ticket["ticket_id"]}) for e in (a[1], b[1])]
    assert any(s.get("failure") == "authorization" and "lease" in s.get("error", "") for s in sides), sides
    assert all(s.get("failure") in ("authorization", "connectivity") for s in sides), sides
    assert wait_for(lambda: not b[1].direct.holds(tid))
    after = b[1].execute("upload_status", {"transfer_id": tid})["received"]
    time.sleep(0.3)
    assert b[1].execute("upload_status", {"transfer_id": tid})["received"] == after
    assert 2 * CHUNK <= after < len(data)  # it stopped partway through


def test_renewals_keep_a_long_transfer_going(pair, monkeypatch):
    monkeypatch.setattr(direct, "WATCH_SECONDS", 0.05)
    a, b = pair
    data = os.urandom(CHUNK * 50)
    (a[0] / "work" / "k.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    slow_writes(b[1], 0.05)  # at least 2.5 s in all: several leases long
    ticket = ticket_for(a, b, "work/k.bin", a[0] / "work" / "k.bin", tid)
    # Each lease is 1 s once set up. Renewing every 0.1 s leaves room for a stall of about 0.9 s between
    # renewals (a slow runner) before a lease lapses.
    run_direct(a, b, ticket, before_send=short_leases(monkeypatch, a, b, ticket, seconds=1.0))
    end = time.monotonic() + 15
    while time.monotonic() < end and not finished(a[1], ticket["ticket_id"]):
        renew_both(a, b, ticket)
        time.sleep(0.1)
    assert finished(a[1], ticket["ticket_id"]) == "done"
    b[1].execute("upload_commit", {"transfer_id": tid})
    assert (b[0] / "work" / "out.bin").read_bytes() == data


def test_only_the_owner_renews_the_receiver(pair):
    from contextbridge.computer.audit import CallAudit, bind_call, unbind_call

    a, b = pair
    (a[0] / "work" / "r2.bin").write_bytes(b"r")
    tid = begin(b, 1, sha(b"r"))
    ticket = ticket_for(a, b, "work/r2.bin", a[0] / "work" / "r2.bin", tid)
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})
    binding = bind_call(CallAudit(ComputerAuditLog(b[0] / "a.jsonl", echo=False), "r1", "direct_renew_receiver",
                                  "mallory", transfer_owner="f" * 64))
    try:
        with pytest.raises(DirectRefused, match="owner"):
            b[1].execute("direct_renew_receiver", {"ticket_id": ticket["ticket_id"]})
    finally:
        unbind_call(binding)


def test_the_receiver_refuses_relay_writes_while_a_direct_transfer_holds_the_upload(pair):
    a, b = pair
    data = os.urandom(CHUNK * 3)
    (a[0] / "work" / "h.bin").write_bytes(data)
    tid = begin(b, len(data), sha(data))
    ticket = ticket_for(a, b, "work/h.bin", a[0] / "work" / "h.bin", tid)
    prepared = a[1].execute("direct_prepare", {"ticket": ticket})
    b[1].execute("direct_listen", {"ticket": ticket, "source_certificate": prepared["certificate"]})
    chunk = base64.b64encode(data[:CHUNK]).decode()
    for tool, args in (("upload_chunk", {"offset": 0, "data": chunk}), ("upload_commit", {}), ("upload_cancel", {})):
        with pytest.raises(DirectRefused, match="still holds"):
            b[1].execute(tool, {"transfer_id": tid, **args})
    other = ticket_for(a, b, "work/h.bin", a[0] / "work" / "h.bin", tid)
    with pytest.raises(DirectRefused, match="already holds"):
        b[1].execute("direct_listen", {"ticket": other, "source_certificate": prepared["certificate"]})
    stopped = b[1].execute("direct_abort", {"ticket_id": ticket["ticket_id"]})
    assert stopped["fenced"] is True and not b[1].direct.holds(tid)
    assert b[1].execute("upload_chunk", {"transfer_id": tid, "offset": 0, "data": chunk})["received"] == CHUNK


def test_failures_are_classified():
    import ssl as _ssl

    assert direct.failure_kind(direct.DirectFailed("x")) == "connectivity"
    assert direct.failure_kind(ConnectionResetError()) == "connectivity"
    assert direct.failure_kind(TimeoutError()) == "connectivity"
    assert direct.failure_kind(asyncio.IncompleteReadError(b"", 5)) == "connectivity"
    assert direct.failure_kind(direct.DirectAuthFailed("x")) == "authentication"
    assert direct.failure_kind(_ssl.SSLError()) == "authentication"
    assert direct.failure_kind(direct.DirectIntegrity("x")) == "integrity"
    assert direct.failure_kind(direct.DirectRefused("x")) == "authorization"
    assert direct.failure_kind(PolicyViolation("x")) == "authorization"
    assert direct.failure_kind(ValueError("x")) == "integrity"  # anything unexpected never falls back


def test_a_fully_revoked_caller_still_gets_the_transfer_stopped(jobs_for):
    """Abort is the gateway's own operation: it reaches both devices after the credential is gone."""
    router, jobs = jobs_for()
    data = os.urandom(CHUNK * 30)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    slow_writes(router.engine("b"))
    caller = Caller("assistant", lambda d, s: True, "test")
    polls = {"n": 0}

    async def source():
        polls["n"] += 1
        return caller if polls["n"] <= 8 else None  # the token is revoked mid-transfer

    job = copy(jobs, caller=caller, source=source)
    assert job.state == "failed" and "revoked" in job.error
    aborts = [(d, who) for d, t, who in router.callers if t == "direct_abort"]
    assert ("b", "gateway") in aborts and ("a", "gateway") in aborts
    receiver = router.engine("b").direct
    assert all(s.state not in direct.ACTIVE for s in receiver._sessions.values()) and not receiver._writing
    tools = [t for _, t in router.calls]
    assert "upload_commit" not in tools and "upload_chunk" not in tools


def test_no_relay_write_unless_the_receiver_confirms_it_stopped(jobs_for, monkeypatch):
    router, jobs = jobs_for()
    data = os.urandom(CHUNK * 6)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    receiver = router.engine("b")
    original = receiver.uploads.chunk
    count = {"n": 0}

    def break_after_two(*args, **kwargs):
        count["n"] += 1
        if count["n"] == 3:
            raise ConnectionResetError("cable pulled")
        return original(*args, **kwargs)

    receiver.uploads.chunk = break_after_two
    real_abort = receiver.direct.abort
    monkeypatch.setattr(receiver.direct, "abort", lambda ticket_id: {**real_abort(ticket_id), "fenced": False})
    job = copy(jobs)
    assert job.state == "failed" and job.resumable and "could not be confirmed stopped" in job.error
    assert "upload_chunk" not in [t for _, t in router.calls]


def test_an_unreachable_receiver_is_not_written_by_the_relay(jobs_for):
    router, jobs = jobs_for()
    data = os.urandom(CHUNK * 30)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    slow_writes(router.engine("b"))
    caller = Caller("assistant", lambda d, s: True, "test")
    polls = {"n": 0}

    async def source():
        polls["n"] += 1
        if polls["n"] > 8:
            router.unreachable.add("b")  # the gateway loses the receiver mid-transfer
        return caller

    job = copy(jobs, caller=caller, source=source)
    assert job.state == "failed" and job.resumable
    assert "upload_chunk" not in [t for d, t in router.calls if d == "b"]


def test_an_authentication_failure_is_not_retried_over_the_relay(jobs_for):
    router, jobs = jobs_for()
    data = os.urandom(5000)
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(data)
    router.registry_keys["a"] = Key().public  # the receiver is told to expect another source key
    job = copy(jobs)
    assert job.state == "failed" and "authentication failure" in job.error and "not retried" in job.error
    tools = [t for _, t in router.calls]
    assert "upload_chunk" not in tools and "upload_commit" not in tools and "read_file_bytes" not in tools
    assert not (router.devices["b"][0] / "work" / "f.bin").exists()


def test_renewals_are_authorized_as_the_caller(jobs_for):
    router, jobs = jobs_for()
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(os.urandom(CHUNK * 3))
    job = copy(jobs)
    assert job.state == "completed"
    renewals = [(d, t, who) for d, t, who in router.callers if t.startswith("direct_renew")]
    assert renewals and all(who == "assistant" for _, _, who in renewals)
    assert all(who == "gateway" for _, t, who in router.callers if t == "direct_abort")


def test_an_agent_without_leases_is_not_used_for_direct_transfers(jobs_for, monkeypatch):
    router, jobs = jobs_for()
    (router.devices["a"][0] / "work" / "f.bin").write_bytes(os.urandom(5000))
    real = router.offers
    monkeypatch.setattr(router, "offers", lambda d, t, account: t != "direct_renew_receiver" and real(d, t, account))
    job = copy(jobs)
    assert job.state == "completed" and job.public()["transport"] == "relay"
    assert not any(t.startswith("direct_") for _, t in router.calls)
