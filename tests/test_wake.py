"""Wake-on-LAN: the relay's packet (send_wake_packet) and the gateway's wake_device (computer/wake.py)."""

from __future__ import annotations

import asyncio
import json
import socket
from types import SimpleNamespace

import anyio
import yaml
import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import wake
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.authz import HostScopeDenied, host_authorize, tool_scopes
from contextbridge.computer.copyjobs import Caller
from contextbridge.computer.dispatch import Engine, InvalidArguments, available_tools
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES, SCOPE_EXECUTE, SCOPE_READ
from contextbridge.computer.server import (
    SERVER_TOOLS,
    AuthorizationError,
    as_scopes,
    build_router,
    create_computer_server,
    wake_warnings,
)
from contextbridge.computer.wake import (
    MAX_WAIT_SECONDS,
    NOT_YET_ONLINE,
    SEND_LIMIT,
    SEND_WINDOW_SECONDS,
    WakeError,
    Waker,
    WakeTarget,
    load_wake_targets,
    magic_packet,
    normalize_broadcast,
    normalize_mac,
)

FRIDAY_MAC = "e0:3f:49:7a:ad:e6"


class FakeSocket:
    """Stands in for the relay's UDP socket and records what it was asked to do."""

    def __init__(self, sent: list, fail_after: int | None = None) -> None:
        self.sent = sent
        self.options: list[tuple[int, int, int]] = []
        self.fail_after = fail_after

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def setsockopt(self, level, name, value):
        self.options.append((level, name, value))

    def sendto(self, data, address):
        if self.fail_after is not None and len(self.sent) >= self.fail_after:
            raise OSError(101, "Network is unreachable")
        assert (socket.SOL_SOCKET, socket.SO_BROADCAST, 1) in self.options
        self.sent.append((bytes(data), address))


@pytest.fixture
def sent(monkeypatch):
    packets: list[tuple[bytes, tuple[str, int]]] = []
    monkeypatch.setattr(wake, "_udp_socket", lambda: FakeSocket(packets))
    monkeypatch.setattr(wake, "PACKET_INTERVAL_SECONDS", 0)
    return packets


def relay_policy(make_policy, relay=True):
    return make_policy(wake={"relay": relay})


# ------------------------------------------------------------------ values


@pytest.mark.parametrize("raw", ["e0:3f:49:7a:ad:e6", "E0-3F-49-7A-AD-E6", "e03f497aade6", "E0:3f:49:7A:aD:e6"])
def test_a_mac_is_accepted_in_common_spellings_and_normalized(raw):
    assert normalize_mac(raw) == FRIDAY_MAC


@pytest.mark.parametrize("raw", [
    "e0:3f:49-7a:ad:e6",  # mixed separators
    "e0:3f:49:7a:ad",  # five bytes
    "e0:3f:49:7a:ad:e6:00",
    "e0:3f:49:7a:ad:g6",
    " e0:3f:49:7a:ad:e6",
    "ff:ff:ff:ff:ff:ff",  # broadcast
    "01:00:5e:00:00:01",  # multicast
    "00:00:00:00:00:00",
    None,
    0xE03F497AADE6,
])
def test_anything_but_an_adapter_address_is_refused(raw):
    with pytest.raises(WakeError):
        normalize_mac(raw)


@pytest.mark.parametrize("raw", ["255.255.255.255", "10.0.0.255", "192.168.1.255", "172.31.255.255", "169.254.255.255"])
def test_private_and_limited_broadcast_addresses_are_accepted(raw):
    assert normalize_broadcast(raw) == raw


@pytest.mark.parametrize("raw", [
    "8.8.8.8", "1.1.1.255", "127.0.0.1", "224.0.0.1", "0.0.0.0", "100.64.0.1", "172.32.0.255",
    "10.0.0.256", "010.0.0.1", "::1", "fe80::1", "", None, 167772415,
])
def test_public_loopback_multicast_and_malformed_addresses_are_refused(raw):
    with pytest.raises(WakeError):
        normalize_broadcast(raw)


def test_the_magic_packet_is_six_ff_bytes_then_the_address_sixteen_times():
    packet = magic_packet("E0-3F-49-7A-AD-E6")
    assert len(packet) == 102
    assert packet[:6] == b"\xff" * 6
    assert packet[6:] == bytes.fromhex("e03f497aade6") * 16


# ------------------------------------------------------------------ the relay


def test_the_relay_tool_is_offered_only_where_the_device_opts_in(make_policy):
    assert "send_wake_packet" not in available_tools(make_policy())
    assert "send_wake_packet" not in available_tools(relay_policy(make_policy, relay="yes"))  # only a literal true
    policy = relay_policy(make_policy)
    assert policy.wake_relay and policy.summary()["wake_relay"] is True
    assert "send_wake_packet" in available_tools(policy)
    assert "send_wake_packet" not in SERVER_TOOLS  # never offered to MCP clients


def test_a_wake_section_must_be_a_mapping(workspace):
    with pytest.raises(PolicyError, match="and wake must be mappings"):
        load_policy({"filesystem": {"roots": [str(workspace)]}, "wake": ["relay"]})


def test_the_relay_broadcasts_the_packet(make_policy, sent):
    result = wake.send_wake_packet(relay_policy(make_policy), "E0-3F-49-7A-AD-E6", broadcast="10.0.0.255", port=9, count=3)
    assert result == {"mac": FRIDAY_MAC, "broadcast": "10.0.0.255", "port": 9, "packets_sent": 3}
    assert sent == [(magic_packet(FRIDAY_MAC), ("10.0.0.255", 9))] * 3


def test_a_relay_that_has_not_opted_in_refuses(make_policy, sent):
    with pytest.raises(PolicyViolation):
        wake.send_wake_packet(make_policy(), FRIDAY_MAC)
    assert sent == []


@pytest.mark.parametrize("override", [
    {"broadcast": "8.8.8.8"}, {"port": 80}, {"port": True}, {"count": 0}, {"count": 6}, {"mac": "ff:ff:ff:ff:ff:ff"},
])
def test_the_relay_checks_every_value_itself(make_policy, sent, override):
    args = {"mac": FRIDAY_MAC, "broadcast": "10.0.0.255", "port": 9, "count": 1, **override}
    engine = Engine(relay_policy(make_policy))
    with pytest.raises((WakeError, InvalidArguments)):
        engine.execute("send_wake_packet", args)
    assert sent == []


def test_a_send_that_fails_says_how_far_it_got(make_policy, monkeypatch):
    packets: list = []
    monkeypatch.setattr(wake, "_udp_socket", lambda: FakeSocket(packets, fail_after=1))
    monkeypatch.setattr(wake, "PACKET_INTERVAL_SECONDS", 0)
    with pytest.raises(WakeError, match="after 1 of 3: Network is unreachable"):
        wake.send_wake_packet(relay_policy(make_policy), FRIDAY_MAC, count=3)


def test_the_relay_needs_execute_within_its_own_ceiling():
    args = {"mac": FRIDAY_MAC}
    assert tool_scopes("send_wake_packet") == (SCOPE_EXECUTE,) == tool_scopes("wake_device")
    with pytest.raises(HostScopeDenied):
        host_authorize("send_wake_packet", args, ceiling={SCOPE_READ}, authorized=(SCOPE_EXECUTE,))
    with pytest.raises(HostScopeDenied):
        host_authorize("send_wake_packet", args, ceiling=set(LEGACY_SCOPES), authorized=(SCOPE_READ,))
    assert host_authorize("send_wake_packet", args, ceiling=set(LEGACY_SCOPES), authorized=(SCOPE_EXECUTE,)) == {}


# ------------------------------------------------------------------ the gateway's config


def test_targets_are_read_and_normalized():
    targets = load_wake_targets({"wake": {"targets": {
        "friday": {"mac": "E0-3F-49-7A-AD-E6", "broadcast": "10.0.0.255", "relays": ["thanatos", "p70"]},
        "p70": {"mac": "aabbccddee00", "relays": ["local"], "port": 7},
    }}})
    assert targets == {
        "friday": WakeTarget("friday", FRIDAY_MAC, ("thanatos", "p70"), "10.0.0.255", 9),
        "p70": WakeTarget("p70", "aa:bb:cc:dd:ee:00", ("local",), "255.255.255.255", 7),
    }
    assert load_wake_targets({}) == {} == load_wake_targets({"wake": {"relay": True}})


@pytest.mark.parametrize("section, message", [
    (["friday"], "wake must be a mapping"),
    ({"targets": ["friday"]}, "must map device names"),
    ({"targets": {"local": {"mac": FRIDAY_MAC, "relays": ["thanatos"]}}}, "cannot be woken"),
    ({"targets": {"Friday": {"mac": FRIDAY_MAC, "relays": ["thanatos"]}}}, "name an enrolled device"),
    ({"targets": {"friday": "e0:3f:49:7a:ad:e6"}}, "must be a mapping"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["thanatos"], "relay": "x"}}}, "unknown setting"),
    ({"targets": {"friday": {"relays": ["thanatos"]}}}, "mac must be"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC}}}, "relays must list"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": []}}}, "relays must list"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["a", "b", "c", "d", "e"]}}}, "at most 4"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["thanatos", "thanatos"]}}}, "twice"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["friday"]}}}, "cannot wake itself"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["all"]}}}, "not a device name"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["thanatos"], "broadcast": "8.8.8.255"}}}, "private network"),
    ({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["thanatos"], "port": 9000}}}, "port must be"),
])
def test_a_bad_target_is_a_configuration_error(section, message):
    with pytest.raises(PolicyError, match=message):
        load_wake_targets({"wake": section})


def test_startup_warns_about_targets_that_cannot_be_woken(make_policy):
    registry = SimpleNamespace(by_name=lambda name: object() if name in ("friday", "thanatos") else None)
    targets = load_wake_targets({"wake": {"targets": {
        "friday": {"mac": FRIDAY_MAC, "relays": ["thanatos", "local", "p70"]},
        "ghost": {"mac": "aa:bb:cc:dd:ee:00", "relays": ["thanatos"]},
    }}})
    warnings = wake_warnings(targets, make_policy(), registry)
    assert any("relay 'local' needs wake.relay" in w for w in warnings)
    assert any("relay 'p70' is not an enrolled device" in w for w in warnings)
    assert any("wake.targets.ghost: no enrolled device" in w for w in warnings)
    assert wake_warnings(targets, relay_policy(make_policy), SimpleNamespace(by_name=lambda name: object())) == []


# ------------------------------------------------------------------ the gateway's Waker


class Devices:
    """The gateway's view of enrolled devices: which are online, what their records allow, and relay engines."""

    def __init__(self, make_policy) -> None:
        self.records = {"friday": set(LEGACY_SCOPES), "thanatos": set(LEGACY_SCOPES), "p70": set(LEGACY_SCOPES)}
        self.online = {"thanatos", "p70"}
        self.asleep: set[str] = set()  # still listed as connected, but not answering
        self.engines = {
            "thanatos": Engine(relay_policy(make_policy)),
            "p70": Engine(relay_policy(make_policy)),
        }

    def device_allows(self, device, scope):
        return scope in self.records.get(device, ())

    async def answers(self, device):
        return device in self.online and device not in self.asleep

    def heard_since(self, device, moment):
        return device in self.online and device not in self.asleep

    def check(self, device, tool, needs):
        from contextbridge.remote.hub import DeviceUnavailable

        if device not in self.records:
            raise AuthorizationError(f"Unknown device '{device}'.")
        missing = [s for s in as_scopes(needs) if s not in self.records[device]]
        if missing:
            raise AuthorizationError(f"Device '{device}' is not authorized for '{tool}' (needs {', '.join(missing)}).")
        if device not in self.online:
            raise DeviceUnavailable(f"Device '{device}' is offline.")
        if tool not in self.engines[device].tools:
            raise AuthorizationError(f"Tool '{tool}' is not enabled on device '{device}'.")

    async def call(self, device, tool, args):
        return await asyncio.to_thread(self.engines[device].execute, tool, args)


FRIDAY = WakeTarget("friday", FRIDAY_MAC, ("thanatos", "p70"), "10.0.0.255", 9)


def caller_for(*devices: str, scope: str = SCOPE_EXECUTE) -> Caller:
    return Caller("assistant-1", lambda device, s: device in devices and s == scope, "test")


@pytest.fixture
def gateway(tmp_path, make_policy, sent):
    devices = Devices(make_policy)
    audit_path = tmp_path / "audit.jsonl"
    waker = Waker(devices, ComputerAuditLog(audit_path, echo=False), {"friday": FRIDAY}, poll_seconds=0.01)

    def events():
        return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

    return devices, waker, events


def wake_now(waker, caller, device="friday", **kw):
    return anyio.run(lambda: waker.wake(caller, device, **kw))


def test_an_offline_target_is_woken_through_its_relays(gateway, sent):
    devices, waker, events = gateway
    result = wake_now(waker, caller_for("friday"))
    assert result["state"] == "sent" and result["online"] is False and result["note"] == NOT_YET_ONLINE
    assert result["relays"] == [
        {"relay": "thanatos", "sent": True, "packets_sent": 3},
        {"relay": "p70", "sent": True, "packets_sent": 3},
    ]
    assert sent == [(magic_packet(FRIDAY_MAC), ("10.0.0.255", 9))] * 6
    # Each relay call is one request, audited as the gateway's on the caller's behalf; "started" comes from
    # the relay itself, with the packet it sent.
    per_request: dict[str, list[dict]] = {}
    for e in events():
        if e.get("tool") == "send_wake_packet":
            per_request.setdefault(e["request_id"], []).append(e)
    assert sorted(calls[0]["device"] for calls in per_request.values()) == ["p70", "thanatos"]
    for calls in per_request.values():
        assert [e["event"] for e in calls] == ["requested", "started", "completed"]
        assert all(e["client"] == "gateway" for e in calls)
        assert all(e["on_behalf_of"] == "assistant-1" and e["target"] == "friday" for e in (calls[0], calls[2]))
        assert calls[1]["mac"] == FRIDAY_MAC and calls[1]["broadcast"] == "10.0.0.255"


def test_the_caller_needs_execute_on_the_target_but_nothing_on_the_relays(gateway, sent):
    devices, waker, _ = gateway
    with pytest.raises(PolicyViolation, match="needs computer:execute"):
        wake_now(waker, caller_for("friday", scope=SCOPE_READ))
    with pytest.raises(PolicyViolation):
        wake_now(waker, caller_for("thanatos", "p70"))
    assert sent == []
    assert wake_now(waker, caller_for("friday"))["state"] == "sent"


def test_an_unauthorized_caller_learns_nothing_about_the_config(gateway):
    _, waker, _ = gateway
    with pytest.raises(PolicyViolation):
        wake_now(waker, caller_for("friday"), device="unlisted")
    with pytest.raises(WakeError, match="not set up to be woken"):
        wake_now(waker, caller_for("unlisted"), device="unlisted")


def test_the_targets_registry_record_must_allow_execute(gateway, sent):
    devices, waker, _ = gateway
    devices.records["friday"] = {SCOPE_READ}
    with pytest.raises(PolicyViolation, match="not authorized for 'wake_device'"):
        wake_now(waker, caller_for("friday"))
    assert waker.wakeable() == frozenset()
    del devices.records["friday"]  # revoked
    with pytest.raises(PolicyViolation):
        wake_now(waker, caller_for("friday"))
    assert sent == []


def test_an_online_target_is_not_sent_anything(gateway, sent):
    devices, waker, _ = gateway
    devices.online.add("friday")
    assert wake_now(waker, caller_for("friday")) == {
        "device": "friday", "state": "already_online", "online": True, "relays": [],
    }
    assert sent == []


def test_a_target_that_is_listed_as_connected_but_does_not_answer_is_woken(gateway, sent):
    """A computer that just fell asleep keeps its connection until its heartbeats are missed."""
    devices, waker, _ = gateway
    devices.online.add("friday")
    devices.asleep.add("friday")
    result = wake_now(waker, caller_for("friday"))
    assert result["state"] == "sent" and result["online"] is False and result["note"] == NOT_YET_ONLINE
    assert len(sent) == 6

    async def scenario():
        async def comes_up():
            await asyncio.sleep(0.05)
            devices.asleep.discard("friday")

        task = asyncio.create_task(comes_up())
        result = await waker.wake(caller_for("friday"), "friday", wait_seconds=5)
        await task
        return result

    assert anyio.run(scenario)["state"] == "online"


def test_relays_that_cannot_send_are_reported_and_the_rest_still_send(gateway, sent, make_policy):
    devices, waker, events = gateway
    devices.online.discard("thanatos")
    devices.engines["p70"] = Engine(make_policy())  # p70 has not opted in (no wake.relay)
    with pytest.raises(WakeError, match=r"No relay could send.*thanatos: Device 'thanatos' is offline.*p70: Tool "):
        wake_now(waker, caller_for("friday"))
    assert sent == []
    devices.online.add("thanatos")
    result = wake_now(waker, caller_for("friday"))
    assert [r["sent"] for r in result["relays"]] == [True, False]
    assert "not enabled" in result["relays"][1]["reason"]
    assert {e["event"] for e in events() if e.get("device") == "p70"} == {"requested", "denied"}


def test_a_relay_whose_record_lacks_execute_is_not_used(gateway, sent):
    devices, waker, _ = gateway
    devices.records["thanatos"] = {SCOPE_READ}
    result = wake_now(waker, caller_for("friday"))
    assert result["relays"][0]["sent"] is False and "needs computer:execute" in result["relays"][0]["reason"]
    assert len(sent) == 3  # p70's packets only


def test_waking_is_rate_limited_per_target(gateway, sent):
    devices, waker, _ = gateway
    now = [1000.0]
    waker._clock = lambda: now[0]
    for _ in range(SEND_LIMIT):
        wake_now(waker, caller_for("friday"))
    with pytest.raises(WakeError, match="wait before trying again"):
        wake_now(waker, caller_for("friday"))
    now[0] += SEND_WINDOW_SECONDS + 1
    assert wake_now(waker, caller_for("friday"))["state"] == "sent"


def test_waiting_reports_when_the_target_connects(gateway):
    devices, waker, _ = gateway

    async def scenario():
        async def comes_up():
            await asyncio.sleep(0.05)
            devices.online.add("friday")

        task = asyncio.create_task(comes_up())
        result = await waker.wake(caller_for("friday"), "friday", wait_seconds=5)
        await task
        return result

    result = anyio.run(scenario)
    assert result["state"] == "online" and result["online"] is True and "note" not in result
    assert result["waited_seconds"] < 5


def test_the_wait_is_bounded(gateway, monkeypatch):
    devices, waker, _ = gateway
    now = [0.0]
    waker._clock = lambda: now[0]

    async def fake_sleep(seconds):
        now[0] += seconds

    monkeypatch.setattr(wake.asyncio, "sleep", fake_sleep)
    result = wake_now(waker, caller_for("friday"), wait_seconds=10_000)
    assert result["state"] == "sent" and result["waited_seconds"] == MAX_WAIT_SECONDS
    with pytest.raises(WakeError, match="wait_seconds"):
        wake_now(waker, caller_for("friday"), wait_seconds="soon")


# ------------------------------------------------------------------ the MCP tool


class OfflineHub:
    """A hub whose enrolled devices are all offline, so only the gateway's own computer can relay."""

    def __init__(self, records: dict[str, list[str]]) -> None:
        self.records = {n: SimpleNamespace(name=n, scopes=s, active=True) for n, s in records.items()}
        self.registry = SimpleNamespace(by_name=self.records.get, refresh=lambda: None)
        self.online: set[str] = set()

    def connection(self, name):
        return SimpleNamespace(tools=frozenset(), federated={}) if name in self.online else None

    async def answers(self, name):
        return name in self.online

    def heard_since(self, name, moment):
        return name in self.online

    def online_tools(self, devices=None, scopes=()):
        return frozenset()

    def online_federated(self, devices=None):
        return {}

    def describe(self):
        return [{"device": n, "online": n in self.online, "scopes": r.scopes} for n, r in self.records.items()]

    def add_tools_listener(self, listener):
        pass


def allow_scopes(*scopes: str):
    def authorize(tool: str, scope=None) -> str:
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in scopes for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return "test-client"

    return authorize


def run(server, fn):
    async def inner():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(inner)


@pytest.fixture
def mcp_gateway(tmp_path, make_policy, sent):
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    hub = OfflineHub({"friday": list(LEGACY_SCOPES)})
    target = WakeTarget("friday", FRIDAY_MAC, ("local",), "192.168.1.255", 9)
    router = build_router(relay_policy(make_policy), audit=audit, hub=hub, wake_targets={"friday": target})
    return router, audit


def test_wake_device_wakes_through_the_gateways_own_computer(mcp_gateway, sent):
    router, audit = mcp_gateway
    server = create_computer_server(None, audit=audit, router=router, authorize=allow_scopes(*ALL_SCOPES))

    async def scenario(client):
        listed = {t.name for t in await client.list_tools()}
        devices = (await client.call_tool("list_devices", {})).structured_content["devices"]
        woken = (await client.call_tool("wake_device", {"device": "friday"})).structured_content
        return listed, devices, woken

    listed, devices, woken = run(server, scenario)
    assert "wake_device" in listed and "send_wake_packet" not in listed
    assert {d["device"]: d.get("wakeable") for d in devices} == {"local": None, "friday": True}
    assert woken["state"] == "sent" and woken["relays"] == [{"relay": "local", "sent": True, "packets_sent": 3}]
    assert sent == [(magic_packet(FRIDAY_MAC), ("192.168.1.255", 9))] * 3


def test_wake_device_is_hidden_and_refused_without_execute(mcp_gateway, sent):
    router, audit = mcp_gateway
    server = create_computer_server(None, audit=audit, router=router, authorize=allow_scopes(SCOPE_READ))

    async def scenario(client):
        listed = {t.name for t in await client.list_tools()}
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("wake_device", {"device": "friday"})
        return listed

    assert "wake_device" not in run(server, scenario)
    assert sent == []


def test_wake_device_is_hidden_when_the_grant_reaches_no_target(mcp_gateway, sent):
    router, audit = mcp_gateway

    def grant(scope=None):
        return frozenset({"local"})  # execute on the gateway's computer, but not on friday

    server = create_computer_server(
        None, audit=audit, router=router, authorize=allow_scopes(*ALL_SCOPES), devices=grant
    )

    async def scenario(client):
        listed = {t.name for t in await client.list_tools()}
        with pytest.raises(ToolError, match="Denied by policy: Not authorized to wake device 'friday'"):
            await client.call_tool("wake_device", {"device": "friday"})
        return listed

    assert "wake_device" not in run(server, scenario)
    assert sent == []


def test_wake_device_is_hidden_without_targets(tmp_path, make_policy):
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    router = build_router(relay_policy(make_policy), audit=audit, hub=OfflineHub({"friday": list(LEGACY_SCOPES)}))
    server = create_computer_server(None, audit=audit, router=router, authorize=allow_scopes(*ALL_SCOPES))

    async def scenario(client):
        listed = {t.name for t in await client.list_tools()}
        with pytest.raises(ToolError, match="No computers are set up to be woken"):
            await client.call_tool("wake_device", {"device": "friday"})
        return listed

    assert "wake_device" not in run(server, scenario)


# ------------------------------------------------------------------ the gateway's startup


@pytest.fixture
def start_gateway(tmp_path, workspace, monkeypatch):
    from contextbridge.computer.server import main as computer_main

    monkeypatch.delenv("MCP_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("CONTEXTBRIDGE_COMPUTER_TOKEN", "t" * 40)

    def launch(wake_section, *, agents=True):
        cfg = {
            "serve": {"host": "127.0.0.1", "port": 18793, "audit_log": str(tmp_path / "gw.jsonl")},
            "filesystem": {"roots": [str(workspace)]},
            "wake": wake_section,
        }
        if agents:
            cfg["agents"] = {"enabled": True, "port": 18794, "registry": str(tmp_path / "devices.json")}
        path = tmp_path / "gateway.yaml"
        path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        computer_main(["--config", str(path)])

    return launch


def test_the_gateway_refuses_a_bad_wake_config_at_startup(start_gateway):
    with pytest.raises(SystemExit, match=r"wake.targets.friday: mac must be"):
        start_gateway({"targets": {"friday": {"mac": "nope", "relays": ["thanatos"]}}})
    with pytest.raises(SystemExit, match="enable agents too"):
        start_gateway({"targets": {"friday": {"mac": FRIDAY_MAC, "relays": ["local"]}}}, agents=False)
