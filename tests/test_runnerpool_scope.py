"""runnerpool:read: RunnerPool's read-only tools, offered by a device under a scope of their own."""

from __future__ import annotations

import contextlib
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import anyio
import psutil
import pytest
import yaml
from fastmcp.exceptions import ToolError
from test_oauth import _remote, approve, exchange, register, start_authorization, store  # noqa: F401 (a fixture)
from test_remote import DEVICE, connected_agent, gateway, mcp

from contextbridge.computer import federation as fed
from contextbridge.computer.federation import load_mcp_servers
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES, SCOPE_READ, SCOPE_RUNNERPOOL_READ
from contextbridge.computer.server import TOOL_SCOPES
from contextbridge.oauth.dashboard import SCOPE_LABELS
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

FAKE = str(Path(__file__).with_name("fake_runnerpool_mcp.py"))
TOOLS = [
    "list_backends", "list_workers", "get_pool_capacity", "get_worker_health", "get_worker_logs", "get_pool_status",
    "get_queue_status",
]
OFFERED = {f"runnerpool_{name}" for name in TOOLS}
STATUS = "runnerpool_get_pool_status"
OTHERS = tuple(s for s in ALL_SCOPES if s != SCOPE_RUNNERPOOL_READ)


def section(**extra):
    return {"runnerpool": {"command": sys.executable, "args": [FAKE], "scope": SCOPE_RUNNERPOOL_READ, "tools": TOOLS,
                           "startup_seconds": 60, **extra}}


async def seen(client) -> set[str]:
    return {t.name for t in await client.list_tools() if t.name.startswith("runnerpool_")}


def test_scope_is_separate_and_in_no_default():
    assert SCOPE_RUNNERPOOL_READ == "runnerpool:read"
    assert SCOPE_RUNNERPOOL_READ in ALL_SCOPES and SCOPE_RUNNERPOOL_READ not in LEGACY_SCOPES
    assert SCOPE_RUNNERPOOL_READ in SCOPE_LABELS and SCOPE_RUNNERPOOL_READ in SCOPE_DESCRIPTIONS
    assert not [tool for tool, scopes in TOOL_SCOPES.items() if SCOPE_RUNNERPOOL_READ in scopes]  # no built-in tool


def test_the_example_config_lists_the_seven_tools():
    text = Path(__file__).parents[1].joinpath("configs", "agent.yaml").read_text(encoding="utf-8")
    block = text[text.index("# mcp_servers:\n"):].split("\n\n")[0]
    (server,) = [s for s in load_mcp_servers(yaml.safe_load(re.sub(r"^# ?", "", block, flags=re.M)))
                 if s.name == "runnerpool"]
    assert (server.scope, server.args, server.tools) == (SCOPE_RUNNERPOOL_READ, ("mcp",), frozenset(TOOLS))


def test_a_device_offers_exactly_the_listed_tools_to_a_client_with_the_scope(tmp_path, workspace):
    async def run():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=ALL_SCOPES, mcp_servers=section()
        ):
            async with mcp(gw, scopes=[SCOPE_RUNNERPOOL_READ]) as client:
                tools = {t.name: t for t in await client.list_tools()}
                assert {name for name in tools if name.startswith("runnerpool_")} == OFFERED
                assert all(tools[name].annotations.readOnlyHint for name in OFFERED)
                assert "read_file" not in tools and "run_command" not in tools     # the scope gives nothing else
                answer = await client.call_tool("runnerpool_get_worker_logs", {"worker": "w", "lines": 5, "device": DEVICE})
                assert answer.structured_content == {"tool": "get_worker_logs", "worker": "w", "lines": 5}
                with pytest.raises(ToolError):
                    await client.call_tool("runnerpool_start_worker", {"device": DEVICE})

    anyio.run(run)


@pytest.mark.parametrize(
    ("client", "device", "host"),
    [(OTHERS, ALL_SCOPES, ALL_SCOPES), (ALL_SCOPES, OTHERS, ALL_SCOPES), (ALL_SCOPES, ALL_SCOPES, OTHERS),
     (ALL_SCOPES, ALL_SCOPES, None)],
    ids=["client", "device-registration", "device-config", "device-config-default"],
)
def test_every_layer_must_hold_the_scope(tmp_path, workspace, client, device, host):
    """Every other scope together does not replace it, whichever layer lacks it."""
    async def run():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, scopes=device, host_scopes=host, mcp_servers=section()
        ):
            async with mcp(gw, scopes=client) as c:
                assert not await seen(c)
                with pytest.raises(ToolError):
                    await c.call_tool(STATUS, {"device": DEVICE})

    anyio.run(run)


def test_the_tools_come_back_after_the_server_dies(tmp_path, workspace, monkeypatch):
    monkeypatch.setattr(fed, "RESTART_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(fed, "IDLE_CHECK_SECONDS", 0.0)

    async def run():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=ALL_SCOPES, mcp_servers=section()
        ):
            async with mcp(gw, scopes=[SCOPE_RUNNERPOOL_READ]) as client:
                first = (await client.call_tool(STATUS, {})).structured_content["pid"]
                with contextlib.suppress(psutil.NoSuchProcess):
                    process = psutil.Process(first)
                    process.kill()
                    await anyio.to_thread.run_sync(lambda: psutil.wait_procs([process], timeout=10))
                second = (await client.call_tool(STATUS, {})).structured_content["pid"]
                assert second != first and await seen(client) == OFFERED

    anyio.run(run)


def _consent(policy, tmp_path, store, allow_scopes, approved, registered=(SCOPE_READ, SCOPE_RUNNERPOOL_READ)):  # noqa: F811
    """The consent page's text and the scopes of the token the client got."""
    remote = _remote(policy, tmp_path, store, ("claude.ai",), allow_scopes=allow_scopes)
    asked = {"scope": " ".join(registered)} if registered else {}

    async def run():
        async with await remote.client() as http:
            client_id = (await register(http, **asked)).json()["client_id"]
            verifier, page = await start_authorization(http, client_id, scope=asked.get("scope"))
            granted = await approve(http, page, store, scopes=approved)
            code = parse_qs(urlsplit(granted.headers["location"]).query)["code"][0]
            return page.text, (await exchange(http, client_id, verifier, code)).json()["scope"].split()

    return anyio.run(run)


BOTH = (SCOPE_READ, SCOPE_RUNNERPOOL_READ)


@pytest.mark.parametrize("ticked", [(SCOPE_READ,), (SCOPE_RUNNERPOOL_READ,)])
def test_the_owner_must_tick_the_scope_at_consent(policy, tmp_path, store, ticked):  # noqa: F811
    page, scopes = _consent(policy, tmp_path, store, BOTH, ticked)
    assert 'value="runnerpool:read"' in page and 'value="runnerpool:read" checked' not in page
    assert scopes == list(ticked)                                     # neither scope brings the other


def test_a_gateway_that_does_not_allow_the_scope_cannot_grant_it(policy, tmp_path, store):  # noqa: F811
    page, scopes = _consent(policy, tmp_path, store, (SCOPE_READ,), BOTH)
    assert "runnerpool:read" not in page and scopes == [SCOPE_READ]


def test_a_client_that_did_not_ask_for_the_scope_is_not_offered_it(policy, tmp_path, store):  # noqa: F811
    page, scopes = _consent(policy, tmp_path, store, BOTH, BOTH, registered=())
    assert "runnerpool:read" not in page and scopes == [SCOPE_READ]
