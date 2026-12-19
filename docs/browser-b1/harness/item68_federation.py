"""Items 6 and 8: Playwright MCP through today's federation (gateway + enrolled remote agent).

Item 6: tool names under exposed_name, schema sizes against MAX_SCHEMA_BYTES, result sizes against
MAX_RESULT_BYTES, timeouts.
Item 8 (G1): two clients the gateway identifies as different principals share one browser on the device.

Uses ContextBridge's own test helpers (gateway, connected_agent) unchanged; no ContextBridge code is modified.
"""

import asyncio
import json
import os
import pwd
import sys
import time
from pathlib import Path

REPO = Path("/home/user/ContextBridge-Computer-Engine")
sys.path.insert(0, str(REPO / "tests"))

from fastmcp import Client  # noqa: E402
from fastmcp.exceptions import ToolError  # noqa: E402
from test_computer_server import as_scopes, tool_scopes  # noqa: E402
from test_remote import DEVICE, connected_agent, gateway, wait_for  # noqa: E402

from contextbridge.computer.audit import ComputerAuditLog  # noqa: E402
from contextbridge.computer.server import AuthorizationError  # noqa: E402
from contextbridge.computer.federation import MAX_RESULT_BYTES, MAX_SCHEMA_BYTES  # noqa: E402
from contextbridge.computer.server import ALL_SCOPES, create_computer_server  # noqa: E402
from pwmcp import ALLOWED, B1, CHROME, CLI, PROXY, dump  # noqa: E402

TMP = Path("/srv/b1work/fed")


def principal(client_id):
    def authorize(tool, scope=None):
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in ALL_SCOPES for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return client_id

    return authorize


def client(gw, client_id):
    server = create_computer_server(None, audit=ComputerAuditLog(gw.audit_path, echo=False), hub=gw.hub, authorize=principal(client_id))
    return Client(server)


def text_of(result):
    return "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")


async def call(c, tool, **args):
    return await c.call_tool(tool, {"device": DEVICE, **args})


async def main():
    user = pwd.getpwnam("b1user")
    (TMP / "browser").mkdir(parents=True, exist_ok=True)
    workspace = TMP / "root"
    (workspace / "work").mkdir(parents=True, exist_ok=True)
    for d in (TMP, TMP / "browser"):
        os.chown(d, user.pw_uid, user.pw_gid)
    server_args = ["-u", "b1user", "--", "env", "HOME=/home/b1user", "node", CLI, "--headless", "--isolated",
                   "--executable-path", CHROME, "--browser", "chrome", "--proxy-server", PROXY]
    mcp_servers = {"browser": {"command": "runuser", "args": server_args, "cwd": str(TMP / "browser"),
                               "startup_seconds": 90, "timeout_seconds": 20}}
    r = {}
    async with gateway(TMP) as gw, connected_agent(TMP, workspace, gw, mcp_servers=mcp_servers):
        await wait_for(lambda: bool(gw.hub.online_federated().get(DEVICE)), timeout=90)
        alice, bob = client(gw, "client-alice"), client(gw, "client-bob")
        async with alice, bob:
            tools = {t.name: t for t in await alice.list_tools()}
            fed = {n: t for n, t in tools.items() if n.startswith("browser_")}
            r["item6_tools"] = {
                "offered": sorted(fed),
                "count": len(fed),
                "max_schema_bytes": max(len(json.dumps(t.inputSchema, separators=(",", ":"))) for t in fed.values()),
                "limit_schema_bytes": MAX_SCHEMA_BYTES,
                "device_arg_added": all("device" in t.inputSchema.get("properties", {}) for t in fed.values()),
                "sample_description": tools["browser_navigate"].description[:300],
                "annotations_navigate": tools["browser_navigate"].annotations.model_dump(exclude_none=True) if tools["browser_navigate"].annotations else None,
            }
            # G1: alice sets state; bob, a different principal, sees it and controls the same tabs.
            await call(alice, "browser_navigate", url=f"{ALLOWED}/state?v=alice-private")
            bob_view = text_of(await call(bob, "browser_navigate", url=f"{ALLOWED}/state"))
            bob_snap = text_of(await call(bob, "browser_snapshot"))
            await call(alice, "browser_tabs", action="new", url=f"{ALLOWED}/two")
            bob_tabs = text_of(await call(bob, "browser_tabs", action="list"))
            await call(bob, "browser_navigate", url=f"{ALLOWED}/")
            alice_after = text_of(await call(alice, "browser_snapshot"))
            r["item8_g1"] = {
                "bob_sees_alice_cookie_and_storage": "alice-private" in bob_snap,
                "bob_snapshot": bob_snap[:600],
                "bob_tab_list_includes_alice_tab": "Two" in bob_tabs,
                "bob_tabs": bob_tabs[:600],
                "alice_page_changed_by_bob": "B1 home" in alice_after,
                "bob_navigate_head": bob_view[:300],
            }
            # Item 6: result sizes.
            await call(alice, "browser_navigate", url=f"{ALLOWED}/big")
            t0 = time.monotonic()
            big = await call(alice, "browser_snapshot")
            r["item6_big_snapshot"] = {
                "reply_bytes": len(json.dumps([c.model_dump(mode="json") for c in big.content])),
                "limit": MAX_RESULT_BYTES,
                "seconds": round(time.monotonic() - t0, 2),
            }
            shot = await call(alice, "browser_take_screenshot")
            r["item6_screenshot"] = {"types": [c.type for c in shot.content]}
            # Item 6: timeouts. The federation timeout is 20 s; ask the browser to wait 40 s.
            t0 = time.monotonic()
            try:
                await call(alice, "browser_wait_for", time=40)
                r["item6_timeout"] = {"error": None}
            except ToolError as exc:
                r["item6_timeout"] = {"error": str(exc)[:300], "after_seconds": round(time.monotonic() - t0, 1)}
            t0 = time.monotonic()
            try:
                nxt = await call(bob, "browser_tabs", action="list")
                r["item6_call_after_timeout"] = {"ok": True, "seconds": round(time.monotonic() - t0, 1), "text": text_of(nxt)[:200]}
            except ToolError as exc:
                r["item6_call_after_timeout"] = {"ok": False, "error": str(exc)[:300], "seconds": round(time.monotonic() - t0, 1)}
    gw_events = [json.loads(line) for line in (TMP / "gateway-audit.jsonl").read_text().splitlines()]
    ag_events = [json.loads(line) for line in (TMP / "agent-audit.jsonl").read_text().splitlines()]
    nav = [e for e in gw_events if e.get("tool") == "browser_navigate" and e["event"] == "requested"]
    r["audit"] = {
        "gateway_clients_for_navigate": sorted({e.get("client") for e in nav}),
        "gateway_event_keys": sorted(nav[0]) if nav else None,
        "agent_event_keys": sorted(next((e for e in ag_events if e.get("tool") == "browser_navigate"), {})),
        "agent_has_client_field": any("client" in e for e in ag_events if e.get("tool") == "browser_navigate"),
    }
    dump(B1 / "logs/item68_federation.json", r)
    print(json.dumps(r, indent=1)[:6000])


asyncio.run(main())
