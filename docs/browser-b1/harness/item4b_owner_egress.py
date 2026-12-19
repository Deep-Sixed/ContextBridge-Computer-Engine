"""Item 4 supplement (observation only, not B3-E): with per-user firewall rules that allow the test user
to open TCP connections only to the proxy, does a browser launched WITHOUT any proxy setting reach anything?"""
import asyncio, json
from item4_network import scenario, LOGS
from pwmcp import base_args, dump

async def main():
    r = await scenario("owner_egress_no_proxy", base_args("--isolated", proxy=False), idle=5)
    dump(LOGS / "item4b_owner_egress.json", r)

asyncio.run(main())
