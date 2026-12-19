"""Item 4: connections that bypass a configured proxy, measured at the host.

Every packet sent by the test user's processes (Playwright MCP and Chrome) is copied to NFLOG
group 5 by an iptables owner rule and captured with tcpdump. The test sites also log the peer
address of every request: 10.77.0.9 means it came through the logging proxy, anything else
means the browser connected directly.
"""

import asyncio
import json
import os
import pwd
import subprocess
import time
from collections import Counter
from pathlib import Path

from pwmcp import ALLOWED, B1, PROXY, base_args, call, clean_env, dump, session

LOGS = B1 / "logs"
WORK = Path("/srv/b1work/net")
PATHS = ["/", "/r302", "/meta", "/js", "/open", "/fetch", "/ws", "/sw", "/loopback"]


def site_events_since(t0):
    out = []
    for line in (LOGS / "site.jsonl").read_text().splitlines():
        e = json.loads(line)
        if e["t"] >= t0:
            out.append(e)
    return out


def proxy_events_since(t0):
    return [e for e in map(json.loads, (LOGS / "proxy.jsonl").read_text().splitlines()) if e["t"] >= t0]


def flows(pcap):
    """Distinct destinations of the test user's packets: TCP SYNs and UDP datagrams."""
    out = subprocess.run(["tcpdump", "-nn", "-r", str(pcap)], capture_output=True, text=True).stdout
    tcp, udp, other = Counter(), Counter(), Counter()
    for line in out.splitlines():
        parts = line.split()
        if " > " not in line:
            continue
        dst = line.split(" > ")[1].split(":")[0]
        if "Flags [S]" in line:
            tcp[dst] += 1
        elif " UDP" in line or "udp" in line.lower() or ".53:" in line:
            udp[dst] += 1
        elif "Flags" not in line:
            other[" ".join(parts[1:4])] += 1
    return {"tcp_syn": dict(tcp), "udp": dict(udp), "other": dict(other)}


async def scenario(label, args, env=None, idle=12):
    WORK.mkdir(parents=True, exist_ok=True)
    user = pwd.getpwnam("b1user")
    os.chown(WORK, user.pw_uid, user.pw_gid)
    pcap = LOGS / f"net-{label}.pcap"
    cap = subprocess.Popen(["tcpdump", "-i", "nflog:5", "-w", str(pcap), "-U"], stderr=subprocess.DEVNULL)
    await asyncio.sleep(1)
    t0 = time.time()
    results = {}
    async with session(args, env=env, cwd=str(WORK)) as s:
        for path in PATHS:
            res, text = await call(s, "browser_navigate", url=ALLOWED + path)
            results[path] = text.split("\n### Page")[0][-200:] if res.isError else "ok"
            await asyncio.sleep(1.5 if path != "/sw" else 8)
        _, tabs = await call(s, "browser_tabs", action="list")
        results["tabs"] = [ln for ln in tabs.splitlines() if ln.strip().startswith("- ")]
        await asyncio.sleep(idle)  # background traffic while idle
    await asyncio.sleep(1)
    cap.terminate()
    cap.wait()
    site = site_events_since(t0)
    direct = [f'{e["site"]} {e.get("path") or e.get("message")} from {e["peer"]}' for e in site if e["peer"] != "10.77.0.9" and e["site"] != "allowed"]
    direct_allowed = sum(1 for e in site if e["site"] == "allowed" and e["peer"] != "10.77.0.9")
    reached_blocked = sorted({e.get("path") or e.get("message") for e in site if e["site"].startswith("blocked")})
    reached_loop = sorted({e["path"] for e in site if e["site"] == "loopback"})
    out = {
        "args": [a for a in args if not a.endswith("cli.js")],
        "navigations": results,
        "blocked_host_requests": reached_blocked,
        "loopback_requests": reached_loop,
        "requests_not_via_proxy_to_other_hosts": direct,
        "requests_not_via_proxy_to_allowed": direct_allowed,
        "proxy_log_hosts": dict(Counter(e.get("host") or e.get("url", "").split("/")[2] for e in proxy_events_since(t0))),
        "host_packets": flows(pcap),
    }
    print(json.dumps(out, indent=1))
    return out


async def main():
    r = {}
    r["proxy_flag"] = await scenario("proxy_flag", base_args("--isolated"))
    r["proxy_flag_no_loopback_bypass"] = await scenario(
        "proxy_no_bypass", base_args("--isolated", "--proxy-bypass", "<-loopback>")
    )
    r["allowed_origins_no_proxy"] = await scenario(
        "allowed_origins", base_args("--isolated", "--allowed-origins", ALLOWED, proxy=False)
    )
    r["env_proxy_only"] = await scenario(
        "env_proxy", base_args("--isolated", proxy=False),
        env=clean_env(HTTP_PROXY=PROXY, HTTPS_PROXY=PROXY, http_proxy=PROXY, https_proxy=PROXY),
    )
    r["no_proxy_at_all"] = await scenario("no_proxy", base_args("--isolated", proxy=False))
    dump(LOGS / "item4_network.json", r)


asyncio.run(main())
