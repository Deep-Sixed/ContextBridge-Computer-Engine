"""Item 7: memory, CPU and start time per instance with 1, 2 and 4 concurrent instances.

Each instance is its own Playwright MCP server (--isolated), as principal isolation would run them.
Memory is PSS (proportional set size), so shared pages are not double-counted across processes.
"""

import asyncio
import contextlib
import json
import os
import pwd
import statistics
import time
from pathlib import Path

import psutil

from pwmcp import ALLOWED, B1, base_args, call, dump, session

WORK = Path("/srv/b1work/res")


def tree_of_server(marker):
    """All processes (server and browser) whose command line contains the instance marker or descends from it."""
    roots = [p for p in psutil.process_iter(["cmdline"]) if marker in " ".join(p.info["cmdline"] or []) and "runuser" not in (p.info["cmdline"] or [""])[0]]
    procs = set()
    for r in roots:
        procs.add(r)
        with contextlib.suppress(psutil.Error):
            procs.update(r.children(recursive=True))
    return list(procs)


def measure(procs):
    pss = cpu = 0.0
    for p in procs:
        with contextlib.suppress(psutil.Error):
            pss += p.memory_full_info().pss
            t = p.cpu_times()
            cpu += t.user + t.system
    return pss / 2**20, cpu


async def instance(i, stack, results):
    work = WORK / f"i{i}"
    work.mkdir(parents=True, exist_ok=True)
    user = pwd.getpwnam("b1user")
    os.chown(work, user.pw_uid, user.pw_gid)
    t0 = time.monotonic()
    s = await stack.enter_async_context(session(base_args("--isolated", "--output-dir", str(work)), cwd=str(work)))
    t_server = time.monotonic() - t0
    await call(s, "browser_navigate", url=f"{ALLOWED}/form")
    t_first = time.monotonic() - t0
    await call(s, "browser_snapshot")
    results[i] = {"server_ready_s": round(t_server, 2), "first_navigation_done_s": round(t_first, 2), "marker": str(work)}
    return s


async def run(n):
    results = {}
    async with contextlib.AsyncExitStack() as stack:
        # Sessions are entered one after another (anyio cancel scopes must close in the task that opened them),
        # so start times are sequential, not concurrent.
        sessions = [await instance(i, stack, results) for i in range(n)]
        await asyncio.sleep(3)
        for i in range(n):
            procs = tree_of_server(f"--output-dir {results[i]['marker']}")
            mem, cpu = measure(procs)
            results[i].update({"processes": len(procs), "pss_mib": round(mem, 1), "cpu_s": round(cpu, 2)})
        # a short burst of work on every instance at once
        t0 = time.monotonic()
        await asyncio.gather(*(call(s, "browser_navigate", url=f"{ALLOWED}/two") for s in sessions))
        burst = time.monotonic() - t0
    rows = list(results.values())
    return {
        "instances": n,
        "per_instance": rows,
        "mean_pss_mib": round(statistics.mean(r["pss_mib"] for r in rows), 1),
        "total_pss_mib": round(sum(r["pss_mib"] for r in rows), 1),
        "mean_start_to_first_navigation_s": round(statistics.mean(r["first_navigation_done_s"] for r in rows), 2),
        "concurrent_navigation_s": round(burst, 2),
    }


async def main():
    host = {"cpus": psutil.cpu_count(), "mem_total_mib": round(psutil.virtual_memory().total / 2**20)}
    out = {"host": host}
    for n in (1, 2, 4):
        out[str(n)] = await run(n)
        print(n, {k: v for k, v in out[str(n)].items() if k != "per_instance"})
        await asyncio.sleep(2)
    dump(B1 / "logs/item7_resources.json", out)
    print(json.dumps(host))


asyncio.run(main())
