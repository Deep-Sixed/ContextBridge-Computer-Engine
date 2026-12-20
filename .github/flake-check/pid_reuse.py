"""TEMPORARY (removed before merge): show, on a real Windows runner, how often each enumeration misses
a process that was just started, when pids are being reused."""

import subprocess
import sys
import time

import psutil

from contextbridge.computer import commands

ATTRS = ["pid", "ppid", "name", "username", "status", "create_time", "memory_info", "cmdline"]
ROUNDS = 300


def old() -> set[int]:  # the enumeration list_processes used before this fix
    return {p.info["pid"] for p in psutil.process_iter(ATTRS)}


def new() -> set[int]:
    return {row["pid"] for row in commands.list_processes(limit=100_000)["processes"]}


failed = False
for label, lister in (("process_iter (before)", old), ("list_processes (after)", new)):
    misses = reused = 0
    last_seen: set[int] = set()
    for _ in range(ROUNDS):
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        time.sleep(0.2)
        if child.pid in last_seen:
            reused += 1
        listed = lister()
        if child.pid not in listed:
            misses += 1
        last_seen = listed
        child.kill()
        child.wait()
    print(f"{label}: {misses} of {ROUNDS} new processes missing; {reused} got a pid the previous listing had shown")
    if lister is new and misses:
        failed = True
sys.exit(1 if failed else 0)
