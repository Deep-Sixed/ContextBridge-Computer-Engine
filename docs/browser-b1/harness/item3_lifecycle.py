"""Item 3: process and profile lifecycle; also the browser control channel (pipe or TCP port).

For each mode (persistent default, --isolated, explicit --user-data-dir) and each ending (clean
client disconnect, SIGKILL of the server): which processes start, their command lines, listening
sockets, what is written on disk, and what remains afterwards.
"""

import asyncio
import os
import pwd
import signal
import subprocess
import time
from pathlib import Path

import psutil

from pwmcp import ALLOWED, B1, base_args, call, dump, session

WATCH = [Path("/tmp"), Path("/home/b1user"), Path("/dev/shm"), Path("/srv/b1work")]


def files_newer_than(marker: float):
    found = []
    for root in WATCH:
        for dirpath, dirnames, filenames in os.walk(root):
            if "/tmp/claude-0" in dirpath and True:
                dirnames[:] = []
                continue
            if "/.npm" in dirpath or "/.cache/pip" in dirpath:
                continue
            for name in filenames + dirnames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if st.st_mtime >= marker or st.st_ctime >= marker:
                    found.append(p)
    return found


def summarize(paths):
    """Collapse to top-level created entries (directories counted, not listed)."""
    tops = {}
    for p in sorted(paths):
        parts = Path(p).parts
        key = str(Path(*parts[:4])) if len(parts) > 4 else p
        tops[key] = tops.get(key, 0) + 1
    return tops


def browser_procs():
    out = []
    for p in psutil.process_iter(["pid", "ppid", "name", "cmdline", "username"]):
        cmd = p.info["cmdline"] or []
        if cmd and ("chrome" in cmd[0] or "cli.js" in " ".join(cmd[:3])):
            out.append(p)
    return out


def listening(pids):
    res = subprocess.run(["ss", "-ltnpH"], capture_output=True, text=True).stdout.splitlines()
    return [line for line in res if any(f"pid={pid}," in line for pid in pids)]


def describe(procs):
    main = [p for p in procs if p.info["cmdline"] and "--type=" not in " ".join(p.info["cmdline"]) and "chrome" in p.info["cmdline"][0]]
    flags = []
    for p in main:
        flags = [a for a in p.info["cmdline"] if a.startswith(("--remote-debugging", "--user-data-dir", "--proxy", "--headless", "--no-sandbox", "--disable-dev-shm", "--enable-automation"))]
    return {
        "count": len(procs),
        "types": sorted({next((a.split("=")[1] for a in (p.info["cmdline"] or []) if a.startswith("--type=")), "browser" if "chrome" in (p.info["cmdline"] or [""])[0] else "node") for p in procs}),
        "browser_flags": flags,
        "users": sorted({p.info["username"] for p in procs}),
    }


async def run(mode_args, ending, label):
    work = Path("/srv/b1work") / label
    work.mkdir(parents=True, exist_ok=True)
    user = pwd.getpwnam("b1user")
    os.chown(work, user.pw_uid, user.pw_gid)
    before = {p.pid for p in browser_procs()}
    marker = time.time() - 0.01
    result = {"mode": mode_args, "ending": ending}
    server_pid = None
    try:
        async with session(base_args(*mode_args), cwd=str(work)) as s:
            _, text = await call(s, "browser_navigate", url=f"{ALLOWED}/state?v={label}")
            result["navigate_text_head"] = text[:400]
            procs = [p for p in browser_procs() if p.pid not in before]
            result["while_running"] = describe(procs)
            result["listening_sockets"] = listening([p.pid for p in procs])
            node = [p for p in procs if "cli.js" in " ".join(p.info["cmdline"] or [])]
            server_pid = node[0].pid if node else None
            result["files_while_running"] = summarize(files_newer_than(marker))
            if ending == "sigkill" and server_pid:
                os.kill(server_pid, signal.SIGKILL)
                await asyncio.sleep(1)
                raise RuntimeError("killed")
    except BaseException as exc:  # noqa: BLE001
        if ending != "sigkill":
            raise
        result["after_kill_error"] = type(exc).__name__
    await asyncio.sleep(3)
    left = [p for p in browser_procs() if p.pid not in before]
    result["left_running_after_3s"] = describe(left) if left else None
    result["files_remaining"] = summarize([p for p in files_newer_than(marker) if os.path.exists(p)])
    for p in left:  # clean up for the next run
        try:
            p.kill()
        except psutil.Error:
            pass
    return result


async def main():
    udd = "/srv/b1work/explicit-profile"
    runs = {}
    for label, args in {"default": [], "isolated": ["--isolated"], "explicit": ["--user-data-dir", udd]}.items():
        for ending in ("clean", "sigkill"):
            name = f"{label}-{ending}"
            runs[name] = await run(args, ending, name)
            print(name, runs[name]["while_running"], runs[name]["listening_sockets"], "LEFT:", runs[name]["left_running_after_3s"])
    dump(B1 / "logs/item3_lifecycle.json", runs)


asyncio.run(main())
