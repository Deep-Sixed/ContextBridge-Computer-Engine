"""Browser command line under Playwright MCP (control channel, default switches), and a service-worker run."""
import asyncio, json, os, pwd, time
from pathlib import Path
import psutil
from pwmcp import ALLOWED, B1, base_args, call, dump, session

WORK = Path("/srv/b1work/cmd")

async def main():
    u = pwd.getpwnam("b1user"); WORK.mkdir(parents=True, exist_ok=True); os.chown(WORK, u.pw_uid, u.pw_gid)
    cfg = WORK / "config.json"
    cfg.write_text(json.dumps({"browser": {"launchOptions": {"args": [f"--unsafely-treat-insecure-origin-as-secure={ALLOWED}"]}}}))
    out = {}
    async with session(base_args("--isolated", "--config", str(cfg)), cwd=str(WORK)) as s:
        await call(s, "browser_navigate", url=f"{ALLOWED}/")
        main = [p for p in psutil.process_iter(["cmdline", "username"]) if (p.info["cmdline"] or [""])[0].endswith("chrome-linux64/chrome") and not any(a.startswith("--type=") for a in p.info["cmdline"])]
        out["browser_cmdline"] = main[0].info["cmdline"][1:] if main else None
        out["browser_fds"] = sorted({os.readlink(f"/proc/{main[0].pid}/fd/{fd}") for fd in ("3", "4") if os.path.exists(f"/proc/{main[0].pid}/fd/{fd}")}) if main else None
        t0 = time.time()
        _, text = await call(s, "browser_navigate", url=f"{ALLOWED}/sw")
        await asyncio.sleep(2)
        _, title = await call(s, "browser_evaluate", function="() => document.title")
        out["sw_title"] = title.split("\n")[1] if "\n" in title else title
        await call(s, "browser_navigate", url=f"{ALLOWED}/two")
        await call(s, "browser_close")
        await asyncio.sleep(10)
        out["sw_requests_after_page_closed"] = [ (json.loads(l)["path"], json.loads(l)["peer"]) for l in (B1/"logs/site.jsonl").read_text().splitlines() if json.loads(l)["t"] >= t0 and "via-sw" in json.loads(l).get("path","")]
    dump(B1 / "logs/item3b_cmdline.json", out)
    print(json.dumps(out, indent=1))

asyncio.run(main())
