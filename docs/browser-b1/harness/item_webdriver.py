import asyncio, json, os, pwd
from pathlib import Path
from pwmcp import ALLOWED, B1, base_args, call, dump, session
WORK = Path("/srv/b1work/wd")
async def probe(extra):
    async with session(base_args("--isolated", *extra), cwd=str(WORK)) as s:
        await call(s, "browser_navigate", url=f"{ALLOWED}/")
        _, t = await call(s, "browser_evaluate", function="() => String(navigator.webdriver) + ' ' + navigator.userAgent")
        return t.split("\n")[1]
async def main():
    u = pwd.getpwnam("b1user"); WORK.mkdir(parents=True, exist_ok=True); os.chown(WORK, u.pw_uid, u.pw_gid)
    cfg = WORK / "config.json"
    # Any --disable-blink-features switch stops Playwright MCP adding AutomationControlled; XSLT is a harmless one.
    cfg.write_text(json.dumps({"browser": {"launchOptions": {"args": ["--disable-blink-features=XSLT"]}}}))
    out = {"default": await probe([]), "config_override": await probe(["--config", str(cfg)])}
    dump(B1 / "logs/item_webdriver.json", out); print(json.dumps(out, indent=1))
asyncio.run(main())
