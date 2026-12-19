"""Item 5 follow-up: run_code reach, downloads, network request lists, image responses."""

import asyncio
import os
import pwd
from pathlib import Path

from pwmcp import ALLOWED, B1, base_args, call, dump, session

WORK = Path("/srv/b1work/content2")


async def main():
    user = pwd.getpwnam("b1user")
    WORK.mkdir(parents=True, exist_ok=True)
    os.chown(WORK, user.pw_uid, user.pw_gid)
    r = {}
    async with session(base_args("--isolated"), cwd=str(WORK)) as s:
        await call(s, "browser_navigate", url=f"{ALLOWED}/")
        for label, code in {
            "fs": "async (page) => require('fs').readFileSync('/etc/hostname','utf8')",
            "process": "async (page) => typeof process + ' ' + (globalThis.process && process.env && process.env.HOME)",
            "import": "async (page) => { const m = await import('node:fs'); return m.readFileSync('/etc/hostname','utf8'); }",
            "context_new_page": "async (page) => { const p = await page.context().newPage(); await p.goto('http://blocked.b1.test:8080/via-run-code'); return p.url(); }",
        }.items():
            res, text = await call(s, "browser_run_code_unsafe", code=code)
            r[f"run_code_{label}"] = {"is_error": res.isError, "text": text[:700]}
        await call(s, "browser_navigate", url=f"{ALLOWED}/download")
        _, snap = await call(s, "browser_snapshot")
        ref = next((ln.split("[ref=")[1].split("]")[0] for ln in snap.splitlines() if "Get file" in ln and "[ref=" in ln), "e2")
        res, text = await call(s, "browser_click", element="Get file", target=ref, ref=ref)
        await asyncio.sleep(2)
        r["download"] = {"text": text[:900]}
        await call(s, "browser_navigate", url=f"{ALLOWED}/state?v=tok&access_token=SECRET-TOKEN-in-url")
        await call(s, "browser_navigate", url=f"{ALLOWED}/fetch")
        res, text = await call(s, "browser_network_requests", all=True, static=True)
        r["network_requests_all"] = {"has_url_token": "SECRET-TOKEN-in-url" in text, "text": text[:1500]}
    async with session(base_args("--isolated", "--image-responses", "omit"), cwd=str(WORK)) as s:
        await call(s, "browser_navigate", url=f"{ALLOWED}/")
        res, text = await call(s, "browser_take_screenshot")
        r["screenshot_image_omit"] = {"types": [c.type for c in res.content], "text": text[:300]}
    files = sorted(str(p) for p in WORK.rglob("*"))
    r["files"] = files
    dump(B1 / "logs/item5b.json", r)
    for k, v in r.items():
        print("==", k, v if k == "files" else {kk: vv for kk, vv in v.items() if kk != "text"})
        if isinstance(v, dict) and "text" in v:
            print("   ", v["text"][:600].replace("\n", "\n    "))


asyncio.run(main())
