"""Item 5 (and G7): what results and artifacts contain; where files go; paths outside the workspace."""

import asyncio
import json
import os
import pwd
from pathlib import Path

from pwmcp import ALLOWED, B1, base_args, call, dump, session

SECRETS = ["pw-SECRET-123", "hidden-SECRET-456", "4111111111111111", "typed-SECRET-789", "SECRET-in-console", "SECRET-in-exception"]
WORK = Path("/srv/b1work/content")
OUT = Path("/srv/b1work/content-out")


def found(text):
    return [s for s in SECRETS if s in text]


def blocks(result):
    return [{"type": c.type, **({"bytes": len(c.data)} if c.type == "image" else {"chars": len(getattr(c, "text", "") or "")})} for c in result.content]


async def main():
    user = pwd.getpwnam("b1user")
    for d in (WORK, OUT):
        d.mkdir(parents=True, exist_ok=True)
        os.chown(d, user.pw_uid, user.pw_gid)
    r = {}
    async with session(base_args("--isolated", "--output-dir", str(OUT)), cwd=str(WORK)) as s:
        res, text = await call(s, "browser_navigate", url=f"{ALLOWED}/form")
        r["navigate_form"] = {"secrets": found(text), "blocks": blocks(res), "text": text[:1500]}
        res, text = await call(s, "browser_snapshot")
        r["snapshot_form"] = {"secrets": found(text), "text": text[:1500]}
        # Type into the (pre-filled) password field, then snapshot again.
        ref = next((line.split("[ref=")[1].split("]")[0] for line in text.splitlines() if "Password" in line and "[ref=" in line), None)
        if ref:
            res, t2 = await call(s, "browser_type", element="Password", target=ref, ref=ref, text="typed-SECRET-789")
            r["type_password_result"] = {"secrets": found(t2), "text": t2[:800]}
            res, t3 = await call(s, "browser_snapshot")
            r["snapshot_after_type"] = {"secrets": found(t3)}
        res, text = await call(s, "browser_evaluate", function="() => [...document.querySelectorAll('input')].map(i => i.name + '=' + i.value).join(';')")
        r["evaluate_inputs"] = {"secrets": found(text), "text": text[:600]}
        res, text = await call(s, "browser_take_screenshot")
        r["screenshot_default"] = {"blocks": blocks(res), "text": text[:600]}
        res, text = await call(s, "browser_take_screenshot", filename="named.png")
        r["screenshot_named"] = {"text": text[:400]}
        res, text = await call(s, "browser_take_screenshot", filename="/tmp/b1-outside.png")
        r["screenshot_absolute_outside"] = {"text": text[:400], "is_error": res.isError, "exists": os.path.exists("/tmp/b1-outside.png")}
        res, text = await call(s, "browser_take_screenshot", filename="../escape.png")
        r["screenshot_dotdot"] = {"text": text[:400], "is_error": res.isError, "exists": (WORK.parent / "escape.png").exists()}
        res, text = await call(s, "browser_navigate", url=f"{ALLOWED}/console")
        r["navigate_console"] = {"secrets": found(text), "text": text[:1200]}
        res, text = await call(s, "browser_console_messages", level="debug")
        r["console_messages"] = {"secrets": found(text), "text": text[:1200]}
        res, text = await call(s, "browser_navigate", url=f"{ALLOWED}/state?v=tok&access_token=SECRET-TOKEN-in-url")
        res, text = await call(s, "browser_network_requests")
        r["network_requests"] = {"has_url_token": "SECRET-TOKEN-in-url" in text, "text": text[:1200]}
        res, text = await call(s, "browser_navigate", url="http://unreachable.b1.test:9/")
        r["navigate_error"] = {"is_error": res.isError, "text": text[:1200]}
        res, text = await call(s, "browser_navigate", url="file:///etc/hostname")
        r["navigate_file_url"] = {"is_error": res.isError, "text": text[:600]}
        res, text = await call(s, "browser_navigate", url=f"{ALLOWED}/download")
        res, text = await call(s, "browser_click", element="Get file", target="text=Get file", ref="e2")
        await asyncio.sleep(1.5)
        r["download_click"] = {"text": text[:1200]}
        res, text = await call(s, "browser_navigate", url=f"{ALLOWED}/upload")
        res, text = await call(s, "browser_click", element="file input", target="#f", ref="e2")
        r["upload_click"] = {"text": text[:600]}
        res, text = await call(s, "browser_file_upload", paths=["/etc/passwd"])
        r["file_upload_outside"] = {"is_error": res.isError, "text": text[:800]}
        res, text = await call(s, "browser_run_code_unsafe", code="async (page) => { return require('fs').readFileSync('/etc/hostname','utf8'); }")
        r["run_code_fs"] = {"is_error": res.isError, "text": text[:800]}
        res, text = await call(s, "browser_run_code_unsafe", code="async (page) => { return process.env.HOME + ' ' + typeof process; }")
        r["run_code_process"] = {"is_error": res.isError, "text": text[:800]}
        res, text = await call(s, "browser_navigate", url=f"{ALLOWED}/big")
        r["navigate_big"] = {"chars": len(text), "blocks": blocks(res)}
        res, text = await call(s, "browser_snapshot")
        r["snapshot_big"] = {"chars": len(text), "json_bytes": len(json.dumps([c.model_dump(mode='json') for c in res.content]))}
        res, text = await call(s, "browser_take_screenshot", fullPage=True)
        r["screenshot_big_fullpage"] = {"blocks": blocks(res), "text": text[:300]}
    files = []
    for root in (WORK, OUT, Path("/tmp")):
        for dirpath, _, names in os.walk(root):
            if dirpath.startswith("/tmp/claude-0") or "chromium" in dirpath or "playwright_" in dirpath:
                continue
            for n in names:
                p = os.path.join(dirpath, n)
                if "b1" in p or root != Path("/tmp"):
                    st = os.stat(p)
                    files.append({"path": p, "bytes": st.st_size, "mode": oct(st.st_mode & 0o777)})
    r["files_written"] = files
    dump(B1 / "logs/item5_content.json", r)
    for k, v in r.items():
        if k != "files_written":
            print(k, {kk: vv for kk, vv in v.items() if kk != "text"} if isinstance(v, dict) else v)
    print(json.dumps(files, indent=1)[:3000])


asyncio.run(main())
