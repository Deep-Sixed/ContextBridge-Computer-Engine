"""Drive the unmodified Playwright MCP server over stdio with the MCP Python SDK."""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

B1 = Path("/tmp/claude-0/s/125111865228/scratchpad/b1")
CLI = "/opt/b1/pw/node_modules/@playwright/mcp/cli.js"
# Chrome for Testing 158.0.8127.88 as shipped (the container's wrapper script is bypassed).
CHROME = "/opt/pw-browsers/chromium-1243/real/chrome-linux64/chrome"
PROXY = "http://127.0.0.1:3128"
USER = "b1user"
ALLOWED = "http://allowed.b1.test:8080"

PROXY_VARS = {k for k in os.environ if "proxy" in k.lower()}


def clean_env(**extra: str) -> dict[str, str]:
    """Environment without the container's proxy variables, plus ``extra``."""
    env = {k: v for k, v in os.environ.items() if k not in PROXY_VARS}
    env.update(extra)
    return env


def base_args(*extra: str, proxy: bool = True, headless: bool = True) -> list[str]:
    args = [CLI, "--executable-path", CHROME, "--browser", "chrome"]
    if headless:
        args.append("--headless")
    if proxy:
        args += ["--proxy-server", PROXY]
    return args + list(extra)


@contextlib.asynccontextmanager
async def session(args: list[str], *, env: dict[str, str] | None = None, cwd: str | None = None):
    # Run as the unprivileged test user so Chromium's sandbox works (it refuses to start as root).
    full = ["-u", USER, "--", "env", f"HOME=/home/{USER}", "node", *args]
    params = StdioServerParameters(command="runuser", args=full, env=env or clean_env(), cwd=cwd)
    async with stdio_client(params) as (read, write), ClientSession(read, write) as s:
        await s.initialize()
        yield s


async def call(s: ClientSession, tool: str, **arguments):
    result = await s.call_tool(tool, arguments)
    text = "\n".join(c.text for c in result.content if getattr(c, "type", "") == "text")
    return result, text


def dump(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
