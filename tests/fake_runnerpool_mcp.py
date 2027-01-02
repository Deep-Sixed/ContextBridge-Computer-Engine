"""A stdio MCP server with the tool names of ``runnerpoold mcp``, for the runnerpool:read tests.

It also offers one tool RunnerPool does not have, ``start_worker``, standing for a later release that
adds one: the device's ``tools`` list must keep it out.
"""

from __future__ import annotations

import os

from fastmcp import FastMCP

server = FastMCP("runnerpool")
READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def _plain(name: str):
    def tool() -> dict:
        return {"tool": name, "pid": os.getpid()}

    return tool


for _name in ("list_backends", "get_pool_capacity", "get_pool_status", "get_queue_status", "start_worker"):
    server.tool(_plain(_name), name=_name, description=_name, annotations=READ_ONLY)


@server.tool(annotations=READ_ONLY)
def list_workers(pool: str | None = None, state: str | None = None) -> dict:
    """The pool's workers."""
    return {"tool": "list_workers", "pool": pool, "state": state}


@server.tool(annotations=READ_ONLY)
def get_worker_health(worker: str) -> dict:
    """One worker's health."""
    return {"tool": "get_worker_health", "worker": worker}


@server.tool(annotations=READ_ONLY)
def get_worker_logs(worker: str, lines: int = 100) -> dict:
    """One worker's logs."""
    return {"tool": "get_worker_logs", "worker": worker, "lines": lines}


if __name__ == "__main__":
    server.run(show_banner=False)
