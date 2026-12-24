"""The pages of an admin session (``admin_records.py``): the Files page, on the devices the session names, under
``/admin/devices/files``. Commands, the screen and the managed browser are not offered."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import Any

from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from .dashboard import OwnerDashboard
from .dashboard_view import esc, hidden
from .logo import logo


class AdminFiles(OwnerDashboard):
    """The Files page on the devices of one admin session. Built for each request, for that session."""

    def __init__(self, *, console: OwnerDashboard, record: dict[str, Any] | None, **options: Any) -> None:
        super().__init__(**options)
        self.base = "/admin"
        self._console, self._record = console, record

    @staticmethod
    def names(routes: Iterable[Route]) -> list[tuple[str, str, list[str]]]:
        """(path, method name, HTTP methods) of what a session opens."""
        return [
            ("/admin" + r.path, r.endpoint.__name__, sorted((r.methods or set()) - {"HEAD"}))
            for r in routes if r.path.startswith("/devices/files") and r.endpoint.__name__ != "_transfer_script"
        ]

    def _session(self, request: Request) -> dict[str, Any] | None:
        """The admin must be signed in to the dashboard too: the session's own cookie is not enough."""
        return self._console._session(request) if self._record is not None else None

    def _signed_out(self) -> Response:
        return RedirectResponse("/devices/accounts", status_code=303)

    def _log(self, event: str, **fields: Any) -> None:
        super()._log(event, admin_session=self._record["id"] if self._record else None, **fields)

    def _screen(
        self, request: Request, session: dict[str, Any], current: str, content: str, *, status: int = 200,
        title: str = "", notice: str = "", error: str = "", scripts: tuple[str, ...] = (),
    ) -> Response:
        assert self._record is not None
        until = datetime.fromtimestamp(self._record["expires_at"], timezone.utc)
        flash = "".join([
            f'<div class="note note-ok" role="status">{esc(notice)}</div>' if notice else "",
            f'<div class="note note-warn" role="alert">{esc(error)}</div>' if error else "",
        ])
        body = f"""<div class="app"><aside class="side">
 <div class="brand">{logo(30)}<div><b>ContextBridge</b><span>Admin session</span></div></div>
 <nav class="nav" aria-label="Admin session"><a href="/devices/files" aria-current="page"><span class="label">Files</span></a>
 </nav></aside><main><div class="content">
<div class="note note-warn row wrap" style="justify-content:space-between"><span class="grow">You are on <b>{esc(self.email)}</b>'s devices as
site admin until {until:%H:%M} UTC. They see this session, and every action is logged.</span>
<form method="post" action="/admin/end">{self._csrf(session)}{hidden("id", self._record["id"])}
<button class="btn btn-secondary btn-sm">End session</button></form></div>{flash}{content}</div></main></div>"""
        return self._render(request, body, status=status, title=title or "Admin session", scripts=scripts)


def serve_admin_files(console: OwnerDashboard, make: Callable[[dict[str, Any] | None], AdminFiles]) -> list[Route]:
    """The routes of admin sessions. ``make`` builds the pages of one, on every request."""

    def page(name: str) -> Callable[[Request], Any]:
        async def serve(request: Request) -> Response:
            return await getattr(make(console.admin_session(request)), name)(request)

        return serve

    return [Route(path, page(name), methods=methods) for path, name, methods in AdminFiles.names(console.routes())]
