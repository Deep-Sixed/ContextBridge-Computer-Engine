"""The dashboard's read-only Files page at /devices/files."""

from __future__ import annotations

import asyncio
import json
import os

import httpx
import pytest
from test_dashboard import public_key, sign_in
from test_oauth import PASSPHRASE, PUBLIC

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import build_router
from contextbridge.oauth import totp
from contextbridge.oauth.explorer import crumbs, join, separator, within
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore
from contextbridge.remote.hub import AgentHub
from contextbridge.remote.registry import DeviceRegistry


@pytest.fixture
def make_dash(policy, tmp_path):
    def _make(*, allow_scopes=(SCOPE_READ, SCOPE_WRITE), allow_devices=("*",)):
        store = OAuthStore(tmp_path / "state" / "oauth.json")
        store.set_owner(PASSPHRASE, totp.new_secret())
        registry = DeviceRegistry(tmp_path / "state" / "devices.json")
        registry.refresh()
        if registry.by_name("hermes") is None:
            registry.register("hermes", public_key(), [SCOPE_READ], {"hostname": "Hermes"})
        audit_path = tmp_path / "audit.jsonl"
        audit = ComputerAuditLog(audit_path, echo=False)
        hub = AgentHub(registry, audit)
        settings = RemoteSettings(
            public_url=PUBLIC, allow_scopes=allow_scopes, allow_devices=allow_devices,
            allowed_redirect_hosts=("chatgpt.com",), client_ip_header="CF-Connecting-IP",
        )
        server = create_remote_server(
            build_router(policy, audit=audit, hub=hub), audit=audit, settings=settings, store=store, registry=registry,
        )
        transport = httpx.ASGITransport(app=server.http_app())

        async def run(*paths: str, signed_in: bool = True) -> list[httpx.Response]:
            async with httpx.AsyncClient(transport=transport, base_url=PUBLIC) as http:
                if signed_in:
                    await sign_in(http, store)
                return [await http.get(p) for p in paths]

        def events() -> list[dict]:
            if not audit_path.exists():
                return []
            return [json.loads(line) for line in audit_path.read_text().splitlines() if line.strip()]

        return run, events

    return _make


def get(make_dash, *paths, **kw):
    run, events = make_dash(**{k: v for k, v in kw.items() if k != "signed_in"})
    pages = asyncio.run(run(*paths, signed_in=kw.get("signed_in", True)))
    return pages, events()


def q(path: str) -> str:
    from urllib.parse import quote

    return quote(path, safe="")


def file_events(events):
    return [e for e in events if e.get("listener") == "dashboard" or e.get("client") == "owner_dashboard"]


def test_signed_out_files_page_redirects_and_reads_nothing(make_dash, workspace):
    (page, view), events = get(
        make_dash, "/devices/files?device=local", f"/devices/files/view?device=local&path={q(str(workspace / 'docs' / 'notes.md'))}",
        signed_in=False,
    )
    assert page.status_code == 303 and view.status_code == 303
    assert not [e for e in events if e.get("tool") in ("list_directory", "read_file")]


def test_files_page_starts_at_the_readable_roots_and_lists_a_folder(make_dash, workspace):
    (start, folder), events = get(make_dash, "/devices/files", f"/devices/files?device=local&path={q(str(workspace))}")
    assert start.status_code == 200 and "Readable folders" in start.text and str(workspace) in start.text
    assert 'href="/devices/files"' in start.text and "Files</span>" in start.text  # in the sidebar
    assert "hermes" in start.text and 'title="hermes is offline"' in start.text  # offline: not a link
    assert folder.status_code == 200
    sep = "\\" if os.name == "nt" else "/"  # folders are shown with the device's own separator
    assert all(f"{name}{sep}</a>" in folder.text for name in ("docs", "src", "work"))
    # The device's policy hides denied entries; the page never sees them.
    rows = folder.text.split("Modified</span><span class=\"d\"></span></div>")[1].split('<div class="foot">')[0]
    assert ".env" not in rows and ".ssh" not in rows
    listed = [e for e in file_events(events) if e.get("tool") == "list_directory"]
    assert [e["event"] for e in listed] == ["requested", "started", "completed"]
    assert listed[0]["client"] == "owner_dashboard" and listed[0]["listener"] == "dashboard"
    assert listed[-1]["success"] is True and listed[-1]["device"] == "local"


def test_reading_a_file_shows_numbered_escaped_lines(make_dash, workspace):
    (workspace / "docs" / "x.html").write_text('<script>alert(1)</script>\n"quoted"\n', encoding="utf-8")
    (view,), events = get(make_dash, f"/devices/files/view?device=local&path={q(str(workspace / 'docs' / 'x.html'))}")
    assert view.status_code == 200
    assert "<script>alert(1)</script>" not in view.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in view.text
    assert '<span class="fx-ln">1</span>' in view.text and "Lines 1–2 of 2" in view.text
    read = [e for e in file_events(events) if e.get("tool") == "read_file"]
    assert read[-1]["event"] == "completed" and read[-1]["success"] is True


def test_long_files_page_by_two_hundred_lines(make_dash, workspace):
    (workspace / "docs" / "long.txt").write_text("".join(f"line {i}\n" for i in range(450)), encoding="utf-8")
    path = q(str(workspace / "docs" / "long.txt"))
    (first, second), _ = get(
        make_dash, f"/devices/files/view?device=local&path={path}", f"/devices/files/view?device=local&path={path}&offset=200",
    )
    assert "Lines 1–200 of 450" in first.text and "offset=200" in first.text and "line 199" in first.text
    assert "line 200\n" not in first.text
    assert "Lines 201–400 of 450" in second.text and "offset=400" in second.text and "Previous" in second.text


@pytest.mark.parametrize(
    "target",
    ["outside", "env", "ssh_key", "traversal"],
)
def test_paths_the_device_policy_refuses_are_refused_and_audited(make_dash, workspace, target):
    paths = {
        "outside": str(workspace.parent / "outside.txt"),
        "env": str(workspace / ".env"),
        "ssh_key": str(workspace / ".ssh" / "id_ed25519"),
        "traversal": str(workspace / "docs" / ".." / ".." / "outside.txt"),
    }
    (view,), events = get(make_dash, f"/devices/files/view?device=local&path={q(paths[target])}")
    assert view.status_code == 403
    assert "PRIVATE" not in view.text and "SECRET=1" not in view.text and "outside\n" not in view.text
    read = [e for e in file_events(events) if e.get("tool") == "read_file"]
    assert read[0]["event"] == "requested" and read[-1]["event"] == "denied"


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_symlinks_that_leave_the_root_or_reach_denied_files_are_refused(make_dash, workspace):
    (workspace / "docs" / "escape.txt").symlink_to(workspace.parent / "outside.txt")
    (workspace / "docs" / "key").symlink_to(workspace / ".ssh" / "id_ed25519")
    (workspace / "docs" / "outdir").symlink_to(workspace.parent, target_is_directory=True)
    (escape, key, outdir), _ = get(
        make_dash,
        f"/devices/files/view?device=local&path={q(str(workspace / 'docs' / 'escape.txt'))}",
        f"/devices/files/view?device=local&path={q(str(workspace / 'docs' / 'key'))}",
        f"/devices/files?device=local&path={q(str(workspace / 'docs' / 'outdir'))}",
    )
    assert escape.status_code == 403 and "outside\n" not in escape.text
    assert key.status_code == 403 and "PRIVATE" not in key.text
    assert outdir.status_code == 403 and "outside.txt" not in outdir.text.split("</nav>")[-1]


def test_no_read_scope_for_remote_use_means_no_files(make_dash, workspace):
    (start, view), events = get(
        make_dash, "/devices/files", f"/devices/files/view?device=local&path={q(str(workspace / 'docs' / 'notes.md'))}",
        allow_scopes=(SCOPE_WRITE,),
    )
    assert "No device lets the dashboard read files" in start.text
    assert view.status_code == 404 and "alpha" not in view.text
    assert not [e for e in events if e.get("tool") == "read_file"]


def test_devices_outside_remote_allow_devices_are_not_offered(make_dash, workspace):
    (start, view), _ = get(
        make_dash, "/devices/files", f"/devices/files/view?device=local&path={q(str(workspace / 'docs' / 'notes.md'))}",
        allow_devices=("hermes",),
    )
    assert str(workspace) not in start.text
    assert view.status_code == 404 and "alpha" not in view.text


def test_offline_device_is_reported_not_called(make_dash):
    (page,), events = get(make_dash, "/devices/files?device=hermes&path=/home")
    assert page.status_code == 409 and "hermes is offline" in page.text
    assert not [e for e in events if e.get("tool") == "list_directory"]


def test_unknown_device_is_refused(make_dash):
    (page,), _ = get(make_dash, "/devices/files?device=nope")
    assert page.status_code == 404 and "No readable device named" in page.text


def test_paths_and_breadcrumbs_for_posix_and_windows():
    assert separator("/home/a") == "/" and separator("C:\\Users") == "\\" and separator("D:") == "\\"
    assert join("/home/a", "b/c") == "/home/a/b/c" and join("/", "etc") == "/etc"
    assert join("C:\\Users", "a/b") == "C:\\Users\\a\\b" and join("C:\\", "x") == "C:\\x"
    assert crumbs("/home/a") == [("/", "/"), ("home", "/home"), ("a", "/home/a")]
    assert crumbs("C:\\Users\\a") == [("C:", "C:\\"), ("Users", "C:\\Users"), ("a", "C:\\Users\\a")]
    assert within("/home/a/b", ["/home/a"]) and within("/home/a", ["/home/a/"])
    assert not within("/home/ab", ["/home/a"]) and not within("/home", ["/home/a"])
    assert within("c:\\users\\A\\x", ["C:\\Users\\a"]) and not within("C:\\Users2", ["C:\\Users"])
