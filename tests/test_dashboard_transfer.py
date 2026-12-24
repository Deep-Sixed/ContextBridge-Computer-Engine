"""Downloads and uploads on the dashboard's Files page, through the device's transfer tools."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
from urllib.parse import quote

import httpx
import pytest
from test_dashboard import sign_in
from test_oauth import PASSPHRASE, PUBLIC

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.dispatch import TRANSFER_READ_TOOLS, TRANSFER_WRITE_TOOLS
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import build_router
from contextbridge.oauth import totp
from contextbridge.oauth.explorer import (
    ExplorerError,
    content_disposition,
    parse_range,
    safe_name,
)
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore
from contextbridge.remote.hub import AgentHub
from contextbridge.remote.registry import DeviceRegistry


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def make_dash(make_policy, tmp_path):
    def _make(*, allow_scopes=(SCOPE_READ, SCOPE_WRITE), strip_transfer_tools=False, chunk=64 * 1024):
        policy = make_policy(filesystem={"max_read_bytes": chunk, "max_write_bytes": chunk})
        store = OAuthStore(tmp_path / "state" / "oauth.json")
        store.set_owner(PASSPHRASE, totp.new_secret())
        registry = DeviceRegistry(tmp_path / "state" / "devices.json")
        registry.refresh()
        audit_path = tmp_path / "audit.jsonl"
        audit = ComputerAuditLog(audit_path, echo=False)
        router = build_router(policy, audit=audit, hub=AgentHub(registry, audit))
        if strip_transfer_tools:  # an agent from before the transfer tools
            original = router.describe

            def describe(devices=None, account="admin"):
                rows = original(devices, account)
                for row in rows:
                    row["tools"] = [t for t in row.get("tools", []) if t not in TRANSFER_READ_TOOLS | TRANSFER_WRITE_TOOLS]
                return rows

            router.describe = describe
            router.local.tools = router.local.tools - TRANSFER_READ_TOOLS - TRANSFER_WRITE_TOOLS
        settings = RemoteSettings(
            public_url=PUBLIC, allow_scopes=allow_scopes, allow_devices=("*",),
            allowed_redirect_hosts=("chatgpt.com",), client_ip_header="CF-Connecting-IP",
        )
        server = create_remote_server(router, audit=audit, settings=settings, store=store, registry=registry)
        transport = httpx.ASGITransport(app=server.http_app())

        class D:
            def client(self):
                return httpx.AsyncClient(transport=transport, base_url=PUBLIC)

            async def signed_in(self, http):
                await sign_in(http, store)
                return http

            def events(self):
                text = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""
                return text, [json.loads(line) for line in text.splitlines() if line.strip()]

        return D()

    return _make


def run(coro):
    return asyncio.run(coro)


def q(path) -> str:
    return quote(str(path), safe="")


async def csrf_of(http, workspace) -> str:
    page = await http.get(f"/devices/files?device=local&path={q(workspace / 'work')}")
    return re.search(r'data-csrf="([^"]+)"', page.text).group(1)


async def upload(http, csrf, workspace, name, data, *, chunk=64 * 1024, overwrite=False, digest=None):
    folder = str(workspace / "work")
    headers = {"X-CSRF-Token": csrf}
    begun = await http.post(
        "/devices/files/upload/begin", headers=headers,
        data={"device": "local", "dir": folder, "name": name, "size": len(data), **({"overwrite": "yes"} if overwrite else {})},
    )
    if begun.status_code != 200:
        return begun
    tid = begun.json()["transfer_id"]
    for start in range(0, len(data), chunk):
        piece = data[start:start + chunk]
        sent = await http.post(
            "/devices/files/upload/chunk", headers=headers, content=piece,
            params={"device": "local", "transfer": tid, "offset": start, "sha256": sha(piece)},
        )
        assert sent.status_code == 200, sent.text
    return await http.post(
        "/devices/files/upload/commit", headers=headers,
        data={"device": "local", "transfer": tid, "sha256": digest or sha(data)},
    )


# ------------------------------------------------------------------ downloads


def test_download_streams_any_file_with_its_checksum(make_dash, workspace):
    data = os.urandom(200_000)  # several 64 KiB chunks
    (workspace / "docs" / "photo.jpg").write_bytes(data)
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return await http.get(f"/devices/files/download?device=local&path={q(workspace / 'docs' / 'photo.jpg')}")

    got = run(go())
    assert got.status_code == 200 and got.content == data
    h = got.headers
    assert h["content-type"] == "application/octet-stream" and h["x-content-type-options"] == "nosniff"
    assert h["content-disposition"].startswith('attachment; filename="photo.jpg"')
    assert h["content-length"] == str(len(data)) and h["accept-ranges"] == "bytes"
    assert h["etag"] == f'"sha256-{sha(data)}"'
    assert h["repr-digest"] == f"sha-256=:{base64.b64encode(hashlib.sha256(data).digest()).decode()}:"
    assert "sandbox" in h["content-security-policy"]
    text, events = dash.events()
    assert base64.b64encode(data[:48]).decode() not in text  # no contents in the audit log
    done = [e for e in events if e["event"] == "dashboard_download_completed"]
    assert done and done[-1]["verified"] is True and done[-1]["sha256"] == sha(data) and done[-1]["bytes"] == len(data)
    reads = [e for e in events if e.get("tool") == "read_file_bytes" and e["event"] == "requested"]
    assert reads and all(e["client"] == "owner_dashboard" for e in reads)


def test_download_resumes_with_range_requests(make_dash, workspace):
    data = os.urandom(150_000)
    target = workspace / "docs" / "movie.mp4"
    target.write_bytes(data)
    dash = make_dash()
    url = f"/devices/files/download?device=local&path={q(target)}"
    etag = f'"sha256-{sha(data)}"'

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return [
                await http.get(url, headers={"Range": "bytes=100000-"}),
                await http.get(url, headers={"Range": "bytes=10-19"}),
                await http.get(url, headers={"Range": "bytes=-5"}),
                await http.get(url, headers={"Range": "bytes=100000-", "If-Range": etag}),
                await http.get(url, headers={"Range": "bytes=100000-", "If-Range": '"sha256-old"'}),
                await http.get(url, headers={"Range": "bytes=999999-"}),
            ]

    tail, middle, suffix, same, changed, past = run(go())
    assert tail.status_code == 206 and tail.content == data[100000:]
    assert tail.headers["content-range"] == f"bytes 100000-{len(data) - 1}/{len(data)}"
    assert middle.status_code == 206 and middle.content == data[10:20]
    assert suffix.status_code == 206 and suffix.content == data[-5:]
    assert same.status_code == 206 and same.content == data[100000:]
    assert changed.status_code == 200 and changed.content == data  # file changed: the whole file again
    assert past.status_code == 416 and past.headers["content-range"] == f"bytes */{len(data)}"


@pytest.mark.parametrize("where", ["outside", "env", "key"])
def test_downloads_outside_the_policy_are_refused(make_dash, workspace, where):
    path = {"outside": workspace.parent / "outside.txt", "env": workspace / ".env", "key": workspace / ".ssh" / "id_ed25519"}[where]
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return await http.get(f"/devices/files/download?device=local&path={q(path)}")

    got = run(go())
    assert got.status_code == 403 and "PRIVATE" not in got.text and "SECRET" not in got.text and "outside\n" not in got.text
    assert "content-disposition" not in got.headers


def test_signed_out_downloads_and_uploads_get_nothing(make_dash, workspace):
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            download = await http.get(f"/devices/files/download?device=local&path={q(workspace / 'docs' / 'notes.md')}")
            begin = await http.post("/devices/files/upload/begin", data={"device": "local", "dir": str(workspace / "work"), "name": "x", "size": 1})
            return download, begin

    download, begin = run(go())
    assert download.status_code == 303 and b"alpha" not in download.content
    assert begin.status_code == 401
    assert list((workspace / "work").iterdir()) == []


def test_html_downloads_are_never_rendered(make_dash, workspace):
    (workspace / "docs" / "page.html").write_text("<script>alert(document.cookie)</script>", encoding="utf-8")
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return await http.get(f"/devices/files/download?device=local&path={q(workspace / 'docs' / 'page.html')}")

    got = run(go())
    assert got.headers["content-type"] == "application/octet-stream"
    assert got.headers["content-disposition"].startswith("attachment")


def test_binary_files_offer_a_download_instead_of_text(make_dash, workspace):
    (workspace / "docs" / "tool.exe").write_bytes(b"MZ\x90\x00\x00\x00" + os.urandom(500))
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return await http.get(f"/devices/files/view?device=local&path={q(workspace / 'docs' / 'tool.exe')}")

    page = run(go())
    assert page.status_code == 200 and "not text" in page.text and "/devices/files/download?" in page.text


# ------------------------------------------------------------------ uploads


def test_upload_round_trip_through_the_dashboard(make_dash, workspace):
    data = os.urandom(150_000)
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            return await upload(http, csrf, workspace, "archive.zip", data)

    done = run(go())
    assert done.status_code == 200, done.text
    assert done.json()["sha256"] == sha(data) and done.json()["replaced"] is False
    assert (workspace / "work" / "archive.zip").read_bytes() == data
    text, events = dash.events()
    assert base64.b64encode(data[:48]).decode() not in text
    assert any(e.get("tool") == "upload_commit" and e["event"] == "completed" and e.get("client") == "owner_dashboard" for e in events)


def test_uploads_need_the_csrf_header(make_dash, workspace):
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return [
                await http.post("/devices/files/upload/begin", data={"device": "local", "dir": str(workspace / "work"), "name": "x.bin", "size": 1}),
                await http.post(
                    "/devices/files/upload/begin", headers={"X-CSRF-Token": "forged"},
                    data={"device": "local", "dir": str(workspace / "work"), "name": "x.bin", "size": 1},
                ),
            ]

    missing, forged = run(go())
    assert missing.status_code == 403 and forged.status_code == 403
    assert list((workspace / "work").iterdir()) == []


def test_replacing_a_file_needs_explicit_overwrite(make_dash, workspace):
    (workspace / "work" / "report.pdf").write_bytes(b"old")
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            first = await upload(http, csrf, workspace, "report.pdf", b"new")
            second = await upload(http, csrf, workspace, "report.pdf", b"new", overwrite=True)
            return first, second

    first, second = run(go())
    assert first.status_code == 409 and first.json()["exists"] is True
    assert second.status_code == 200 and second.json()["replaced"] is True
    assert (workspace / "work" / "report.pdf").read_bytes() == b"new"


def test_a_checksum_mismatch_leaves_the_destination_alone(make_dash, workspace):
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            return await upload(http, csrf, workspace, "bad.bin", os.urandom(1000), digest="0" * 64)

    done = run(go())
    assert done.status_code == 422 and "SHA-256" in done.json()["error"]
    assert not (workspace / "work" / "bad.bin").exists()
    assert [p for p in (workspace / "work").iterdir()] == []


@pytest.mark.parametrize("name", ["../escape.bin", "a/b.bin", "a\\b.bin", "..", "", "x\x00y"])
def test_upload_names_are_single_path_components(make_dash, workspace, name):
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            return await http.post(
                "/devices/files/upload/begin", headers={"X-CSRF-Token": csrf},
                data={"device": "local", "dir": str(workspace / "work"), "name": name, "size": 1},
            )

    assert run(go()).status_code == 400
    assert not (workspace / "escape.bin").exists() and not (workspace.parent / "escape.bin").exists()


@pytest.mark.parametrize("folder", ["docs", ".."])
def test_uploads_outside_writable_roots_are_refused(make_dash, workspace, folder):
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            return await http.post(
                "/devices/files/upload/begin", headers={"X-CSRF-Token": csrf},
                data={"device": "local", "dir": str(workspace / folder), "name": "planted.bin", "size": 1},
            )

    got = run(go())
    assert got.status_code == 422 and "roots" in got.json()["error"]
    assert not (workspace / "docs" / "planted.bin").exists() and not (workspace.parent / "planted.bin").exists()


def test_oversized_chunks_are_refused_before_reaching_the_device(make_dash, workspace):
    from contextbridge.oauth import explorer

    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            return await http.post(
                "/devices/files/upload/chunk", headers={"X-CSRF-Token": csrf},
                params={"device": "local", "transfer": "0" * 32, "offset": 0},
                content=b"x" * (explorer.MAX_UPLOAD_CHUNK + 1),
            )

    assert run(go()).status_code == 413


def test_an_interrupted_dashboard_upload_resumes(make_dash, workspace):
    data = os.urandom(64 * 1024 * 3)
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            headers = {"X-CSRF-Token": csrf}
            begun = await http.post(
                "/devices/files/upload/begin", headers=headers,
                data={"device": "local", "dir": str(workspace / "work"), "name": "big.bin", "size": len(data)},
            )
            tid = begun.json()["transfer_id"]
            await http.post(
                "/devices/files/upload/chunk", headers=headers, content=data[: 64 * 1024],
                params={"device": "local", "transfer": tid, "offset": 0},
            )
        # The browser is closed; a new session (signed in again) asks how far the upload got.
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            headers = {"X-CSRF-Token": csrf}
            status = (await http.post("/devices/files/upload/status", headers=headers, data={"device": "local", "transfer": tid})).json()
            for start in range(status["received"], len(data), 64 * 1024):
                await http.post(
                    "/devices/files/upload/chunk", headers=headers, content=data[start:start + 64 * 1024],
                    params={"device": "local", "transfer": tid, "offset": start},
                )
            done = await http.post("/devices/files/upload/commit", headers=headers, data={"device": "local", "transfer": tid, "sha256": sha(data)})
            return status, done

    status, done = run(go())
    assert status["received"] == 64 * 1024 and status["complete"] is False
    assert done.status_code == 200 and (workspace / "work" / "big.bin").read_bytes() == data


def test_cancel_through_the_dashboard_removes_only_the_staging_file(make_dash, workspace):
    (workspace / "work" / "sibling.txt").write_text("keep", encoding="utf-8")
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            csrf = await csrf_of(http, workspace)
            headers = {"X-CSRF-Token": csrf}
            begun = await http.post(
                "/devices/files/upload/begin", headers=headers,
                data={"device": "local", "dir": str(workspace / "work"), "name": "gone.bin", "size": 10},
            )
            return await http.post("/devices/files/upload/cancel", headers=headers, data={"device": "local", "transfer": begun.json()["transfer_id"]})

    assert run(go()).json()["cancelled"] is True
    assert sorted(p.name for p in (workspace / "work").iterdir()) == ["sibling.txt"]


# ------------------------------------------------------------------ authorization and capability


def test_without_remote_write_scope_there_is_no_upload(make_dash, workspace):
    dash = make_dash(allow_scopes=(SCOPE_READ,))

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            page = await http.get(f"/devices/files?device=local&path={q(workspace / 'docs')}")
            settings = await http.get("/devices/settings")
            csrf = re.search(r'name="csrf" value="([^"]+)"', settings.text).group(1)
            begin = await http.post(
                "/devices/files/upload/begin", headers={"X-CSRF-Token": csrf},
                data={"device": "local", "dir": str(workspace / "work"), "name": "x.bin", "size": 1},
            )
            return page, begin

    page, begin = run(go())
    assert 'id="fx-upload"' not in page.text and "Download</a>" in page.text  # read scope: downloads only
    assert begin.status_code == 403
    assert list((workspace / "work").iterdir()) == []


def test_an_older_agent_is_told_to_upgrade_and_never_sent_transfer_calls(make_dash, workspace):
    (workspace / "docs" / "a.bin").write_bytes(b"\x00\x01")
    dash = make_dash(strip_transfer_tools=True)

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            listing = await http.get(f"/devices/files?device=local&path={q(workspace / 'docs')}")
            download = await http.get(f"/devices/files/download?device=local&path={q(workspace / 'docs' / 'a.bin')}")
            return listing, download

    listing, download = run(go())
    assert "needs a newer ContextBridge agent" in listing.text or "need a newer ContextBridge agent" in listing.text
    assert "/devices/files/download?" not in listing.text and 'id="fx-upload"' not in listing.text
    assert download.status_code == 409
    _, events = dash.events()
    assert not [e for e in events if e.get("tool") in TRANSFER_READ_TOOLS | TRANSFER_WRITE_TOOLS]


def test_only_files_pages_load_the_script_and_only_from_this_origin(make_dash, workspace):
    dash = make_dash()

    async def go():
        async with dash.client() as http:
            await dash.signed_in(http)
            return (
                await http.get(f"/devices/files?device=local&path={q(workspace / 'work')}"),
                await http.get("/devices"),
                await http.get("/devices/files/transfer.js"),
            )

    files, devices, script = run(go())
    assert '<script src="/devices/files/transfer.js" defer></script>' in files.text
    assert "script-src 'self'" in files.headers["content-security-policy"]
    assert "<script" not in devices.text and "script-src" not in devices.headers["content-security-policy"]
    assert script.status_code == 200 and script.headers["content-type"].startswith("text/javascript")
    assert "upload_begin" in script.text or "/devices/files/upload/begin" in script.text


# ------------------------------------------------------------------ helpers


def test_range_parsing():
    assert parse_range(None, 100) is None
    assert parse_range("bytes=0-9", 100) == (0, 9)
    assert parse_range("bytes=90-", 100) == (90, 99)
    assert parse_range("bytes=90-500", 100) == (90, 99)
    assert parse_range("bytes=-10", 100) == (90, 99)
    assert parse_range("bytes=100-", 100) == "invalid"
    assert parse_range("bytes=5-1", 100) == "invalid"
    assert parse_range("bytes=0-1,5-6", 100) is None
    assert parse_range("items=0-1", 100) is None


def test_download_names_are_quoted_safely():
    header = content_disposition('rep"ort\r\n ünï.pdf')
    assert "\r" not in header and "\n" not in header
    assert header.startswith('attachment; filename="rep_ort__ _n_.pdf"')
    assert "filename*=UTF-8''rep%22ort%0D%0A%20%C3%BCn%C3%AF.pdf" in header


def test_safe_name_rejects_paths():
    assert safe_name(" photo.jpg ") == "photo.jpg"
    for bad in ("", ".", "..", "a/b", "a\\b", "x\x01", "é" * 200):
        with pytest.raises(ExplorerError):
            safe_name(bad)
