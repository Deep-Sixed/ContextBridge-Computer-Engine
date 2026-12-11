"""File management on the dashboard's Files page: new folder, rename, move, delete, trash and restore."""

from __future__ import annotations

import asyncio
import json
import re
from urllib.parse import quote

import httpx
import pytest
from test_dashboard import sign_in
from test_oauth import PASSPHRASE, PUBLIC

from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.computer.server import build_router
from contextbridge.oauth import totp
from contextbridge.oauth.provider import RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import OAuthStore
from contextbridge.remote.hub import AgentHub
from contextbridge.remote.registry import DeviceRegistry


def q(path) -> str:
    return quote(str(path), safe="")


@pytest.fixture
def make_dash(make_policy, tmp_path):
    return dash_factory(make_policy, tmp_path)


def dash_factory(make_policy, tmp_path):
    """A signed-in dashboard client factory over the ``local`` device (shared with test_dashboard_copy)."""

    def _make(*, allow_scopes=(SCOPE_READ, SCOPE_WRITE), delete="trash"):
        policy = make_policy(filesystem={"delete": delete})
        store = OAuthStore(tmp_path / "state" / "oauth.json")
        store.set_owner(PASSPHRASE, totp.new_secret())
        registry = DeviceRegistry(tmp_path / "state" / "devices.json")
        registry.refresh()
        audit_path = tmp_path / "audit.jsonl"
        audit = ComputerAuditLog(audit_path, echo=False)
        settings = RemoteSettings(
            public_url=PUBLIC, allow_scopes=allow_scopes, allow_devices=("*",),
            allowed_redirect_hosts=("chatgpt.com",), client_ip_header="CF-Connecting-IP",
        )
        server = create_remote_server(
            build_router(policy, audit=audit, hub=AgentHub(registry, audit)), audit=audit, settings=settings,
            store=store, registry=registry,
        )
        transport = httpx.ASGITransport(app=server.http_app())

        class D:
            async def session(self):
                http = httpx.AsyncClient(transport=transport, base_url=PUBLIC)
                await sign_in(http, store)
                settings_page = await http.get("/devices/settings")
                http.csrf = re.search(r'name="csrf" value="([^"]+)"', settings_page.text).group(1)
                return http

            def events(self):
                if not audit_path.exists():
                    return []
                return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]

        return D()

    return _make


def scenario(dash, steps):
    async def go():
        http = await dash.session()
        try:
            return await steps(http)
        finally:
            await http.aclose()

    return asyncio.run(go())


def post(http, url, **data):
    return http.post(url, data={"csrf": http.csrf, "device": "local", **data})


# ------------------------------------------------------------------ listing


def test_writable_folders_show_management_controls(make_dash, workspace):
    (workspace / "work" / "a.txt").write_text("a", encoding="utf-8")
    (workspace / "work" / ".contextbridge-trash").mkdir()
    dash = make_dash()

    async def steps(http):
        return await http.get(f"/devices/files?device=local&path={q(workspace / 'work')}")

    page = scenario(dash, steps)
    assert 'action="/devices/files/mkdir"' in page.text and "Move selected" in page.text and "Delete selected" in page.text
    assert f'name="path" value="{workspace / "work" / "a.txt"}"' in page.text and "Rename a.txt" in page.text
    assert "/devices/files/trash?device=local" in page.text
    assert ".contextbridge-trash" not in page.text.split("Modified</span>")[-1].split('<div class="foot">')[0]


def test_without_write_scope_there_are_no_management_controls(make_dash, workspace):
    dash = make_dash(allow_scopes=(SCOPE_READ,))

    async def steps(http):
        page = await http.get(f"/devices/files?device=local&path={q(workspace / 'work')}")
        made = await post(http, "/devices/files/mkdir", dir=str(workspace / "work"), name="new")
        return page, made

    page, made = scenario(dash, steps)
    assert "/devices/files/mkdir" not in page.text and "Move selected" not in page.text
    assert made.status_code == 403 and not (workspace / "work" / "new").exists()


def test_management_posts_need_the_csrf_token(make_dash, workspace):
    (workspace / "work" / "keep.txt").write_text("keep", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        base = {"device": "local", "dir": str(workspace / "work")}
        return [
            await http.post("/devices/files/mkdir", data={**base, "name": "x"}),
            await http.post("/devices/files/delete", data={**base, "path": str(workspace / "work" / "keep.txt"), "confirm": "yes"}),
            await http.post("/devices/files/rename", data={**base, "path": str(workspace / "work" / "keep.txt"), "name": "y"}),
            await http.post("/devices/files/move", data={**base, "path": str(workspace / "work" / "keep.txt"), "to": str(workspace / "work" / "x"), "confirm": "yes"}),
        ]

    for response in scenario(dash, steps):
        assert response.status_code == 303
    assert sorted(p.name for p in (workspace / "work").iterdir()) == ["keep.txt"]


# ------------------------------------------------------------------ new folder and rename


def test_new_folder(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        return (
            await post(http, "/devices/files/mkdir", dir=str(workspace / "work"), name="Reports 2026"),
            await post(http, "/devices/files/mkdir", dir=str(workspace / "work"), name="../escape"),
            await post(http, "/devices/files/mkdir", dir=str(workspace / "docs"), name="nope"),
        )

    made, escape, readonly = scenario(dash, steps)
    assert made.status_code == 200 and "Created Reports 2026." in made.text and (workspace / "work" / "Reports 2026").is_dir()
    assert escape.status_code == 422 and not (workspace / "escape").exists()
    assert readonly.status_code == 422 and "roots" in readonly.text and not (workspace / "docs" / "nope").exists()


def test_rename_never_replaces_and_stays_in_its_folder(make_dash, workspace):
    work = workspace / "work"
    (work / "draft.txt").write_text("draft", encoding="utf-8")
    (work / "final.txt").write_text("final", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        form = await http.get(f"/devices/files/rename?device=local&path={q(work / 'draft.txt')}")
        taken = await post(http, "/devices/files/rename", path=str(work / "draft.txt"), name="final.txt")
        sneaky = await post(http, "/devices/files/rename", path=str(work / "draft.txt"), name="../draft.txt")
        done = await post(http, "/devices/files/rename", path=str(work / "draft.txt"), name="v2.txt")
        return form, taken, sneaky, done

    form, taken, sneaky, done = scenario(dash, steps)
    assert form.status_code == 200 and 'value="draft.txt"' in form.text
    assert taken.status_code == 422 and "already exists" in taken.text
    assert (work / "final.txt").read_text(encoding="utf-8") == "final"
    assert sneaky.status_code == 422 and not (workspace / "draft.txt").exists()
    assert done.status_code == 200 and "Renamed draft.txt to v2.txt." in done.text
    assert (work / "v2.txt").read_text(encoding="utf-8") == "draft" and not (work / "draft.txt").exists()


# ------------------------------------------------------------------ move


def test_move_picker_then_move_several_items(make_dash, workspace):
    work = workspace / "work"
    (work / "inbox").mkdir()
    (work / "archive" / "2026").mkdir(parents=True)
    (work / "a.txt").write_text("a", encoding="utf-8")
    (work / "b.txt").write_text("b", encoding="utf-8")
    dash = make_dash()
    picked = [str(work / "a.txt"), str(work / "b.txt"), str(work / "inbox")]

    async def steps(http):
        base = {"csrf": http.csrf, "device": "local", "dir": str(work)}
        picker = await http.post("/devices/files/move", data={**base, "path": picked})
        inside = await http.post("/devices/files/move", data={**base, "path": picked, "browse": str(work / "archive")})
        done = await http.post(
            "/devices/files/move", data={**base, "path": picked, "to": str(work / "archive" / "2026"), "confirm": "yes"},
        )
        return picker, inside, done

    picker, inside, done = scenario(dash, steps)
    assert picker.status_code == 200 and "Move 3 items" in picker.text
    assert f'value="{work / "archive"}"' in picker.text
    assert f'name="browse" value="{work / "inbox"}"' not in picker.text  # a selected folder is not a destination
    assert f'value="{work / "archive" / "2026"}"' in inside.text
    assert done.status_code == 200 and "Moved 3 items." in done.text
    dest = work / "archive" / "2026"
    assert (dest / "a.txt").exists() and (dest / "b.txt").exists() and (dest / "inbox").is_dir()
    assert not (work / "a.txt").exists()


def test_move_never_replaces_an_existing_item(make_dash, workspace):
    work = workspace / "work"
    (work / "dest").mkdir()
    (work / "dest" / "same.txt").write_text("already there", encoding="utf-8")
    (work / "same.txt").write_text("moving", encoding="utf-8")
    (work / "other.txt").write_text("other", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        return await post(
            http, "/devices/files/move", dir=str(work), path=[str(work / "same.txt"), str(work / "other.txt")],
            to=str(work / "dest"), confirm="yes",
        )

    done = scenario(dash, steps)
    assert done.status_code == 200 and "Moved 1 item." in done.text and "already exists" in done.text
    assert (work / "dest" / "same.txt").read_text(encoding="utf-8") == "already there"
    assert (work / "same.txt").read_text(encoding="utf-8") == "moving" and (work / "dest" / "other.txt").exists()


def test_moves_out_of_writable_roots_are_refused(make_dash, workspace):
    (workspace / "work" / "stay.txt").write_text("stay", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        return await post(
            http, "/devices/files/move", dir=str(workspace / "work"), path=str(workspace / "work" / "stay.txt"),
            to=str(workspace / "docs"), confirm="yes",
        )

    done = scenario(dash, steps)
    assert done.status_code == 422 and (workspace / "work" / "stay.txt").exists() and not (workspace / "docs" / "stay.txt").exists()


# ------------------------------------------------------------------ delete, trash and restore


def test_delete_asks_first_then_moves_to_trash_with_undo(make_dash, workspace):
    work = workspace / "work"
    (work / "old.log").write_text("log", encoding="utf-8")
    (work / "folder" / "deep").mkdir(parents=True)
    (work / "folder" / "deep" / "x.txt").write_text("x", encoding="utf-8")
    dash = make_dash()
    picked = [str(work / "old.log"), str(work / "folder")]

    async def steps(http):
        ask = await post(http, "/devices/files/delete", dir=str(work), path=picked)
        between = sorted(p.name for p in work.iterdir() if not p.name.startswith("."))
        done = await post(http, "/devices/files/delete", dir=str(work), path=picked, confirm="yes")
        trash_ids = re.findall(r'name="trash_id" value="([^"]+)"', done.text)
        undone = await post(http, "/devices/files/restore", back=str(work), trash_id=trash_ids)
        return ask, between, done, trash_ids, undone

    ask, between, done, trash_ids, undone = scenario(dash, steps)
    assert ask.status_code == 200 and "Delete 2 items?" in ask.text and "restore them" in ask.text
    assert "1 of them is a folder, deleted with everything inside" in ask.text and "Move to trash" in ask.text
    assert between == ["folder", "old.log"]  # asking deleted nothing
    assert done.status_code == 200 and "Deleted 2 items to the trash." in done.text and len(trash_ids) == 2
    assert undone.status_code == 200 and "Restored 2 items." in undone.text
    assert (work / "old.log").read_text(encoding="utf-8") == "log" and (work / "folder" / "deep" / "x.txt").exists()


def test_permanent_delete_says_so_and_offers_no_undo(make_dash, workspace):
    (workspace / "work" / "gone.txt").write_text("gone", encoding="utf-8")
    dash = make_dash(delete="permanent")

    async def steps(http):
        page = await http.get(f"/devices/files?device=local&path={q(workspace / 'work')}")
        ask = await post(http, "/devices/files/delete", dir=str(workspace / "work"), path=str(workspace / "work" / "gone.txt"))
        done = await post(http, "/devices/files/delete", dir=str(workspace / "work"), path=str(workspace / "work" / "gone.txt"), confirm="yes")
        return page, ask, done

    page, ask, done = scenario(dash, steps)
    assert "/devices/files/trash" not in page.text
    assert "cannot be restored" in ask.text and "Delete permanently" in ask.text
    assert "Deleted 1 item permanently." in done.text and "/devices/files/restore" not in done.text
    assert not (workspace / "work" / "gone.txt").exists()


@pytest.mark.parametrize("target", ["docs/notes.md", ".env", "../outside.txt"])
def test_deletes_outside_the_policy_are_refused(make_dash, workspace, target):
    path = (workspace / target).resolve() if target.startswith("..") else workspace / target
    dash = make_dash()

    async def steps(http):
        return await post(http, "/devices/files/delete", dir=str(workspace / "work"), path=str(path), confirm="yes")

    done = scenario(dash, steps)
    assert done.status_code == 422 and path.exists()


def test_trash_page_lists_and_restores(make_dash, workspace):
    work = workspace / "work"
    (work / "a.txt").write_text("a", encoding="utf-8")
    (work / "b.txt").write_text("b", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/delete", dir=str(work), path=[str(work / "a.txt"), str(work / "b.txt")], confirm="yes")
        (work / "b.txt").write_text("new b", encoding="utf-8")  # something else took b.txt's name
        trash = await http.get("/devices/files/trash?device=local")
        first = re.search(r'name="trash_id" value="([^"]+)"', trash.text).group(1)
        restored = await post(http, "/devices/files/restore", trash_id=first)
        return trash, restored

    trash, restored = scenario(dash, steps)
    assert trash.status_code == 200 and str(work / "a.txt") in trash.text and "name in use" in trash.text
    assert trash.text.count('action="/devices/files/restore"') == 1  # only the one that can go back
    assert restored.status_code == 200 and "Restored" in restored.text and (work / "a.txt").read_text(encoding="utf-8") == "a"
    assert (work / "b.txt").read_text(encoding="utf-8") == "new b"


def test_management_is_audited_as_the_dashboard(make_dash, workspace):
    (workspace / "work" / "x.txt").write_text("x", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/mkdir", dir=str(workspace / "work"), name="sub")
        await post(http, "/devices/files/rename", path=str(workspace / "work" / "x.txt"), name="y.txt")
        await post(http, "/devices/files/delete", dir=str(workspace / "work"), path=str(workspace / "work" / "y.txt"), confirm="yes")

    scenario(dash, steps)
    done = {
        e["tool"] for e in dash.events()
        if e.get("event") == "completed" and e.get("client") == "owner_dashboard" and e.get("success")
    }
    assert {"create_directory", "move_file", "get_file_info", "delete_file"} <= done
