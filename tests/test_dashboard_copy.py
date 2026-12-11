"""Copying files between devices from the dashboard's Files page, and the Transfers page."""

from __future__ import annotations

import asyncio
import os
import re

import pytest
from test_dashboard_manage import dash_factory, post, q, scenario

from contextbridge.computer.scopes import SCOPE_READ


@pytest.fixture
def make_dash(make_policy, tmp_path):
    return dash_factory(make_policy, tmp_path)


async def until_done(http, *, seconds=20.0):
    for _ in range(int(seconds / 0.05)):
        page = await http.get("/devices/files/transfers")
        if 'http-equiv="refresh"' not in page.text:
            return page
        await asyncio.sleep(0.05)
    raise AssertionError("copies did not finish")


def test_readable_folders_offer_copy_but_not_move(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        return await http.get(f"/devices/files?device=local&path={q(workspace / 'docs')}")

    page = scenario(dash, steps)
    assert "Copy selected to…" in page.text and "Move selected" not in page.text
    assert 'id="fx-upload"' not in page.text and "/devices/files/mkdir" not in page.text  # docs/ is read-only
    assert f'name="path" value="{workspace / "docs" / "notes.md"}"' in page.text
    assert 'href="/devices/files/transfers"' in page.text


def test_picker_then_copy_runs_in_the_background_and_verifies(make_dash, workspace):
    data = os.urandom(300_000)
    (workspace / "docs" / "photo.jpg").write_bytes(data)
    (workspace / "work" / "inbox").mkdir()
    dash = make_dash()
    picked = [str(workspace / "docs" / "photo.jpg"), str(workspace / "docs" / "notes.md")]

    async def steps(http):
        picker = await post(http, "/devices/files/copy", dir=str(workspace / "docs"), path=picked)
        inside = await post(http, "/devices/files/copy", dir=str(workspace / "docs"), path=picked, dest_device="local",
                            browse=str(workspace / "work" / "inbox"))
        started = await post(http, "/devices/files/copy", dir=str(workspace / "docs"), path=picked, dest_device="local",
                             dest_dir=str(workspace / "work" / "inbox"), confirm="yes")
        done = await until_done(http)
        return picker, inside, started, done

    picker, inside, started, done = scenario(dash, steps)
    assert picker.status_code == 200 and "Copy 2 items from local" in picker.text and 'name="dest_device" value="local"' in picker.text
    assert f"local: {workspace / 'work'}<" in picker.text  # opens in the device's writable folder
    assert f"local: {workspace / 'work' / 'inbox'}" in inside.text
    assert started.status_code == 200 and "Started 2 copies to local." in started.text
    assert done.text.count(">Done<") == 2 and hashlib_hex(data) in done.text
    assert (workspace / "work" / "inbox" / "photo.jpg").read_bytes() == data
    assert (workspace / "work" / "inbox" / "notes.md").read_bytes() == (workspace / "docs" / "notes.md").read_bytes()


def hashlib_hex(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


def test_folders_are_copied_with_everything_inside(make_dash, workspace):
    (workspace / "docs" / "deep" / "deeper").mkdir(parents=True)
    (workspace / "docs" / "deep" / "deeper" / "x.bin").write_bytes(os.urandom(5000))
    (workspace / "docs" / "empty").mkdir()
    dash = make_dash()

    async def steps(http):
        started = await post(http, "/devices/files/copy", dir=str(workspace), path=str(workspace / "docs"),
                             dest_device="local", dest_dir=str(workspace / "work"), confirm="yes")
        return started, await until_done(http)

    started, done = scenario(dash, steps)
    assert started.status_code == 200 and "Started 1 copy to local." in started.text
    assert ">Done<" in done.text and "files · " in done.text
    copied = workspace / "work" / "docs"
    assert (copied / "notes.md").read_bytes() == (workspace / "docs" / "notes.md").read_bytes()
    assert (copied / "deep" / "deeper" / "x.bin").read_bytes() == (workspace / "docs" / "deep" / "deeper" / "x.bin").read_bytes()
    assert (copied / "empty").is_dir()


def test_existing_files_are_replaced_only_when_asked(make_dash, workspace):
    (workspace / "work" / "notes.md").write_text("mine", encoding="utf-8")
    dash = make_dash()
    base = {"dir": str(workspace / "docs"), "path": str(workspace / "docs" / "notes.md"), "dest_device": "local",
            "dest_dir": str(workspace / "work"), "confirm": "yes"}

    async def steps(http):
        await post(http, "/devices/files/copy", **base)
        refused = await until_done(http)
        kept = (workspace / "work" / "notes.md").read_text(encoding="utf-8")
        await post(http, "/devices/files/copy", **base, overwrite="yes")
        replaced = await until_done(http)
        return refused, kept, replaced

    refused, kept, replaced = scenario(dash, steps)
    assert ">Stopped<" in refused.text and "overwrite" in refused.text and kept == "mine"
    assert "replaced the old file" in replaced.text
    assert (workspace / "work" / "notes.md").read_bytes() == (workspace / "docs" / "notes.md").read_bytes()


def test_copies_into_read_only_folders_stop_with_the_policy_reason(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/copy", dir=str(workspace / "docs"), path=str(workspace / "docs" / "notes.md"),
                   dest_device="local", dest_dir=str(workspace / "src"), confirm="yes")
        return await until_done(http)

    page = scenario(dash, steps)
    assert ">Stopped<" in page.text and "roots" in page.text and not (workspace / "src" / "notes.md").exists()


def test_cancel_and_resume_need_the_csrf_token(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        return (
            await http.post("/devices/files/transfers/cancel", data={"job": "x"}),
            await http.post("/devices/files/transfers/resume", data={"job": "x"}),
            await http.post("/devices/files/copy", data={"device": "local", "path": str(workspace / "docs" / "notes.md"),
                                                         "dest_device": "local", "dest_dir": str(workspace / "work"), "confirm": "yes"}),
        )

    for response in scenario(dash, steps):
        assert response.status_code == 303
    assert list((workspace / "work").iterdir()) == []


def test_a_stopped_copy_resumes_from_the_transfers_page(make_dash, workspace):
    (workspace / "work" / "notes.md").write_text("in the way", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/copy", dir=str(workspace / "docs"), path=str(workspace / "docs" / "notes.md"),
                   dest_device="local", dest_dir=str(workspace / "work"), confirm="yes")
        stopped = await until_done(http)
        (workspace / "work" / "notes.md").unlink()  # the obstacle is moved away
        job = re.search(r'name="job" value="([^"]+)"', stopped.text).group(1)
        resumed = await post(http, "/devices/files/transfers/resume", job=job)
        done = await until_done(http)
        return stopped, resumed, done

    stopped, resumed, done = scenario(dash, steps)
    assert ">Stopped<" in stopped.text and "Resume</button>" in stopped.text
    assert "Resuming the copy of notes.md." in resumed.text and ">Done<" in done.text
    assert (workspace / "work" / "notes.md").read_bytes() == (workspace / "docs" / "notes.md").read_bytes()


def test_without_write_scope_nothing_can_be_copied(make_dash, workspace):
    dash = make_dash(allow_scopes=(SCOPE_READ,))

    async def steps(http):
        page = await http.get(f"/devices/files?device=local&path={q(workspace / 'docs')}")
        tried = await post(http, "/devices/files/copy", dir=str(workspace / "docs"), path=str(workspace / "docs" / "notes.md"),
                           dest_device="local", dest_dir=str(workspace / "work"), confirm="yes")
        return page, tried

    page, tried = scenario(dash, steps)
    assert "Copy selected to" not in page.text
    assert tried.status_code == 409 and list((workspace / "work").iterdir()) == []
