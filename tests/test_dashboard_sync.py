"""Keeping a folder in sync from the dashboard: preview, run, and the Transfers page."""

from __future__ import annotations

import re
import shutil

import pytest
from test_dashboard_copy import until_done
from test_dashboard_manage import dash_factory, post, q, scenario


@pytest.fixture
def make_dash(make_policy, tmp_path):
    return dash_factory(make_policy, tmp_path)


def sync_form(workspace, **extra):
    return {
        "dir": str(workspace), "path": str(workspace / "docs"), "dest_device": "local",
        "dest_dir": str(workspace / "work"), "confirm": "yes", **extra,
    }


def test_sync_is_offered_and_needs_exactly_one_folder(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        page = await http.get(f"/devices/files?device=local&path={q(workspace)}")
        two = await post(http, "/devices/files/sync", dir=str(workspace), path=[str(workspace / "docs"), str(workspace / "src")])
        a_file = await post(http, "/devices/files/sync", dir=str(workspace / "docs"), path=str(workspace / "docs" / "notes.md"))
        picker = await post(http, "/devices/files/sync", dir=str(workspace), path=str(workspace / "docs"))
        return page, two, a_file, picker

    page, two, a_file, picker = scenario(dash, steps)
    assert 'formaction="/devices/files/sync"' in page.text
    assert two.status_code == 400 and "one folder" in two.text
    assert a_file.status_code == 400 and "use Copy" in a_file.text
    assert picker.status_code == 200 and "Sync docs from local" in picker.text
    assert 'name="delete_extra"' in picker.text and "go to the device's trash" in picker.text
    assert ">Preview</button>" in picker.text and ">Sync now</button>" in picker.text


def test_preview_changes_nothing_then_run_this_sync_applies_it(make_dash, workspace):
    mirror = workspace / "work" / "docs"
    mirror.mkdir()
    (mirror / "stray.txt").write_text("stray", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **sync_form(workspace, delete_extra="yes", dry_run="yes"))
        previewed = await until_done(http)
        untouched = sorted(p.name for p in mirror.iterdir())
        job = re.search(r'action="/devices/files/sync/run"><input type="hidden" name="csrf" value="[^"]+">'
                        r'<input type="hidden" name="job" value="([^"]+)"', previewed.text).group(1)
        ran = await post(http, "/devices/files/sync/run", job=job)
        synced = await until_done(http)
        again = await post(http, "/devices/files/sync/run", job=job)
        return previewed, untouched, ran, synced, again

    previewed, untouched, ran, synced, again = scenario(dash, steps)
    assert ">Previewed<" in previewed.text and "Preview: 1 new" in previewed.text and "1 to delete" in previewed.text
    assert "stray.txt</span>: delete" in previewed.text and "Run this sync</button>" in previewed.text
    assert untouched == ["stray.txt"]
    assert ran.status_code == 200 and "Syncing docs to local." in ran.text
    assert ">Synced<" in synced.text
    assert sorted(p.name for p in mirror.iterdir()) == ["notes.md"]
    assert again.status_code == 200  # a preview can be run again: it makes a fresh plan each time


def test_without_delete_extra_nothing_is_deleted(make_dash, workspace):
    mirror = workspace / "work" / "docs"
    mirror.mkdir()
    (mirror / "mine.txt").write_text("mine", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **sync_form(workspace))
        return await until_done(http)

    done = scenario(dash, steps)
    assert ">Synced<" in done.text and "1 only at the destination (kept)" in done.text
    assert sorted(p.name for p in mirror.iterdir()) == ["mine.txt", "notes.md"]


def test_only_previews_can_be_run_and_run_needs_the_csrf_token(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **sync_form(workspace))
        done = await until_done(http)
        job = re.search(r'name="job" value="([^"]+)"', done.text)
        real_job = job.group(1) if job else "none"
        not_preview = await post(http, "/devices/files/sync/run", job=real_job)
        forged = await http.post("/devices/files/sync/run", data={"job": real_job})
        return not_preview, forged

    not_preview, forged = scenario(dash, steps)
    assert not_preview.status_code == 409 and forged.status_code == 303


def test_a_second_sync_reports_what_it_already_knew(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **sync_form(workspace))
        await until_done(http)
        await post(http, "/devices/files/sync", **sync_form(workspace))
        return await until_done(http)

    done = scenario(dash, steps)
    assert "Synced: 0 new · 0 changed · 1 unchanged (1 known from the last sync)" in done.text


def test_the_picker_offers_a_full_check(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        return await post(http, "/devices/files/sync", dir=str(workspace), path=str(workspace / "docs"))

    picker = scenario(dash, steps)
    assert 'name="verify"' in picker.text and "Check every file" in picker.text


def test_a_two_way_sync_from_the_dashboard(make_dash, workspace):
    left = workspace / "work" / "left"
    mirror = workspace / "work" / "backup" / "left"
    left.mkdir(parents=True)
    mirror.mkdir(parents=True)
    (left / "made-here.txt").write_text("here", encoding="utf-8")
    (mirror / "made-there.txt").write_text("there", encoding="utf-8")
    form = {"dir": str(workspace / "work"), "path": str(left), "dest_device": "local",
            "dest_dir": str(workspace / "work" / "backup"), "confirm": "yes", "direction": "two_way", "on_conflict": "both"}
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **form)
        done = await until_done(http)
        mixed = await post(http, "/devices/files/sync", **{**form, "delete_extra": "yes"})
        return done, mixed

    done, mixed = scenario(dash, steps)
    row = re.sub(r"(<[^>]+>|\s)+", " ", done.text)[-1500:]  # names the reason when a sync ends another way
    assert ">Synced<" in done.text and "Synced: 1 to local · 1 to local" in done.text, row
    assert (left / "made-there.txt").read_text(encoding="utf-8") == "there"
    assert (mirror / "made-here.txt").read_text(encoding="utf-8") == "here"
    assert mixed.status_code == 422 and "do not apply to a two-way sync" in mixed.text


def test_a_two_way_sync_with_a_read_only_side_reports_why(make_dash, workspace):
    mirror = workspace / "work" / "docs"
    mirror.mkdir()
    (mirror / "made-there.txt").write_text("there", encoding="utf-8")
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **sync_form(workspace, direction="two_way"))
        return await until_done(http)

    done = scenario(dash, steps)
    assert ">Stopped<" in done.text and "could not be synced" in done.text and "roots" in done.text
    assert not (workspace / "docs" / "made-there.txt").exists()


def test_the_picker_offers_both_directions(make_dash, workspace):
    dash = make_dash()

    async def steps(http):
        return await post(http, "/devices/files/sync", dir=str(workspace), path=str(workspace / "docs"))

    picker = scenario(dash, steps)
    assert 'value="two_way"' in picker.text and 'name="on_conflict"' in picker.text and 'name="propagate_deletes"' in picker.text


def test_folder_deletions_show_on_the_transfers_page(make_dash, workspace):
    left = workspace / "work" / "left"
    mirror = workspace / "work" / "backup" / "left"
    (left / "old").mkdir(parents=True)
    (left / "old" / "x.txt").write_text("x", encoding="utf-8")
    form = {"dir": str(workspace / "work"), "path": str(left), "dest_device": "local",
            "dest_dir": str(workspace / "work" / "backup"), "confirm": "yes", "direction": "two_way"}
    dash = make_dash()

    async def steps(http):
        await post(http, "/devices/files/sync", **form)
        await until_done(http)
        shutil.rmtree(left / "old")
        await post(http, "/devices/files/sync", **{**form, "propagate_deletes": "yes"})
        return await until_done(http)

    done = scenario(dash, steps)
    assert "1 folder deleted" in done.text and not (mirror / "old").exists()
