"""The marker file that hides a backup repository wherever its drive turns up (docs/disk-backup-design.md, D7)."""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest
from test_backup import make_link, write_image
from test_drives import plugs  # noqa: F401 (fixture)

from contextbridge.computer import backup, drives, files, markers, trash
from contextbridge.computer.dispatch import Engine
from contextbridge.computer.markers import MARKER
from contextbridge.computer.policy import PolicyViolation


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(markers, "_seen_clear", {})
    monkeypatch.setattr(markers, "CACHE_SECONDS", 0.0)


@pytest.fixture
def work(workspace) -> Path:
    return Path(os.path.realpath(workspace)) / "work"


@pytest.fixture
def marked(work) -> Path:
    """A marked repository inside the writable root that no config names."""
    repository = work / "drive" / "images"
    write_image(repository)
    (repository / MARKER).touch()
    return repository


def failing(monkeypatch, folder: Path, code: int) -> None:
    """Looking inside ``folder`` for a marker fails with ``code``."""
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if str(path).endswith(str(folder / MARKER)):
            raise OSError(code, os.strerror(code), str(path))
        return real(path, *args, **kwargs)

    monkeypatch.setattr(markers.os, "lstat", lstat)


def test_no_file_tool_reaches_into_a_marked_folder(make_policy, marked, work, tmp_path):
    engine = Engine(make_policy(), transfer_dir=tmp_path / "state")
    image = marked / "PC" / "Backup 2026-12-24 071617" / "BackupSpecs.xml"
    (work / "a.txt").write_text("a")
    make_link(work / "way-in", marked)
    for path in map(str, (image, marked, marked / MARKER, work / "way-in" / "PC", marked / "not there yet")):
        for tool, args in (
            ("read_file", {"path": path}), ("read_file_bytes", {"path": path}), ("file_checksum", {"path": path}),
            ("read_document", {"path": path}), ("get_file_info", {"path": path}), ("list_directory", {"path": path}),
            ("search_files", {"pattern": "*", "path": path}), ("search_code", {"pattern": "Backup", "path": path}),
            ("write_file", {"path": path, "content": "x"}), ("create_directory", {"path": path + "/new"}),
            ("edit_block", {"path": path, "old_string": "a", "new_string": "b"}),
            ("move_file", {"source": path, "destination": str(work / "stolen")}),
            ("move_file", {"source": str(work / "a.txt"), "destination": path + "/a.txt"}),
            ("delete_file", {"path": path, "recursive": True}),
            ("upload_begin", {"path": path + "/x", "size": 1}),
        ):
            with pytest.raises(PolicyViolation):
                engine.execute(tool, args)
    assert image.is_file() and (marked / MARKER).is_file()


def test_a_marked_folder_does_not_show_up_and_nothing_above_it_can_be_moved_or_deleted(make_policy, marked, work):
    policy = make_policy()
    assert "images" not in str(files.list_directory(policy, str(work), depth=5))
    assert "drive" in str(files.list_directory(policy, str(work), depth=5))
    assert "Backup" not in str(files.search_files(policy, str(work), "*"))
    assert files.search_code(policy, str(work), "BackupSpecs")["matches"] == []
    with pytest.raises(PolicyViolation, match="nothing was moved"):
        files.move_file(policy, str(marked.parent), str(work / "elsewhere"))
    for mode in ("trash", "permanent"):
        with pytest.raises(PolicyViolation, match="nothing was deleted"):
            trash.delete_file(make_policy(filesystem={"delete": mode}), str(marked.parent), recursive=True)
    assert (marked / "PC").is_dir()


@pytest.mark.parametrize("name", [MARKER, MARKER.upper()])
def test_no_file_tool_can_make_a_marker(make_policy, work, name):
    """Otherwise a client could hide the owner's own folders."""
    engine = Engine(make_policy())
    (work / "a.txt").write_text("a")
    target = str(work / name)
    for tool, args in (
        ("write_file", {"path": target, "content": ""}), ("create_directory", {"path": target}),
        ("move_file", {"source": str(work / "a.txt"), "destination": target}),
        ("upload_begin", {"path": target, "size": 1}),
    ):
        with pytest.raises(PolicyViolation):
            engine.execute(tool, args)
    assert not (work / name).exists()


@pytest.mark.parametrize("kind", ["file", "folder", "link"])
def test_the_name_alone_counts(make_policy, work, tmp_path, kind):
    folder = work / "repo"
    folder.mkdir()
    if kind == "file":
        (folder / MARKER).write_text("anything")
    elif kind == "folder":
        (folder / MARKER).mkdir()
    else:
        make_link(folder / MARKER, tmp_path)
    assert not make_policy().is_visible(folder)


def test_a_marker_above_the_configured_root_closes_it(make_policy, workspace):
    policy = make_policy()
    policy.resolve(str(workspace / "docs"))
    (Path(os.path.realpath(workspace)).parent / MARKER).touch()
    with pytest.raises(PolicyViolation):
        policy.resolve(str(workspace / "docs"))


def test_an_unmarked_folder_is_asked_about_once_in_a_while(make_policy, work, monkeypatch):
    monkeypatch.setattr(markers, "CACHE_SECONDS", 60.0)
    policy, folder = make_policy(), work / "repo"
    folder.mkdir()
    (folder / "a").touch()
    assert policy.is_visible(folder / "a")
    (folder / MARKER).touch()
    assert not policy.is_visible(folder)  # the path itself is always checked anew
    monkeypatch.setattr(markers, "CACHE_SECONDS", 0.0)
    assert not policy.is_visible(folder / "a")


# ----------------------------------------------------------------------------------- drives


def test_a_marked_repository_stays_hidden_when_its_drive_returns_elsewhere(plugs, make_policy):  # noqa: F811
    first = plugs.plug("E")
    (first / "photos").mkdir()
    write_image(first / "images")
    (first / "images" / MARKER).touch()
    policy = make_policy(filesystem={"drives": "write"}, backup={"repositories": [str(first / "images")]})
    plugs.unplug(first)
    first.rename(plugs.base / "F")
    second = plugs.plug("F")
    for p in (policy, make_policy(filesystem={"drives": "write"})):  # here, and on a computer that never knew it
        assert [e["path"] for e in files.list_directory(p, str(second))["entries"]] == ["photos"]
        with pytest.raises(PolicyViolation):
            p.resolve(str(second / "images" / "PC"))


def test_a_drive_that_is_marked_or_cannot_be_checked_is_not_opened(plugs, make_policy, monkeypatch):  # noqa: F811
    policy = make_policy(filesystem={"drives": "write"})
    good, bad, sick = plugs.plug("good"), plugs.plug("bad"), plugs.plug("sick")
    (bad / MARKER).touch()
    failing(monkeypatch, sick, errno.EIO)
    assert policy.drive_roots() == (good,)
    assert drives.connected() == (good,)


# ------------------------------------------------------------------- when it cannot be told


def test_a_folder_whose_marker_cannot_be_checked_counts_as_marked(make_policy, work, monkeypatch):
    folder = work / "sick"
    folder.mkdir()
    (folder / "a").touch()
    failing(monkeypatch, folder, errno.EIO)
    policy = make_policy()
    for path in (folder, folder / "a"):
        assert not policy.is_visible(path)
        with pytest.raises(PolicyViolation):
            policy.resolve(str(path))


def test_a_folder_this_user_may_not_enter_shows_but_cannot_be_moved_or_deleted(make_policy, work, monkeypatch):
    locked = work / "outer" / "locked"
    locked.mkdir(parents=True)
    monkeypatch.setattr(markers, "IS_WINDOWS", False)
    failing(monkeypatch, locked, errno.EACCES)
    policy = make_policy()
    assert policy.is_visible(locked)
    for path in (locked, locked.parent):
        with pytest.raises(PolicyViolation):
            files.move_file(policy, str(path), str(work / "moved"))
        with pytest.raises(PolicyViolation):
            trash.delete_file(policy, str(path), recursive=True)
    monkeypatch.setattr(markers, "IS_WINDOWS", True)  # there, access denied can mean the marker itself is protected
    assert not policy.is_visible(locked)


def test_files_broken_links_and_missing_paths_are_not_marked(work):
    (work / "f").touch()
    assert markers.state(work / "f") == markers.state(work / "none" / "x") == markers.CLEAR
    if os.name != "nt":
        (work / "loop").symlink_to(work / "loop")
        assert markers.state(work / "loop") == markers.CLEAR


@pytest.mark.skipif(os.name != "nt", reason="Windows path lengths")
def test_a_marker_on_a_long_windows_path_is_seen(work):
    folder = Path("\\\\?\\" + str(work)) / ("d" * 120) / ("e" * 120)
    folder.mkdir(parents=True)
    (folder / MARKER).touch()
    assert markers.state(Path(str(folder)[4:])) == markers.MARKED


# ------------------------------------------------------------------------ trash and backup_list


def test_the_trash_never_destroys_a_repository_and_a_marked_root_has_none(make_policy, work):
    """An agent from before markers could put one there."""
    policy = make_policy(filesystem={"empty_trash": True})
    write_image(work / "old" / "images")
    trash_id = trash.delete_file(policy, str(work / "old"), recursive=True)["trash_id"]
    held = work / ".contextbridge-trash" / trash_id / "old" / "images"
    (held / MARKER).touch()
    with pytest.raises(files.FileOperationError, match="left in place"):
        trash.empty_trash(policy, trash_id=trash_id)
    result = trash.empty_trash(policy, all_items=True)
    assert result["emptied"] == [] and [f["trash_id"] for f in result["failed"]] == [trash_id]
    assert (held / "PC").is_dir()

    trash.restore_deleted(policy, trash_id)
    assert (work / "old" / "images" / "PC").is_dir() and not policy.is_visible(work / "old" / "images")

    (work / "b").touch()
    trash.delete_file(policy, str(work / "b"))
    (work / MARKER).touch()
    assert trash.list_deleted(policy)["items"] == []


def test_backup_list_says_whether_a_repository_is_marked(make_policy, marked, work):
    plain = work / "plain"
    plain.mkdir()
    policy = make_policy(backup={"repositories": [str(marked), str(plain), str(work / "missing")]})
    listed = backup.backup_list(policy)
    assert [r["marked"] for r in listed["repositories"]] == [True, False, None]
    assert listed["count"] == 1  # the backup tools still see into it
