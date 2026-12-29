"""Duplicate scans (computer/duplicates.py, computer/duplicate_engine.py)."""

from __future__ import annotations

import contextlib
import csv
import errno
import hashlib
import json
import os
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from contextbridge.computer import duplicate_engine, duplicates
from contextbridge.computer.authz import TOOL_SCOPES, load_host_scopes, needs_explicit_authorization
from contextbridge.computer.dispatch import (
    DUPLICATE_READ_TOOLS,
    DUPLICATE_SAVE_TOOL,
    DUPLICATE_SCAN_TOOLS,
    DUPLICATE_TOOLS,
    Engine,
    available_tools,
)
from contextbridge.computer.duplicate_engine import Comparison, FileChanged, FileRef, PythonEngine, ReadControl, ScanStopped
from contextbridge.computer.duplicates import DuplicateScanError, DuplicateScans
from contextbridge.computer.policy import PolicyViolation, load_policy
from contextbridge.computer.scopes import ALL_SCOPES, LEGACY_SCOPES, SCOPE_DUPLICATE_SCAN
from contextbridge.oauth.dashboard import SCOPE_LABELS
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX files")
BIG = 3 * duplicate_engine.SAMPLE_BYTES


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    folder = tmp_path / "files"
    folder.mkdir()
    return folder


@pytest.fixture
def policy(tree: Path):
    return load_policy({"filesystem": {"roots": [str(tree)], "writable_roots": [str(tree)]}})


@pytest.fixture
def scans(policy, tmp_path: Path):
    found = DuplicateScans(policy, tmp_path / "state")
    yield found
    found.shutdown()


def put(folder: Path, files: dict[str, bytes]) -> None:
    for name, data in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def finish(scans: DuplicateScans, scan_id: str, state: str = "completed") -> dict:
    deadline = time.monotonic() + 30
    while (found := scans.status(scan_id)["scans"][0])["state"] == "running":
        assert time.monotonic() < deadline, found
        time.sleep(0.01)
    assert found["state"] == state, found
    return found


def scan(scans: DuplicateScans, tree: Path, **options) -> dict:
    return finish(scans, scans.start(str(tree), **options)["scan_id"])


def names(report: dict, tree: Path) -> list[set[str]]:
    return [{Path(f["path"]).relative_to(tree).as_posix() for f in g["files"]} for g in report["groups"]]


def ref(path: Path) -> FileRef:
    st = os.lstat(path)
    return FileRef(str(path), st.st_size, st.st_mtime_ns, st.st_dev, st.st_ino, st.st_nlink)


def disk(tree: Path) -> dict[str, tuple[int, bytes]]:
    return {str(p): (p.stat().st_mtime_ns, p.read_bytes()) for p in tree.rglob("*") if p.is_file()}


# ------------------------------------------------------------------ what counts as identical


def test_only_files_equal_in_every_byte_are_reported_and_nothing_changes(scans, tree):
    big = os.urandom(BIG)
    middle = bytearray(big)
    middle[BIG // 2] ^= 1  # same size and same two ends, so only reading it all tells them apart
    put(tree, {"a.jpg": big, "sub/b.jpg": big, "c.jpg": bytes(middle), "d.txt": b"small", "e.txt": b"small",
               "f.txt": b"smalL", "alone.txt": b"nothing else is this long", "empty1": b"", "empty2": b""})
    before = disk(tree)
    status = scan(scans, tree)
    report = scans.report(status["scan_id"])
    assert names(report, tree) == [{"a.jpg", "sub/b.jpg"}, {"d.txt", "e.txt"}]
    assert report["groups"][0]["sha256"] == hashlib.sha256(big).hexdigest()
    assert report["totals"] == {"groups": 2, "extra_copies": 2, "recoverable_bytes": BIG + 5,
                                "review_groups": 1, "review_bytes": 5}
    assert disk(tree) == before
    assert status["progress"]["files_found"] == 7 and status["bytes_read"] > 0
    assert status["progress"]["bytes_compared"] == status["progress"]["bytes_to_compare"]


@pytest.mark.parametrize("size", [1, 5, 1000, 4096, BIG])
def test_the_engine_agrees_with_a_plain_comparison(tree, size):
    """Groups larger than a batch, blocks smaller than a file, and differences anywhere in it."""
    contents = [os.urandom(size)]
    for at in {0, size // 2, size - 1}:
        changed = bytearray(contents[0])
        changed[at] ^= 0x55
        contents.append(bytes(changed))
    files, expected = [], {}
    for i in range(19):
        data = contents[(i * 7) % len(contents)]
        put(tree, {f"{i:02}": data})
        files.append(ref(tree / f"{i:02}"))
        expected.setdefault(data, set()).add(i)
    engine = PythonEngine(max_open=4, chunk=700)
    result = engine.compare(files, ReadControl())
    assert not result.problems
    assert {(sha, frozenset(members)) for sha, members in result.same} == {
        (hashlib.sha256(data).hexdigest(), frozenset(members)) for data, members in expected.items()}


def test_equal_hashes_are_not_enough(tree, monkeypatch):
    """Files read in different batches are joined by hash first; the bytes still decide."""
    fake = SimpleNamespace(update=lambda data: None, hexdigest=lambda: "same")
    monkeypatch.setattr(duplicate_engine.hashlib, "sha256", lambda *a: fake)
    put(tree, {"a": b"one", "b": b"one", "c": b"two", "d": b"two"})
    result = PythonEngine(max_open=2).compare([ref(tree / n) for n in "abcd"], ReadControl())
    assert sorted(members for _, members in result.same) == [[0, 1], [2, 3]]


def test_a_file_that_changes_while_it_is_read_is_left_out(tree):
    put(tree, {"a": b"x" * 5000, "b": b"x" * 5000, "c": b"x" * 5000})
    files = [ref(tree / n) for n in "abc"]

    class Meddler(ReadControl):
        def spend(self, count):
            super().spend(count)
            if self.bytes_read == 3000:
                (tree / "b").write_bytes(b"x" * 5000)
                os.utime(tree / "b", ns=(1, 1))

    result = PythonEngine(chunk=1000).compare(files, Meddler())
    assert isinstance(result.problems[1], FileChanged)
    assert [members for _, members in result.same] == [[0, 2]]


@posix_only
def test_a_file_replaced_after_it_was_listed_is_never_followed(tree, tmp_path):
    (tmp_path / "secret").write_bytes(b"data")
    put(tree, {"a": b"data", "b": b"data", "c": b"data"})
    files = [ref(tree / n) for n in "abc"]
    (tree / "a").unlink()
    (tree / "a").symlink_to(tmp_path / "secret")
    (tree / "b").unlink()
    os.mkfifo(tree / "b")  # opening it must not wait for a writer
    result = PythonEngine().compare(files, ReadControl())
    assert set(result.problems) == {0, 1} and not result.same
    assert all(isinstance(e, FileChanged) for e in result.problems.values())


def test_a_file_changed_after_it_was_compared_is_not_reported(policy, tree, tmp_path):
    put(tree, {"a": b"data", "b": b"data"})

    class Late(PythonEngine):
        def compare(self, files, control):
            result = super().compare(files, control)
            (tree / "b").write_bytes(b"other")
            return result

    scans = DuplicateScans(policy, tmp_path / "state", engine=Late)
    status = scan(scans, tree)
    assert scans.report(status["scan_id"])["groups"] == []
    assert status["skipped"]["changed"]["count"] == 1


# ------------------------------------------------------------------ hard links


def test_hard_links_are_not_copies(scans, tree):
    put(tree, {"a.jpg": b"linked", "copy/b.jpg": b"linked", "only.jpg": b"by itself"})
    os.link(tree / "a.jpg", tree / "a2.jpg")
    os.link(tree / "only.jpg", tree / "only2.jpg")
    report = scans.report(scan(scans, tree)["scan_id"])
    assert names(report, tree) == [{"a.jpg", "a2.jpg", "copy/b.jpg"}]  # and not only.jpg, which is one file
    group = report["groups"][0]
    assert group["copies"] == 2 and group["recoverable_bytes"] == 6
    by_name = {Path(f["path"]).name: f for f in group["files"]}
    assert by_name["a.jpg"]["copy"] == by_name["a2.jpg"]["copy"] != by_name["b.jpg"]["copy"]
    assert by_name["a.jpg"]["suggestion"] == by_name["a2.jpg"]["suggestion"] == "keep"


def test_a_copy_linked_from_elsewhere_frees_nothing(scans, tree, tmp_path):
    put(tree, {"a.jpg": b"data", "deep/down/b.jpg": b"data", "c.jpg": b"data"})
    os.link(tree / "deep" / "down" / "b.jpg", tmp_path / "outside.jpg")
    group = scans.report(scan(scans, tree)["scan_id"])["groups"][0]
    first = group["files"][0]
    assert first["path"].endswith("b.jpg") and first["suggestion"] == "keep" and not first["frees_space"]
    assert group["recoverable_bytes"] == 8

    os.link(tree / "a.jpg", tmp_path / "outside2.jpg")
    assert scans.report(scan(scans, tree)["scan_id"])["groups"][0]["recoverable_bytes"] == 4


# ------------------------------------------------------------------ what is never read


def test_system_program_credential_and_excluded_files_are_skipped(tree, tmp_path):
    # A config that replaces the deny list does not open credentials to a scan.
    policy = load_policy({"filesystem": {"roots": [str(tree)], "deny": ["*.private"]}})
    same = b"the same everywhere"
    skipped = [".ssh/id_rsa", "server.pem", "x.private", "old/Program Files/app/a.dll", "old/Windows/System32/a.dll",
               "web/node_modules/m/index.js", "$RECYCLE.BIN/a.jpg", "pagefile.sys", "disc.iso", "raw/a.jpg"]
    put(tree, {**dict.fromkeys(skipped, same), "a.txt": same, "windows/b.txt": same})
    scans = DuplicateScans(policy, tmp_path / "state")
    status = scan(scans, tree, exclude=["*.ISO", "raw"])
    assert names(scans.report(status["scan_id"]), tree) == [{"a.txt", "windows/b.txt"}]
    counts = {kind: entry["count"] for kind, entry in status["skipped"].items()}
    assert counts == {"hidden_by_policy": 3, "excluded": 2, "system_or_program_folder": 5}
    assert "id_rsa" not in json.dumps(status) and "x.private" not in json.dumps(status)


@posix_only
def test_links_are_not_followed(scans, tree, tmp_path):
    put(tmp_path, {"outside/a": b"data", "outside/b": b"data"})
    put(tree, {"a": b"data"})
    (tree / "folder").symlink_to(tmp_path / "outside")
    (tree / "file").symlink_to(tree / "a")
    (tree / "loop").symlink_to(tree)
    status = scan(scans, tree)
    assert scans.report(status["scan_id"])["groups"] == [] and status["progress"]["files_found"] == 1


def test_online_only_files_are_not_downloaded(scans, tree, monkeypatch):
    put(tree, {"a": b"data", "b": b"data", "cloud": b"data"})
    monkeypatch.setattr(duplicates, "_online_only", lambda st: st.st_ino == os.lstat(tree / "cloud").st_ino)
    status = scan(scans, tree)
    assert names(scans.report(status["scan_id"]), tree) == [{"a", "b"}]
    assert status["skipped"]["online_only"]["count"] == 1


def test_online_only_attributes():
    assert duplicates._online_only(SimpleNamespace(st_file_attributes=0x400020))
    assert duplicates._online_only(SimpleNamespace(st_file_attributes=0x1000))
    assert not duplicates._online_only(SimpleNamespace(st_file_attributes=0x20, st_flags=0))


@posix_only
def test_system_trees_are_refused_as_a_root(tmp_path):
    scans = DuplicateScans(load_policy({"filesystem": {"roots": ["/"]}}), tmp_path / "state")
    for path in ("/etc", "/usr/bin"):
        with pytest.raises(DuplicateScanError, match="system files"):
            scans.start(path)
    assert not duplicates.system_folder(Path("/run/media/me/disk"), windows=False)
    assert duplicates.system_folder(Path("/run/user"), windows=False)


@pytest.mark.skipif(sys.platform != "linux", reason="file names that are not UTF-8")
def test_a_name_that_is_not_text_is_counted_and_skipped(scans, tree):
    put(tree, {"a": b"data", "b": b"data"})
    with open(os.fsencode(tree) + b"/bad\xff", "wb") as fh:
        fh.write(b"data")
    status = scan(scans, tree)
    assert status["skipped"]["unsupported_name"]["count"] == 1
    assert names(scans.report(status["scan_id"]), tree) == [{"a", "b"}]


def test_a_folder_outside_the_roots_is_refused(scans, tmp_path):
    with pytest.raises(PolicyViolation):
        scans.start(str(tmp_path))
    assert not (tmp_path / "state").exists()


# ------------------------------------------------------------------ stopping and resuming


class Counting(PythonEngine):
    """Records what is read, and waits before the comparison numbered ``hold``."""

    def __init__(self, hold: int | None = None) -> None:
        super().__init__()
        self.sampled: list[str] = []
        self.compared: list[set[str]] = []
        self.hold = hold
        self.holding = threading.Event()

    def sample(self, file, control):
        self.sampled.append(Path(file.path).name)
        return super().sample(file, control)

    def compare(self, files, control):
        if self.hold == len(self.compared):
            self.holding.set()
            control.stop.wait(30)
            control.check()
        self.compared.append({Path(f.path).name for f in files})
        return super().compare(files, control)


def stopped_scan(policy, tree, state, hold=1):
    put(tree, {"a1": b"a" * (BIG + 2), "a2": b"a" * (BIG + 2), "b1": b"b" * (BIG + 1), "b2": b"b" * (BIG + 1),
               "c1": b"c", "c2": b"c"})
    engine = Counting(hold=hold)
    scans = DuplicateScans(policy, state, engine=lambda: engine)
    scan_id = scans.start(str(tree))["scan_id"]
    assert engine.holding.wait(20)
    return scans, scan_id


def test_stop_then_resume_reads_only_the_rest(policy, tree, tmp_path):
    scans, scan_id = stopped_scan(policy, tree, tmp_path / "state")
    with pytest.raises(DuplicateScanError, match="still running"):
        scans.start(str(tree))
    with pytest.raises(DuplicateScanError, match="no report"):
        scans.report(scan_id)
    stopped = scans.stop(scan_id)
    assert stopped["state"] == "stopped" and "resume_duplicate_scan" in stopped["note"]
    assert scans.stop(scan_id)["state"] == "stopped"

    engine = Counting()
    restarted = DuplicateScans(policy, tmp_path / "state", engine=lambda: engine)  # after an agent restart
    assert restarted.status()["scans"][0]["state"] == "stopped"
    (tree / "b2").write_bytes(b"B" * (BIG + 1))  # changed meanwhile, so what is known of it does not count
    os.utime(tree / "b2", ns=(5, 5))
    restarted.resume(scan_id, max_mb_per_second=500)
    done = finish(restarted, scan_id)
    assert engine.sampled == ["b2"] and engine.compared == [{"c1", "c2"}]
    assert names(restarted.report(scan_id), tree) == [{"a1", "a2"}, {"c1", "c2"}]
    assert done["runs"] == 2 and done["options"]["max_mb_per_second"] == 500
    with pytest.raises(DuplicateScanError, match="complete"):
        restarted.resume(scan_id)


def test_a_scan_cut_off_with_the_agent_can_be_resumed(policy, tree, tmp_path):
    state = tmp_path / "state"
    scans, scan_id = stopped_scan(policy, tree, state)
    # As the disk looks when the power goes: a running record, and half a line in the checkpoint.
    folder = state / duplicates.FOLDER / scan_id
    record = (folder / "scan.json").read_bytes()
    scans.stop(scan_id)
    (folder / "scan.json").write_bytes(record)
    with (folder / "checkpoint.jsonl").open("ab") as fh:
        fh.write(b'["g",[["half a li')

    engine = Counting()
    after = DuplicateScans(policy, state, engine=lambda: engine)
    assert after.status(scan_id)["scans"][0]["state"] == "interrupted"
    after.resume(scan_id)
    finish(after, scan_id)
    assert engine.sampled == [] and engine.compared == [{"b1", "b2"}, {"c1", "c2"}]
    assert after.report(scan_id)["totals"]["groups"] == 3


def test_shutdown_leaves_a_scan_that_can_be_resumed(policy, tree, tmp_path):
    scans, scan_id = stopped_scan(policy, tree, tmp_path / "state")
    scans.shutdown()
    assert scans.status(scan_id)["scans"][0]["state"] == "interrupted"
    with pytest.raises(DuplicateScanError, match="shutting down"):
        scans.resume(scan_id)


def test_two_processes_do_not_scan_at_once(policy, tree, tmp_path):
    scans, scan_id = stopped_scan(policy, tree, tmp_path / "state")
    other = DuplicateScans(policy, tmp_path / "state")
    assert other.status(scan_id)["scans"][0]["state"] == "running"
    for attempt in (lambda: other.start(str(tree)), lambda: other.stop(scan_id)):
        with pytest.raises(DuplicateScanError, match="another ContextBridge process"):
            attempt()
    assert len(other.status()["scans"]) == 1
    scans.stop(scan_id)


def test_the_speed_limit_holds_and_a_stop_does_not_wait_for_it():
    control = ReadControl(bytes_per_second=1_000_000)
    began = time.monotonic()
    for _ in range(4):
        control.spend(50_000)
    assert 0.18 <= time.monotonic() - began < 5
    threading.Timer(0.1, control.stop.set).start()
    began = time.monotonic()
    with pytest.raises(ScanStopped):
        control.spend(60_000_000)
    assert time.monotonic() - began < 10


# ------------------------------------------------------------------ disks that go wrong


def test_an_unplugged_drive_fails_the_scan_instead_of_finishing_it(policy, tree, tmp_path):
    put(tree, {"a": b"data", "b": b"data"})

    class Unplugged(PythonEngine):
        def compare(self, files, control):
            tree.rename(tmp_path / "gone")
            return Comparison(problems={0: OSError(errno.ENODEV, "No such device")})

    scans = DuplicateScans(policy, tmp_path / "state", engine=Unplugged)
    scan_id = scans.start(str(tree))["scan_id"]
    failed = finish(scans, scan_id, "failed")  # still shown, though the folder is gone
    assert "reconnect" in failed["error"]
    (tmp_path / "gone").rename(tree)
    scans._engine = PythonEngine
    scans.resume(scan_id)
    finish(scans, scan_id)
    assert scans.report(scan_id)["totals"]["groups"] == 1


def test_a_failing_disk_stops_the_scan(policy, tree, tmp_path, monkeypatch):
    monkeypatch.setattr(duplicates, "MAX_DISK_ERRORS", 3)
    put(tree, {f"{i}": b"data" for i in range(6)})

    class Failing(PythonEngine):
        def compare(self, files, control):
            return Comparison(problems={i: OSError(errno.EIO, "Input/output error") for i in range(len(files))})

    scans = DuplicateScans(policy, tmp_path / "state", engine=Failing)
    failed = finish(scans, scans.start(str(tree))["scan_id"], "failed")
    assert "get_disk_health" in failed["error"] and failed["skipped"]["unreadable"]["count"] == 3


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="needs file permissions")
def test_an_unreadable_file_is_noted_and_the_rest_goes_on(scans, tree):
    put(tree, {"a": b"data", "b": b"data", "locked": b"data"})
    (tree / "locked").chmod(0)
    status = scan(scans, tree)
    assert names(scans.report(status["scan_id"]), tree) == [{"a", "b"}]
    assert status["skipped"]["unreadable"]["first"][0]["path"].endswith("locked")


# ------------------------------------------------------------------ reports


def test_suggestions_prefer_the_plainly_named_copy(scans, tree):
    put(tree, {"Photos/Wedding/a.jpg": b"one", "Takeout/a.jpg": b"one", "a (1).jpg": b"one", "Trash/a.jpg": b"one",
               "lib/x.dll": b"two!", "x.dll": b"two!"})
    first, second = (g["files"] for g in scans.report(scan(scans, tree)["scan_id"])["groups"])
    assert [(Path(f["path"]).relative_to(tree).as_posix(), f["suggestion"]) for f in first] == [
        ("Photos/Wedding/a.jpg", "keep"), ("a (1).jpg", "extra"), ("Takeout/a.jpg", "extra"), ("Trash/a.jpg", "extra")]
    assert first[3]["reasons"] == ["in a trash folder"]
    assert {f["suggestion"] for f in second} == {"review"}


def test_a_report_is_paged(scans, tree, monkeypatch):
    monkeypatch.setattr(duplicates, "MAX_LISTED", 2)
    put(tree, {f"{size}-{copy}": b"x" * size for size in (1, 2, 3) for copy in range(3)})
    scan_id = scan(scans, tree)["scan_id"]
    page = scans.report(scan_id, limit=2)
    assert [g["size"] for g in page["groups"]] == [3, 2] and page["next_offset"] == 2
    assert page["groups"][0]["files_omitted"] == 1 and page["groups"][0]["copies"] == 3
    last = scans.report(scan_id, offset=2, limit=2)
    assert [g["size"] for g in last["groups"]] == [1] and last["next_offset"] is None


def test_a_report_hides_what_the_policy_hides_now(scans, tree, tmp_path):
    put(tree, {"a.jpg": b"one", "b.jpg": b"one", "x/c.jpg": b"one", "x/d.jpg": b"two!", "e.jpg": b"two!"})
    scan_id = scan(scans, tree)["scan_id"]
    tighter = load_policy({"filesystem": {"roots": [str(tree)], "writable_roots": [str(tree)], "deny_extra": ["x", "a.jpg"]}})
    later = DuplicateScans(tighter, tmp_path / "state")
    hidden = later.report(scan_id)
    assert hidden["groups"] == [] and set(hidden["totals"].values()) == {0}
    assert "2" not in json.dumps(hidden["totals"]) and later.report(scan_id, offset=1)["next_offset"] is None
    tighter = load_policy({"filesystem": {"roots": [str(tree)], "writable_roots": [str(tree)], "deny_extra": ["a.jpg"]}})
    later = DuplicateScans(tighter, tmp_path / "state")
    seen = later.report(scan_id)
    assert seen["totals"] == {"groups": 2, "extra_copies": 2, "recoverable_bytes": 7, "review_groups": 0, "review_bytes": 0}
    assert [g["group"] for g in seen["groups"]] == [1, 2] and [g["size"] for g in seen["groups"]] == [4, 3]
    later.save(scan_id, str(tree / "seen.json"), format="json")
    saved = json.loads((tree / "seen.json").read_text(encoding="utf-8"))
    assert (saved["totals"], saved["groups"]) == (
        seen["totals"], [{k: v for k, v in g.items() if k != "files_omitted"} for g in seen["groups"]])
    group = seen["groups"][1]
    assert [(Path(f["path"]).name, f["suggestion"]) for f in group["files"]] == [("b.jpg", "keep"), ("c.jpg", "extra")]
    assert group["recoverable_bytes"] == 3
    elsewhere = load_policy({"filesystem": {"roots": [str(tree / "x")]}})
    later = DuplicateScans(elsewhere, tmp_path / "state")
    assert later.status()["scans"][0]["path"] is None and str(tree) not in json.dumps(later.status())
    with pytest.raises(PolicyViolation) as refused:
        later.report(scan_id)
    assert str(tree) not in str(refused.value)


def test_a_scan_of_an_unplugged_drive_does_not_say_what_it_scanned(policy, tree, tmp_path):
    """The folder is gone and no longer allowed: whether access was taken away cannot be told from the disk."""
    scans, scan_id = stopped_scan(policy, tree, tmp_path / "state")
    scans.stop(scan_id)
    tree.rename(tmp_path / "unplugged")
    (tmp_path / "other").mkdir()
    revoked = DuplicateScans(load_policy({"filesystem": {"roots": [str(tmp_path / "other")]}}), tmp_path / "state")
    shown = [revoked.status(), revoked.status(scan_id), revoked.stop(scan_id)]
    assert shown[0]["scans"][0]["state"] == "stopped" and shown[0]["scans"][0]["path"] is None
    assert tree.name not in json.dumps(shown) and "progress" not in shown[2]
    with pytest.raises(PolicyViolation) as refused:
        revoked.resume(scan_id)
    assert tree.name not in str(refused.value)


def test_save_writes_a_new_file_only(scans, tree):
    put(tree, {"é, \"x\".jpg": b"data", "b.jpg": b"data"}) if os.name != "nt" else put(tree, {"é, x.jpg": b"data", "b.jpg": b"data"})
    scan_id = scan(scans, tree)["scan_id"]
    saved = scans.save(scan_id, str(tree / "report.csv"))
    raw = (tree / "report.csv").read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf") and saved["bytes_written"] == len(raw) and saved["groups"] == 1
    with (tree / "report.csv").open(encoding="utf-8-sig", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert {Path(r["Path"]).name for r in rows} == {p.name for p in tree.glob("*.jpg")}
    assert [r["Suggestion"] for r in rows] == ["keep", "extra"]
    scans.save(scan_id, str(tree / "report.json"), format="json")
    assert json.loads((tree / "report.json").read_text(encoding="utf-8"))["totals"]["recoverable_bytes"] == 4
    with pytest.raises(DuplicateScanError, match="already exists"):
        scans.save(scan_id, str(tree / "b.jpg"))
    assert (tree / "b.jpg").read_bytes() == b"data"
    with pytest.raises(PolicyViolation):
        scans.save(scan_id, str(tree.parent / "report.csv"))


def test_a_scan_seen_as_finished_no_longer_blocks_the_next(scans, tree, monkeypatch):
    exclusive = duplicates._exclusive

    @contextlib.contextmanager
    def slow_to_let_go(path: Path):
        with exclusive(path):
            yield
            time.sleep(0.2)

    monkeypatch.setattr(duplicates, "_exclusive", slow_to_let_go)
    put(tree, {"a": b"1", "b": b"1"})
    first = scan(scans, tree)
    with pytest.raises(DuplicateScanError, match="complete"):
        scans.resume(first["scan_id"])
    scan(scans, tree)
    scans._current = None  # and the lock file is free too
    scan(scans, tree)


def test_only_the_last_scans_are_kept(scans, tree, tmp_path, monkeypatch):
    clock = iter(f"2026-01-01T00:00:{i:02}Z" for i in range(60))
    put(tree, {"a": b"1"})
    ids = []
    for _ in range(duplicates.KEPT_SCANS + 2):
        ids.append(scan(scans, tree)["scan_id"])
        record = tmp_path / "state" / duplicates.FOLDER / ids[-1] / "scan.json"
        record.write_text(json.dumps({**json.loads(record.read_text()), "started_at": next(clock)}))
        scans._current = None
    assert {s["scan_id"] for s in scans.status()["scans"]} == set(ids[-duplicates.KEPT_SCANS :])
    with pytest.raises(DuplicateScanError, match="no record"):
        scans.status(ids[0])


@pytest.mark.parametrize("scan_id", ["scan_", "../../etc", "scan_" + "g" * 32, ""])
def test_a_scan_id_is_never_a_path(scans, scan_id):
    for call in (scans.status, scans.stop, scans.resume, scans.report):
        with pytest.raises(DuplicateScanError, match="scan_id"):
            call(scan_id)


@pytest.mark.parametrize("options", [
    {"min_size": 0}, {"exclude": ["a/b"]}, {"exclude": [" "]}, {"max_mb_per_second": 0}, {"max_mb_per_second": float("nan")}])
def test_bad_options_are_refused(scans, tree, options):
    with pytest.raises(DuplicateScanError):
        scans.start(str(tree), **options)


# ------------------------------------------------------------------ the tools


def test_scopes_and_availability(tree):
    assert all(TOOL_SCOPES[name] == ("computer:read",) for name in DUPLICATE_READ_TOOLS)
    assert DUPLICATE_SCAN_TOOLS == {"start_duplicate_scan", "resume_duplicate_scan", "stop_duplicate_scan"}
    assert all(TOOL_SCOPES[name] == ("computer:read", SCOPE_DUPLICATE_SCAN) for name in DUPLICATE_SCAN_TOOLS)
    # Nobody has the new scope without being given it, and an owner can see what it means where they give it.
    assert SCOPE_DUPLICATE_SCAN in ALL_SCOPES and SCOPE_DUPLICATE_SCAN not in {*LEGACY_SCOPES, *load_host_scopes(None)}
    assert SCOPE_DUPLICATE_SCAN in SCOPE_LABELS and SCOPE_DUPLICATE_SCAN in SCOPE_DESCRIPTIONS
    assert all(needs_explicit_authorization(name) for name in DUPLICATE_TOOLS)
    assert TOOL_SCOPES[DUPLICATE_SAVE_TOOL] == ("computer:read", "computer:write")
    read_only = available_tools(load_policy({"filesystem": {"roots": [str(tree)]}}))
    assert DUPLICATE_TOOLS <= read_only and DUPLICATE_SAVE_TOOL not in read_only


def test_the_state_folder_is_closed_to_file_tools(tree, tmp_path):
    state = tree / "state"
    engine = Engine(load_policy({"filesystem": {"roots": [str(tree)], "writable_roots": [str(tree)]}}), transfer_dir=state)
    put(tree, {"a": b"data", "b": b"data"})
    scan_id = engine.execute("start_duplicate_scan", {"path": str(tree)})["scan_id"]
    finish(engine.duplicates, scan_id)
    assert engine.execute("get_duplicate_report", {"scan_id": scan_id})["totals"]["groups"] == 1
    with pytest.raises(PolicyViolation):
        engine.execute("read_file", {"path": str(state / duplicates.FOLDER / scan_id / "report.json")})
    engine.shutdown()
