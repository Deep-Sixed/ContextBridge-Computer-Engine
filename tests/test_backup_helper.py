"""The privileged backup helper (``scripts/backup-helper.ps1``, docs/disk-backup-design.md D8).

Its PowerShell functions run here against made-up disks and a stand-in for wbadmin. The last tests, on a
Windows CI machine only, install it for real.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from contextbridge.computer import backup, hardware
from contextbridge.computer.backup_jobs import BackupJobs
from contextbridge.computer.policy import PolicyViolation

WINDOWS = os.name == "nt"
SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
HELPER = SCRIPTS / "backup-helper.ps1"
POWERSHELL = shutil.which("powershell.exe" if WINDOWS else "pwsh")
pytestmark = pytest.mark.skipif(POWERSHELL is None, reason="needs PowerShell")
windows_only = pytest.mark.skipif(not WINDOWS, reason="Windows rights")

JOB, OTHER = "a" * 32, "b" * 32
IMAGE = "Backup 2026-12-26 101112"
SYSTEM, BACKUPS, DATA = "disk_" + "1" * 24, "disk_" + "2" * 24, "disk_" + "3" * 24
GUID = "31bf4202-6ce3-4f13-b40f-5ea707b56d3d"
POLICY = {"version": 1, "sources": [SYSTEM, DATA], "min_free_bytes": 100,
          "repositories": [{"path": "D:\\WindowsImageBackup", "disk_id": BACKUPS}]}
# As wbadmin printed it on Windows 11 (S2 evaluation), carriage returns aside.
LISTING = f"This will back up (EFI System Partition),(C:),(\\\\?\\Volume{{{GUID}}}\\) to D:."
OUTPUT = ["Retrieving volume information...", LISTING, "Creating a shadow copy of the volumes specified for backup...",
          "Creating a backup of volume (EFI System Partition) (200.00 MB), copied (100%).",
          "Creating a backup of volume (C:), copied (94%).", "The backup operation successfully completed."]

FAKE = """
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
plan = json.load(open(os.path.join(here, "plan.json")))
with open(os.path.join(here, "calls"), "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1] == "stop":
    # Windows ignores this until it has begun the backup, some time after wbadmin starts.
    stops = [x for x in open(os.path.join(here, "calls")) if '"stop"' in x]
    if len(stops) <= plan["deaf"]:
        sys.exit(2)
    open(os.path.join(here, "stopped"), "w").close()
    sys.exit(0)
for line in plan["output"]:
    print(line, flush=True)
end = time.time() + plan["hang"]
while time.time() < end:
    if os.path.exists(os.path.join(here, "stopped")):
        sys.exit(5)
    time.sleep(0.05)
sys.exit(plan["exit"])
"""

# What the tests put in place of Windows: disks, rights, the machine's key and wbadmin itself.
STANDINS = r"""
$T = [Environment]::GetEnvironmentVariable('CB_TEST')
. (Join-Path $T 'backup-helper.ps1')
$HeartbeatSeconds = 0
$StopWaitSeconds = 20
$StopRetrySeconds = 1
function Test-Administrator { $true }
function Test-Trusted([string]$Path) { $true }
function Test-PrivateFolder([string]$Path) { -not (Test-Path (Join-Path $T 'open')) }
function Initialize-Repository([string]$Path) { }
function Assert-Repository([string]$Path) { }
function Get-RepositoryFolder($Repository) { Join-Path $T 'repo' }
function Get-ComputerFolder { 'PC' }
function Set-Marker([string]$Folder) { $false }
function Get-FreeBytes([string]$Letter) { [long](Get-Content (Join-Path $T 'free')) }
function Get-Disks { (Get-Content -Raw (Join-Path $T 'disks.json') | ConvertFrom-Json) | ForEach-Object { $_ } }
function Get-Wbadmin { Join-Path $T 'wbadmin.cmd' }
"""


def _environment(**extra) -> dict[str, str]:
    # CI starts the tests from PowerShell 7, whose module folders Windows PowerShell must not inherit.
    return {**{k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}, **extra}


def ps(script: str, folder: Path, timeout: float = 90) -> str:
    env = _environment(CB_TEST=str(folder), DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1", POWERSHELL_TELEMETRY_OPTOUT="1")
    path = folder / "run.ps1"
    path.write_text(script, encoding="ascii")
    done = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", *(["-ExecutionPolicy", "Bypass"] if WINDOWS else []),
                           "-File", str(path)], capture_output=True, text=True, timeout=timeout, env=env, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def part(kind="Basic", letter="", fs="NTFS", used=10, free=0, guid="00000000-0000-0000-0000-000000000000"):
    return {"Type": kind, "Size": 50, "Path": f"\\\\?\\Volume{{{guid}}}\\", "Letter": letter, "FileSystem": fs,
            "Used": used, "Free": free}


def disk(id_, number, *partitions, bus="NVMe", system=False, **extra):
    return {"Id": id_, "Hardware": None, "Number": number, "Bus": bus, "Offline": False, "ReadOnly": False,
            "Boot": system, "System": system, "Partitions": list(partitions), **extra}


def machine():
    """The P70 as evaluated: Windows on one disk, the repository on another, and a data disk."""
    return [disk(SYSTEM, 0, part("System", fs="FAT32"), {**part("Reserved", fs=""), "Path": None}, part(letter="C", used=300),
                 part("Recovery", guid=GUID), system=True),
            disk(BACKUPS, 1, part(letter="D", free=1000)),
            disk(DATA, 2, part(letter="E"), part(guid=GUID))]


@pytest.fixture
def helper(tmp_path):
    folder = tmp_path / "helper"
    (folder / "state").mkdir(parents=True)
    shutil.copy(HELPER, folder)
    (folder / "fake.py").write_text(FAKE)
    for name, files in (("Backup 2026-12-24 071617", ("old.vhdx",)), (IMAGE, ("c.vhdx", "Esp.vhdx", "BackupSpecs.xml"))):
        (folder / "repo" / "PC" / name).mkdir(parents=True)
        for file in files:
            (folder / "repo" / "PC" / name / file).write_bytes(file.encode() * 1000)
    wrapper = folder / "wbadmin.cmd"
    if WINDOWS:
        wrapper.write_text(f'@"{sys.executable}" "{folder / "fake.py"}" %*\n')
    else:
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{folder / "fake.py"}" "$@"\n')
        wrapper.chmod(0o755)

    class Helper:
        path = folder

        def __call__(self, *requests, disks=None, policy=POLICY, output=OUTPUT, hang=0, exit=0, free=1000, deaf=0):
            for name, value in (("disks.json", disks or machine()), ("policy.json", policy),
                                ("plan.json", {"output": output, "hang": hang, "exit": exit, "deaf": deaf})):
                (folder / name).write_text(json.dumps(value))
            (folder / "free").write_text(str(free))
            for name in ("calls", "stopped"):
                (folder / name).unlink(missing_ok=True)
            calls = "".join(f"try {{ Invoke-Helper '{r}' $T }} catch {{ 3 }}\n" for r in requests)
            return [int(x) for x in ps(STANDINS + calls, folder).split()]

        def each(self, scenarios):
            """The result of a start of job 0, 1, 2... under each (disks, policy), in one PowerShell."""
            script = STANDINS
            self()
            for n, (disks, policy) in enumerate(scenarios):
                (folder / f"disks{n}").write_text(json.dumps(disks or machine()))
                (folder / f"policy{n}").write_text(json.dumps(policy or POLICY))
                script += "".join(f"Copy-Item (Join-Path $T '{x}{n}') (Join-Path $T '{x}.json')\n" for x in ("disks", "policy"))
                script += f"try {{ Invoke-Helper 'start.{n:032x}.{SYSTEM}.D' $T }} catch {{ 3 }}\n"
            return [int(x) for x in ps(script, folder).split()]

        def record(self, job=JOB):
            return json.loads((folder / "state" / f"{job}.json").read_text())

        def calls(self):
            path = folder / "calls"
            return [json.loads(x) for x in path.read_text().splitlines()] if path.exists() else []

    return Helper()


START = f"start.{JOB}.{SYSTEM}.D"


# ------------------------------------------------------------------------------------------ requests


def test_a_backup_of_the_system_disk(helper):
    assert helper(START) == [0]
    record = helper.record()
    assert (record["state"], record["error"], record["exit_code"]) == ("succeeded", None, 0)
    assert record["volume_percent"] == 94 and record["finished_at"] and record["repository"] == "D:\\WindowsImageBackup"
    assert helper.calls() == [["start", "backup", "-backupTarget:D:", "-include:C:", "-allCritical", "-vssCopy", "-quiet"]]


def test_a_stop_that_comes_too_early_is_repeated(helper):
    began = time.monotonic()
    assert helper(START, hang=60, free=1, deaf=2) == [1]
    assert helper.record()["error_code"] == "low_space"
    assert [c[0] for c in helper.calls()] == ["start", "stop", "stop", "stop"]
    assert time.monotonic() - began < 30


def test_the_backup_is_stopped_also_when_wbadmin_had_to_be_killed(helper):
    """Another process does the copying, and goes on without wbadmin."""
    script = STANDINS + f"$StopWaitSeconds = 2\n[void](Invoke-Helper '{START}' $T)\n"
    helper()
    (helper.path / "free").write_text("1")
    (helper.path / "plan.json").write_text(json.dumps({"output": OUTPUT, "hang": 60, "exit": 0, "deaf": 99}))
    (helper.path / "calls").unlink(missing_ok=True)
    ps(script, helper.path)
    assert helper.record()["error_code"] == "low_space"
    assert helper.calls()[-1][0] == "stop" and len(helper.calls()) >= 3


def test_a_data_disk_is_backed_up_without_the_parts_windows_starts_from(helper):
    listing = f"This will back up New Volume(E:),(\\\\?\\Volume{{{GUID}}}\\) to D:."
    assert helper(f"start.{JOB}.{DATA}.D", output=[listing]) == [0]
    assert helper.calls()[0][3:] == [f"-include:E:,\\\\?\\Volume{{{GUID}}}", "-vssCopy", "-quiet"]


def test_a_wbadmin_that_ends_at_once_is_still_judged_by_what_it_did(helper):
    """Seen in CI: the helper asked for the start time of a process that was already gone."""
    (helper.path / "out").write_text("\n".join(OUTPUT) + "\n")
    show = f'@type "{helper.path / "out"}"\n' if WINDOWS else f'#!/bin/sh\ncat "{helper.path / "out"}"\n'
    (helper.path / "wbadmin.cmd").write_text(show)
    jobs = [f"{n:032x}" for n in range(15)]
    assert helper(*(f"start.{job}.{SYSTEM}.D" for job in jobs)) == [0] * 15, [helper.record(j)["error"] for j in jobs]


def test_what_is_not_exactly_a_request_does_nothing(helper):
    bad = ["", "start", f"start.{JOB}", START + ".x", START + " ", START.replace("D", "d"), START.replace("D", "DD"),
           f"start.{JOB.upper()}.{SYSTEM}.D", f"start.{JOB}.{SYSTEM[:-1]}.D", f"stop.{JOB}", f"cancel.{JOB}",
           "cancel...\\policy", f"start.{JOB}.{SYSTEM}.D -allCritical", f"verify.{JOB}", f"verify.{JOB}.D.x", f"verify.{JOB}.d", "START" + START[5:]]
    assert helper(*bad) == [2] * len(bad)
    assert helper.calls() == [] and list((helper.path / "state").iterdir()) == []


def test_a_job_runs_once_however_often_it_is_asked_for(helper):
    assert helper(START, START) == [0, 2]
    assert len(helper.calls()) == 1


def test_a_policy_that_is_not_exactly_right_allows_nothing(helper):
    wrong = [
        {"version": 2}, {"sources": []}, {"sources": ["C:"]}, {"repositories": []}, {"extra": 1}, {"min_free_bytes": -1},
        {"min_free_bytes": "1"}, {"repositories": [{"path": "D:\\Users", "disk_id": BACKUPS}]},
        {"repositories": [{"path": "\\\\nas\\WindowsImageBackup", "disk_id": BACKUPS}]},
        {"repositories": [{"path": "D:\\WindowsImageBackup", "disk_id": None}]},
    ]
    assert helper.each([(None, {**POLICY, **change}) for change in wrong]) == [3] * len(wrong)
    assert helper.calls() == []


# -------------------------------------------------------------------------------------------- refusals


def _on_source():
    disks = machine()[:1]
    disks[0]["Partitions"].append(part(letter="D", free=1000))
    return {"disks": disks, "policy": {**POLICY, "repositories": [{"path": "D:\\WindowsImageBackup", "disk_id": SYSTEM}]}}


def _with(index, **changes):
    disks = machine()
    disks[index].update(changes)
    return disks


REFUSED = {
    "source_not_approved": {"policy": {**POLICY, "sources": [DATA]}},
    "repository_not_approved": {"policy": {**POLICY, "repositories": [{"path": "F:\\WindowsImageBackup", "disk_id": BACKUPS}]}},
    "source_missing": {"disks": machine()[1:]},
    "source_offline": {"disks": _with(0, Offline=True)},
    "split_system": {"disks": _with(0, Boot=False)},
    "source_empty": {"disks": _with(0, Partitions=[part("Reserved", fs="")])},
    "unsupported_partition": {"disks": _with(0, Partitions=[part(letter="C"), part(fs="")])},
    "repository_missing": {"disks": [machine()[0]]},
    # Another drive has the letter now, or the approved one cannot be told apart any more.
    "repository_changed": {"disks": _with(1, Id=DATA)},
    "repository_disk_unknown": {"disks": _with(1, Bus="File Backed Virtual")},
    "repository_read_only": {"disks": _with(1, ReadOnly=True)},
    "repository_filesystem": {"disks": _with(1, Partitions=[part(letter="D", fs="exFAT", free=1000)])},
    "not_enough_space": {"disks": _with(1, Partitions=[part(letter="D", free=440)])},
    "same_disk": _on_source(),
}


def test_refused_before_anything_is_written(helper):
    assert helper.each([(c.get("disks"), c.get("policy")) for c in REFUSED.values()]) == [1] * len(REFUSED)
    records = [helper.record(f"{n:032x}") for n in range(len(REFUSED))]
    assert [r["error_code"] for r in records] == list(REFUSED)
    assert all(r["state"] == "failed" and r["error"] and r["finished_at"] for r in records)
    assert helper.calls() == []


# ------------------------------------------------------------------------------------- while it runs


@pytest.mark.parametrize(("line", "code"), [
    (LISTING.replace("(C:)", "(C:),Work(E:)"), "unapproved_volume"),  # -allCritical can reach other disks
    (LISTING.replace(GUID, "99999999-6ce3-4f13-b40f-5ea707b56d3d"), "unapproved_volume"),
    ("Something else entirely", "unknown_output"),
])
def test_a_backup_of_more_than_the_approved_disk_is_stopped(helper, line, code):
    assert helper(START, output=[line, OUTPUT[4]], hang=60) == [1]
    assert helper.record()["error_code"] == code
    assert [c[0] for c in helper.calls()] == ["start", "stop"]


def test_running_out_of_space_stops_it(helper):
    assert helper(START, hang=60, free=99) == [1]
    assert helper.record()["error_code"] == "low_space" and helper.calls()[-1] == ["stop", "job", "-quiet"]


def test_a_failure_of_wbadmin_is_reported(helper):
    assert helper(START, exit=3) == [1]
    record = helper.record()
    assert (record["error_code"], record["exit_code"], record["state"]) == ("backup_failed", 3, "failed")


def test_a_backup_others_can_open_is_not_called_good(helper):
    (helper.path / "open").touch()
    assert helper(START) == [1]
    assert helper.record()["error_code"] == "repository_open"


def test_cancelling_and_starting_another_while_one_runs(helper):
    helper(hang=60)  # writes the scenario
    script = STANDINS + f"""
$exe = (Get-Process -Id $PID).Path
$first = Join-Path $T 'first.ps1'
Set-Content -LiteralPath $first -Value ((Get-Content -Raw (Join-Path $T 'run.ps1')).Split([char]35)[0] + "exit (Invoke-Helper '{START}' `$T)")
$p = Start-Process $exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$first`"" -PassThru
$null = $p.Handle
$end = [DateTime]::UtcNow.AddSeconds(40)
while (-not (Test-Path (Join-Path $T 'calls')) -and [DateTime]::UtcNow -lt $end) {{ Start-Sleep -Milliseconds 100 }}
Invoke-Helper 'start.{OTHER}.{SYSTEM}.D' $T
Invoke-Helper 'cancel.{JOB}' $T
[void]$p.WaitForExit(40000)
$p.ExitCode
"""
    # Everything before the first '#' is what the second process needs too: put one after the stand-ins.
    script = script.replace(STANDINS, STANDINS + "#\n", 1)
    assert [int(x) for x in ps(script, helper.path).split()] == [1, 0, 1]
    assert helper.record(OTHER)["error_code"] == "busy"
    record = helper.record()
    assert (record["state"], record["error_code"]) == ("cancelled", "cancelled")
    assert [c[0] for c in helper.calls()] == ["start", "stop"]
    assert not [p for p in (helper.path / "state").iterdir() if p.name.startswith("cancel")]


# Stands in for the helper's pause between two readings, so that these tests depend on no clock and no second thread:
# the record is finished during the third pause, or never.
def _reading_again(path: Path, whole: str | None) -> str:
    finish = f"if ($global:Pauses -eq 3) {{ [IO.File]::WriteAllText('{path}', '{whole}') }}" if whole else ""
    return f"""
$global:Pauses = 0
function Start-Sleep([int]$Milliseconds) {{ if ($Milliseconds -ne 100) {{ throw 'another pause' }}; $global:Pauses++; {finish} }}
$lock = [IO.File]::Open((Join-Path $T 'state/lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try {{ $said = Invoke-Helper 'cancel.{JOB}' $T }} catch {{ $said = 'error' }}
$lock.Dispose()
$said
$global:Pauses
"""


@pytest.mark.parametrize("half", ["", '{"state":"run'])
def test_cancelling_while_the_record_is_being_written(helper, half):
    """The helper empties the record before it writes it; a cancel read it at that instant in CI and failed."""
    helper(START)
    path = helper.path / "state" / f"{JOB}.json"
    whole = json.dumps({**helper.record(), "state": "running"})
    path.write_text(half, encoding="utf-8")
    assert ps(STANDINS + _reading_again(path, whole), helper.path).split() == ["0", "3"]
    assert (helper.path / "state" / f"cancel-{JOB}").exists()


@pytest.mark.parametrize("never", ["", '{"state":"run'])
def test_a_record_that_never_becomes_readable_is_given_up_on(helper, never):
    """Reading again is bounded: ten readings with nine pauses of 0.1 s, then an error, and no cancellation is claimed."""
    helper(START)
    path = helper.path / "state" / f"{JOB}.json"
    path.write_text(never, encoding="utf-8")
    assert ps(STANDINS + _reading_again(path, None), helper.path).split() == ["error", "9"]
    assert not (helper.path / "state" / f"cancel-{JOB}").exists()


@pytest.mark.parametrize("request_", [f"cancel.{OTHER}", START])
def test_a_job_that_was_cut_off_is_not_left_running(helper, request_):
    state = helper.path / "state"
    # The process ID now belongs to something else, which must be left alone.
    (state / f"{OTHER}.json").write_text(json.dumps(
        {"job_id": OTHER, "state": "running", "process_id": os.getpid(), "process_started": 1}))
    for n in range(60):
        (state / f"{n:032x}.json").write_text(json.dumps({"job_id": f"{n:032x}", "state": "failed"}))
        os.utime(state / f"{n:032x}.json", (n, n))
    (state / "keep.json").write_text("{}")
    assert helper(request_) == [0]
    assert (helper.record(OTHER)["state"], helper.record(OTHER)["error_code"]) == ("failed", "interrupted")
    assert ["stop", "job", "-quiet"] not in helper.calls()
    assert len([p for p in state.iterdir() if re.fullmatch(r"[0-9a-f]{32}\.json", p.name)]) <= 51
    assert (state / "keep.json").exists() and not (state / f"{0:032x}.json").exists()


# ------------------------------------------------------------------------------------------- verifying


VERIFY = f"verify.{OTHER}.D"


def manifest(helper):
    return json.loads((helper.path / "state" / "manifest-D.json").read_text())


def test_the_newest_image_is_read_back_and_can_be_verified(helper):
    assert helper(START, VERIFY) == [0, 0]
    made = manifest(helper)
    image = helper.path / "repo" / "PC" / IMAGE
    assert (made["computer"], made["folder"], made["source"], made["job_id"]) == ("PC", IMAGE, SYSTEM, JOB)
    assert {f["name"]: (f["size"], f["sha256"]) for f in made["files"]} == {
        p.name: (p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest()) for p in image.iterdir()}
    assert made["last_verified"] and made["problem"] is None
    record = helper.record(OTHER)
    assert (record["kind"], record["state"], record["folder"], record["percent"]) == ("verify", "succeeded", IMAGE, 100)
    assert helper.record()["kind"] == "backup" and helper.record()["folder"] == IMAGE
    assert [c[0] for c in helper.calls()] == ["start"]


@pytest.mark.parametrize("damage", ["flip", "shorten", "remove", "replace"])
def test_one_changed_byte_fails(helper, damage):
    assert helper(START) == [0]
    image = helper.path / "repo" / "PC" / IMAGE
    file = image / "c.vhdx"
    data = bytearray(file.read_bytes())
    if damage == "flip":
        data[3456] ^= 1
        file.write_bytes(data)
    elif damage == "shorten":
        file.write_bytes(data[:-1])
    elif damage == "remove":
        file.unlink()
    else:
        image.rename(image.with_name("Backup 2026-12-27 000000"))
    assert helper(VERIFY) == [1]
    code = "image_missing" if damage == "replace" else "image_changed"
    assert helper.record(OTHER)["error_code"] == code and manifest(helper)["problem"] == code
    assert manifest(helper)["last_verified"] is None


def test_a_damaged_image_stays_so_and_a_new_backup_starts_over(helper):
    assert helper(START, VERIFY) == [0, 0]
    # A backup that fails may have changed the image, so nothing vouches for it any more.
    assert helper(f"start.{'c' * 32}.{SYSTEM}.D", exit=3) == [1]
    assert not (helper.path / "state" / "manifest-D.json").exists()
    assert helper(f"verify.{'d' * 32}.D") == [1]
    assert helper.record("d" * 32)["error_code"] == "no_manifest"


def test_verifying_checks_the_drive_too(helper):
    assert helper(START) == [0]
    assert helper(VERIFY, disks=_with(1, Id=DATA)) == [1]
    assert helper.record(OTHER)["error_code"] == "repository_changed"
    assert helper(f"verify.{'c' * 32}.F") == [1]
    assert helper.record("c" * 32)["error_code"] == "repository_not_approved"
    assert manifest(helper)["problem"] is None  # says nothing about the image


def test_success_without_an_image_is_no_success(helper):
    shutil.rmtree(helper.path / "repo")
    assert helper(START) == [1]
    assert helper.record()["error_code"] == "image_missing"


def test_paging_and_hibernation_files_are_not_counted(helper):
    helper()
    root = helper.path / "drive"
    (root / "hiberfil.sys").mkdir(parents=True)
    (root / "pagefile.sys").write_bytes(b"p" * 300)
    (root / "swapfile.sys").write_bytes(b"s" * 50)
    script = STANDINS + """
Get-SkippedBytes (Join-Path $T 'drive')
Get-SkippedBytes (Join-Path $T 'none')
$volume = [pscustomobject]@{ Size = [uint64]510000000000; SizeRemaining = [uint64]272229465088 }
function Get-SkippedBytes([string]$Root) { if ($Root -ceq 'C:\\') { [long]26554322944 } else { throw $Root } }
Get-UsedBytes $volume 'C'
Get-UsedBytes $volume ''
$volume.SizeRemaining = [uint64]509999999999
Get-UsedBytes $volume 'C'
"""
    assert ps(script, helper.path).split() == ["300", "0", "211216211968", "237770534912", "0"]


@windows_only
def test_locked_system_files_can_be_measured(helper):
    """The agent and the helper must count alike, on this computer's own paging file."""
    helper()
    script = STANDINS + "Get-SkippedBytes ($env:SystemDrive + '\\')"
    assert int(ps(script, helper.path)) == backup._skipped_bytes(os.environ["SYSTEMDRIVE"] + "\\")


def test_an_image_of_real_size_can_be_read(helper):
    """The size of the first image made on a real computer. Only the size is claimed; the file is small."""
    helper()
    script = STANDINS + f"""
$script:State = Join-Path $T 'state'
$record = [ordered]@{{ job_id = '{OTHER}' }}
$files = @([pscustomobject]@{{ name = 'c.vhdx'; size = [long]198693617664 }}, [pscustomobject]@{{ name = 'Esp.vhdx'; size = [long]58720256 }})
@(Read-ImageFiles $record (Join-Path $T 'repo/PC/{IMAGE}') $files | Where-Object {{ $_.sha256 }}).Count
Get-Percent 99844524688 199689049376
Get-Percent 199689049375 199689049376
Get-Percent 199689049376 3
Get-Percent 0 0
"""
    assert ps(script, helper.path).split() == ["2", "50", "99", "100", "100"]


def test_reading_can_be_cancelled(helper):
    helper()
    (helper.path / "state" / f"cancel-{OTHER}").touch()
    script = STANDINS + f"""
$script:State = Join-Path $T 'state'
$files = @([pscustomobject]@{{ name = 'c.vhdx'; size = 6000 }})
try {{ [void](Read-ImageFiles ([ordered]@{{ job_id = '{OTHER}' }}) (Join-Path $T 'repo/PC/{IMAGE}') $files) }}
catch {{ $_.Exception.Data['code'] }}
"""
    assert ps(script, helper.path).split() == ["cancelled"]


# ----------------------------------------------------------------------------------- the same disk IDs


def test_disk_ids_match_those_of_list_disks(helper):
    key = "0123456789abcdef0123456789abcdef"
    serials = ["S4EWNX0R123456", " wd-wx 11_A2B.", "0000_0000.", "123", "1234567890", "ZZZZ", "A1b2", "0123456789ABCDEFGHIJ"]
    script = STANDINS + "".join(
        f"$s = Get-UsableSerial '{s}'; if ($s) {{ Get-DiskId '{key}' $s }} else {{ 'none' }}\n" for s in serials)
    expected = []
    for s in serials:
        usable = hardware._usable_serial(s)
        expected.append(hardware._opaque(key.encode(), "disk", usable) if usable else "none")
    assert ps(script, helper.path).split() == expected
    assert expected.count("none") == 5


@windows_only
def test_this_computers_disks_get_the_ids_list_disks_gives(helper, make_policy):
    script = STANDINS.replace("function Get-Disks {", "function Unused {") + "ConvertTo-Json -Depth 4 @(Get-Disks)"
    mine = {d["Number"]: d["Id"] for d in json.loads(ps(script, helper.path))}
    assert mine == {d["number"]: d["disk_id"] for d in hardware.list_disks(make_policy())["disks"]}


# ---------------------------------------------------------------------------------------------- rights


@windows_only
def test_who_may_change_the_helper_and_open_a_repository(helper, tmp_path):
    out = ps(f"""
. '{HELPER}'
$mine = Join-Path $env:CB_TEST 'mine'
[void](New-Item -ItemType Directory $mine)
"ordinary folder trusted: $(Test-Trusted $mine) private: $(Test-PrivateFolder $mine)"
"windows folder trusted: $(Test-Trusted ([Environment]::SystemDirectory)) private: $(Test-PrivateFolder ([Environment]::SystemDirectory))"
""", helper.path)
    assert "ordinary folder trusted: False private: False" in out
    assert "windows folder trusted: True private: False" in out


@windows_only
def test_the_repository_folder_is_made_private_and_marked(helper):
    if not _is_admin():
        pytest.skip("needs administrator rights")
    out = ps(f"""
. '{HELPER}'
$new = Join-Path $env:CB_TEST 'new'
Initialize-Repository $new
Initialize-Repository $new
"private: $(Test-PrivateFolder $new) marked: $(Test-Path -LiteralPath (Join-Path $new $Marker))"
$open = Join-Path $env:CB_TEST 'folder'
[void](New-Item -ItemType Directory $open)
try {{ Initialize-Repository $open }} catch {{ $_.Exception.Data['code'] }}
$link = Join-Path $env:CB_TEST 'link'
[void](New-Item -ItemType Junction -Path $link -Value $new)
try {{ Initialize-Repository $link }} catch {{ $_.Exception.Data['code'] }}
""", helper.path)
    assert out.split("\n")[0].strip() == "private: True marked: True"
    assert out.split()[-2:] == ["repository_open", "repository_redirected"]


def _is_admin() -> bool:
    import ctypes

    return bool(ctypes.windll.shell32.IsUserAnAdmin())


# --------------------------------------------------------------------------------------- the installer


def _install(*args, check=True):
    return subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
         str(SCRIPTS / "install-backup-helper.ps1"), *args], capture_output=True, text=True, timeout=120, check=check,
        env=_environment())


@windows_only
def test_the_installer_refuses_what_it_cannot_approve():
    assert "Name at least one -Source" in _install("-DryRun", check=False).stderr
    wrong = _install("-Source", SYSTEM, "-Repository", "D:\\WindowsImageBackup", "-DryRun", check=False)
    assert wrong.returncode != 0 and "No connected disk has the ID" in re.sub(r"\s+", " ", wrong.stderr)
    assert "Would remove" in _install("-Uninstall", "-DryRun").stdout


@windows_only
def test_the_disks_windows_reports_can_be_worked_with(tmp_path):
    """Made-up disks hide what Windows really returns, such as no path at all for a reserved partition."""
    shutil.copy(HELPER, tmp_path)
    script = """
$ErrorActionPreference = 'Stop'
. (Join-Path $env:CB_TEST 'backup-helper.ps1')
foreach ($disk in @(Get-Disks)) {
    if (@($disk.Partitions | Where-Object { $_.Path -isnot [string] }).Count) { "path of disk $($disk.Number)" }
    $source = [pscustomobject]@{ Disk = $disk; Include = @() }
    $listing = @($disk.Partitions | Where-Object { $_.Path } | ForEach-Object { "($($_.Path))" }) -join ','
    if (Find-ForeignVolume $listing $source) { "foreign volume on disk $($disk.Number)" }
    if (-not (Find-ForeignVolume '(\\\\?\\Volume{00000000-0000-0000-0000-000000000000}\\)' $source)) { 'nothing is foreign' }
}
'done'
"""
    assert ps(script, tmp_path).split("\n")[0].strip() == "done"


@windows_only
@pytest.mark.skipif(not os.environ.get("GITHUB_ACTIONS"), reason="installs a SYSTEM task: only on a throwaway CI machine")
def test_the_installed_task_runs_as_system_for_a_user_who_cannot_change_it(tmp_path, make_policy):
    """The disks of a CI machine have no usable IDs, so the installer runs with made-up ones; the task it
    registers is real, and refuses the job because no such disk is connected."""
    installer = (SCRIPTS / "install-backup-helper.ps1").read_text(encoding="ascii")
    hook = ". (Join-Path $PSScriptRoot 'backup-helper.ps1')\n"
    assert installer.count(hook) == 1
    fake = (f"function Get-Disks {{ [pscustomobject]@{{ Id = '{SYSTEM}'; Partitions = @() }}; "
            f"[pscustomobject]@{{ Id = '{BACKUPS}'; Partitions = @([pscustomobject]@{{ Letter = 'D' }}) }} }}\n")
    (tmp_path / "install-backup-helper.ps1").write_text(installer.replace(hook, hook + fake), encoding="ascii")
    shutil.copy(HELPER, tmp_path)
    folder = Path(os.environ["ProgramFiles"]) / "ContextBridge Backup Helper"
    try:
        out = ps(rf"""
$ErrorActionPreference = 'Stop'
$password = 'Cb1!' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$secret = ConvertTo-SecureString $password -AsPlainText -Force
[void](New-LocalUser -Name cbagent -Password $secret)
& '{tmp_path}\install-backup-helper.ps1' -Source {SYSTEM} -Repository 'D:\WindowsImageBackup' -AgentUser cbagent
$log = Join-Path $env:PUBLIC 'cb-helper-test.txt'
$inner = @'
$ErrorActionPreference = 'Stop'
$folder = Join-Path $env:ProgramFiles 'ContextBridge Backup Helper'
$log = Join-Path $env:PUBLIC 'cb-helper-test.txt'
function Try-It([string]$What, [scriptblock]$Do) {{
    try {{ [void](& $Do); "$What allowed" }} catch {{ "$What refused" }} }}
$lines = @()
$lines += Try-It 'policy' {{ Add-Content -LiteralPath "$folder\policy.json" 'x' }}
$lines += Try-It 'script' {{ Add-Content -LiteralPath "$folder\backup-helper.ps1" 'x' }}
$lines += Try-It 'record' {{ [IO.File]::WriteAllText("$folder\state\x", 'x') }}
$service = New-Object -ComObject Schedule.Service
$service.Connect()
$task = $service.GetFolder('\').GetTask('ContextBridge Backup Helper')
$lines += Try-It 'rights' {{ $task.SetSecurityDescriptor('D:(A;;FA;;;WD)', 0) }}
$lines += Try-It 'run' {{ $task.Run('{START}') }}
$end = [DateTime]::UtcNow.AddSeconds(60)
do {{ Start-Sleep -Milliseconds 500
    $record = try {{ [IO.File]::ReadAllText("$folder\state\{JOB}.json") | ConvertFrom-Json }} catch {{ $null }}
}} while (-not ($record -and $record.finished_at) -and [DateTime]::UtcNow -lt $end)
$lines += "record $($record.state) $($record.error_code)"
[IO.File]::WriteAllLines($log, $lines)
'@
$path = Join-Path $env:PUBLIC 'cb-helper-test.ps1'
[IO.File]::WriteAllText($path, $inner)
$credential = New-Object System.Management.Automation.PSCredential('cbagent', $secret)
$p = Start-Process powershell.exe -Credential $credential -WorkingDirectory $env:PUBLIC -PassThru -ArgumentList `
    '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $path
[void]$p.WaitForExit(90000)
Get-Content $log
(Get-ScheduledTask -TaskName 'ContextBridge Backup Helper').Principal.UserId
""", tmp_path, timeout=200)
        for line in ("policy refused", "script refused", "record refused", "rights refused", "run allowed",
                     "record failed source_missing"):
            assert line in out, out
        assert out.split()[-1] == "SYSTEM"
        # The agent's own way of asking, and of reading how it ended (backup_jobs.py).
        jobs = BackupJobs(make_policy())
        jobs._request(f"start.{OTHER}.{SYSTEM}.D")
        assert jobs._wait(OTHER, 60, lambda record: record["state"] != "running") is not None
        found = jobs.status(f"job_{OTHER}")["jobs"][0]
        assert (found["state"], found["error_code"]) == ("failed", "source_missing")
        assert jobs.cancel(f"job_{OTHER}")["state"] == "failed" and jobs.status()["count"] == 2
        with pytest.raises(PolicyViolation):  # an elevated agent's file tools cannot reach it either
            make_policy(filesystem={"roots": [os.environ["ProgramFiles"]], "writable_roots": []}).resolve(str(folder / "policy.json"))
    finally:
        removed = _install("-Uninstall", check=False)
        subprocess.run(["net", "user", "cbagent", "/delete"], capture_output=True, check=False)
    assert removed.returncode == 0 and not folder.exists(), removed.stderr
