"""TEMPORARY (removed before merge; copied into tests/ by the flake-check workflow).

After run_command returns, classify the child its command started: gone, exited but its pid still
listed (the process object is kept by an open handle), or still running (not signalled)."""

import ctypes
import os
import time
from collections import Counter

import psutil
import pytest
from test_regressions import _spawner, _wait_for_pid

from contextbridge.computer.commands import run_command
from helpers import python_cmd

SYNCHRONIZE = 0x00100000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WAIT_TIMEOUT = 0x102
STILL_ACTIVE = 259


def classify(pid: int, created: float) -> str:
    try:
        if psutil.Process(pid).create_time() != created:
            return "gone (pid reused)"
    except psutil.NoSuchProcess:
        return "gone"
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    handle = k32.OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return f"listed, OpenProcess failed ({ctypes.get_last_error()})"
    try:
        waited = k32.WaitForSingleObject(ctypes.c_void_p(handle), 0)
        code = ctypes.c_ulong()
        k32.GetExitCodeProcess(ctypes.c_void_p(handle), ctypes.byref(code))
    finally:
        k32.CloseHandle(ctypes.c_void_p(handle))
    if waited == WAIT_TIMEOUT:
        return f"STILL RUNNING (exit code {code.value})"
    return f"exited (code {code.value}) but pid still listed"


def report(line: str) -> None:
    print(f"\n::warning title=probe::{line}", flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(line + "\n\n")


@pytest.mark.skipif(os.name != "nt", reason="Windows probe")
def test_probe_child_state_after_run_command(policy, workspace):
    seen = Counter()
    examples = []
    try:
        for attempt in range(150):
            pid_file = workspace / "work" / f"probe{attempt}.pid"
            run_command(policy, python_cmd(_spawner(pid_file, then="")), timeout_seconds=30)
            pid, created = _wait_for_pid(pid_file)
            state = classify(pid, created)
            seen[state] += 1
            if not state.startswith("gone") and len(examples) < 5:
                time.sleep(0.5)
                examples.append(f"attempt {attempt}: {state}; 0.5 s later: {classify(pid, created)}")
            try:
                psutil.Process(pid).kill()
            except psutil.Error:
                pass
    except Exception as exc:
        report(f"PROBE error after {sum(seen.values())} attempts: {exc!r}")
        raise
    report(f"PROBE child state after run_command returned: {dict(seen)}")
    for example in examples:
        report(f"PROBE {example}")
    assert not any(state.startswith("STILL RUNNING") for state in seen), dict(seen)
