"""Temporary: time what happens to a job's grandchild around ProcessTree.release() on Windows."""
import ctypes, os, subprocess, sys, tempfile, time
from ctypes import wintypes
import psutil
from contextbridge.computer import proctree as pt

k = pt._kernel32
k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k.OpenProcess.restype = wintypes.HANDLE
k.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
k.WaitForSingleObject.restype = wintypes.DWORD

class PidList(ctypes.Structure):
    _fields_ = [("Assigned", wintypes.DWORD), ("InList", wintypes.DWORD), ("Ids", ctypes.c_size_t * 64)]

def job_pids(job):
    info = PidList()
    ok = k.QueryInformationJobObject(job, 3, ctypes.byref(info), ctypes.sizeof(info), None)
    return list(info.Ids[: info.InList]) if ok else None

def alive(pid):
    try:
        return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False

print("executable", sys.executable, "base", getattr(sys, "_base_executable", None), "prefix", sys.prefix, sys.base_prefix)
N = int(sys.argv[1]) if len(sys.argv) > 1 else 100
tmp = tempfile.mkdtemp()
stats = {"not_in_job": 0, "none_queries": 0, "unsignaled_at_zero": 0, "psutil_alive_after_signal_close": 0, "release_alive": 0}
lingers = []
for i in range(N):
    pid_file = os.path.join(tmp, f"c{i}.pid")
    code = ("import subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({pid_file!r}, 'w').write(str(child.pid))\n"
            "print('started', flush=True)\n")
    instrument = i % 2 == 0 and "plain" not in sys.argv
    tree = pt.ProcessTree([sys.executable, "-c", code], cwd=tmp, env=dict(os.environ),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    tree.proc.stdout.readline()
    pid = int(open(pid_file).read())
    pids = job_pids(tree._job)
    if pids is not None and pid not in pids:
        stats["not_in_job"] += 1
    if not instrument:  # exactly what run_command does
        tree.proc.wait()
        tree.release()
        if alive(pid):
            stats["release_alive"] += 1
            t0 = time.perf_counter()
            while alive(pid) and time.perf_counter() - t0 < 5:
                time.sleep(0.001)
            lingers.append(round((time.perf_counter() - t0) * 1000, 1))
        tree.proc.stdout.close(); tree.proc.stderr.close()
        continue
    h = k.OpenProcess(0x00100000 | 0x1000, False, pid)
    tree.proc.wait()
    job = tree._job
    k.TerminateJobObject(job, 1)
    t0 = time.perf_counter()
    while True:
        a = pt._active_processes(job)
        if a is None:
            stats["none_queries"] += 1
        if a == 0:
            break
        time.sleep(0.001)
    if k.WaitForSingleObject(h, 0) != 0:
        stats["unsignaled_at_zero"] += 1
        k.WaitForSingleObject(h, 5000)
    k.CloseHandle(h)
    tree._close_job()
    if alive(pid):
        stats["psutil_alive_after_signal_close"] += 1
    tree.proc.stdout.close(); tree.proc.stderr.close()
print("N", N, stats, "linger ms", lingers)
