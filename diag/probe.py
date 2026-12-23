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

print("executable", sys.executable, "venv", sys.prefix != sys.base_prefix)
def signaled(pid_or_handle):
    return k.WaitForSingleObject(pid_or_handle, 0) == 0
N = int(sys.argv[1])
tmp = tempfile.mkdtemp()
st = dict(N=N, not_in_job=0, job_sizes={}, unsignaled=0, psutil_alive=0, psutil_alive_but_signaled=0, slowest_ms=0)
for i in range(N):
    f = os.path.join(tmp, f"c{i}.pid")
    kill = i % 4 >= 2
    code = ("import subprocess, sys, time\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
            f"open({f!r}, 'w').write(str(child.pid))\nprint('started', flush=True)\n" + ("time.sleep(60)" if kill else ""))
    tree = pt.ProcessTree([sys.executable, "-c", code], cwd=tmp, env=dict(os.environ),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    tree.proc.stdout.readline()
    pid = int(open(f).read())
    if i % 10 == 0: time.sleep(0.2)  # let a venv launcher start the real interpreter
    pids = job_pids(tree._job)
    st["not_in_job"] += pid not in pids
    st["job_sizes"][len(pids)] = st["job_sizes"].get(len(pids), 0) + 1
    h = k.OpenProcess(0x00101000, False, pid) if i % 2 else None
    if kill: tree.kill()
    tree.proc.wait()
    t0 = time.perf_counter()
    tree.release()
    ms = (time.perf_counter() - t0) * 1000
    if h:
        st["unsignaled"] += not signaled(h)
        k.CloseHandle(h)
    elif alive(pid):
        h2 = k.OpenProcess(0x00101000, False, pid)
        st["psutil_alive"] += 1
        st["psutil_alive_but_signaled"] += bool(h2 and signaled(h2))
        if h2: k.CloseHandle(h2)
    st["slowest_ms"] = max(st["slowest_ms"], round(ms, 1))
    tree.proc.stdout.close()
print("RESULT", st)
