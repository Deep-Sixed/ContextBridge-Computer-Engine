"""Temporary: new.py with the original kill/_end_job wait."""
import sys
new, old = open(sys.argv[1], encoding="utf-8").read(), open(sys.argv[2], encoding="utf-8").read()
def part(t):
    return t.index("    def _end_job("), t.index("    def _close_job(")
a, b = part(new); c, d = part(old)
out = new[:a] + old[c:d] + new[b:]
needle = "                self._exiting += _open_job_processes(job)\n                _kernel32.Terminate"
assert out.count(needle) == 1
out = out.replace(needle, "                _kernel32.Terminate")
open(sys.argv[3], "w", encoding="utf-8").write(out)
