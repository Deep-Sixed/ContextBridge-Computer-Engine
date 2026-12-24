"""Tool-call counts for the owner dashboard, read from the audit log.

Every tool call, on any listener, starts with one ``requested`` event (see ``computer/audit.py``),
so counting those per UTC day gives calls per day and per month. The log only grows, so the counter
reads what was appended since its last look; if the file shrank or was replaced, it starts over.
The events that follow an authorized call name the client that made it, which gives each client's last use.

When old entries are deleted (``audit.retention_days``), :func:`archive_counts` first writes each day's
count, and nothing else, beside the log. Days before the archive's ``before`` date come from the archive,
later ones from the log, so no day is counted twice even if a prune was interrupted.

Each account's calls are counted apart. A call from before accounts, or that names none, is the admin's.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from ..ownership import ADMIN

MAX_READ_BYTES = 64 * 1024 * 1024  # per refresh, so one look at a huge log cannot stall the page


KEEP_DAYS = 400  # archived counts older than this are dropped; the page shows six months


def archive_path(log: Path) -> Path:
    return log.with_name(log.name + ".usage.json")


def _read_archive(log: Path) -> tuple[str, dict[str, dict[str, int]]]:
    """(the first day not in the archive, calls per day by account). ``days`` holds the admin's."""
    try:
        data = json.loads(archive_path(log).read_text(encoding="utf-8"))
        found = {ADMIN: data["days"], **data.get("accounts", {})}
        return str(data["before"]), {str(a): {str(d): int(n) for d, n in days.items()} for a, days in found.items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "", {}


def _call_day(line: bytes) -> tuple[str, str] | None:
    """(day, account) of a call's ``requested`` event; None for any other line."""
    if b'"requested"' not in line:
        return None
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    if isinstance(entry, dict) and entry.get("event") == "requested" and isinstance(entry.get("ts"), str):
        # What the admin does on a user's device in an admin session is not the user's usage.
        return entry["ts"][:10], ADMIN if entry.get("admin_session") else str(entry.get("account") or ADMIN)
    return None


def _finished_call(line: bytes) -> tuple[str, dict[str, str]] | None:
    """(client id, its call) of a tool call's ``completed`` event; None for any other line."""
    if b'"completed"' not in line or b'"client"' not in line:
        return None
    try:
        entry = json.loads(line)
    except ValueError:
        return None
    if (
        not isinstance(entry, dict) or entry.get("event") != "completed" or not entry.get("tool")
        or not isinstance(entry.get("client"), str) or not isinstance(entry.get("ts"), str)
    ):
        return None
    return entry["client"], {"at": entry["ts"], "tool": str(entry["tool"]), "device": str(entry.get("device") or "")}


def archive_counts(log: Path, before: str) -> None:
    """Save the calls per day of every day before ``before`` (``YYYY-MM-DD``), keeping those saved earlier."""
    already, saved = _read_archive(log)
    if before <= already:
        return
    fresh: dict[str, Counter[str]] = {}
    with open(log, "rb") as fh:
        for line in fh:
            if (call := _call_day(line)) is not None and already <= call[0] < before:
                fresh.setdefault(call[1], Counter())[call[0]] += 1
    oldest = (date.fromisoformat(before) - timedelta(days=KEEP_DAYS)).isoformat()
    kept = {
        a: {d: n for d, n in {**saved.get(a, {}), **fresh.get(a, {})}.items() if d >= oldest} for a in {*saved, *fresh}
    }
    days = kept.pop(ADMIN, {})
    target = archive_path(log)
    tmp = target.with_name(target.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump({"before": before, "days": days, **({"accounts": kept} if kept else {})}, out, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


class UsageCounter:
    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._days: dict[str, Counter[str]] = {}  # account -> "2026-11-19" -> calls
        self._last: dict[str, dict[str, str]] = {}  # client id -> its latest call: at, tool, device
        self._offset = 0
        self._inode: int | None = None

    def _refresh(self) -> None:
        if self.path is None:
            return
        try:
            st = os.stat(self.path)
        except OSError:
            return
        if st.st_ino != self._inode or st.st_size < self._offset:
            self._days.clear()
            self._last.clear()
            self._offset, self._inode = 0, st.st_ino
        if st.st_size == self._offset:
            return
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self._offset)
                chunk = fh.read(MAX_READ_BYTES)
        except OSError:
            return
        end = chunk.rfind(b"\n") + 1  # a line still being written waits for the next look
        for line in chunk[:end].splitlines():
            if (call := _call_day(line)) is not None:
                self._days.setdefault(call[1], Counter())[call[0]] += 1
            elif (done := _finished_call(line)) is not None:
                self._last[done[0]] = done[1]
        self._offset += end

    def last_calls(self) -> dict[str, dict[str, str]]:
        """Each client's latest completed tool call (``at``, ``tool``, ``device``), by client id."""
        with self._lock:
            self._refresh()
            return dict(self._last)

    def summary(self, today: date | None = None, months: int = 6, *, account: str = ADMIN) -> dict[str, object]:
        """``account``'s calls: this month's, the daily average so far, and the last ``months`` months' totals."""
        today = today or datetime.now(timezone.utc).date()
        with self._lock:
            self._refresh()
            before, archived = _read_archive(self.path) if self.path is not None else ("", {})
            days = archived.get(account, {}) | {d: n for d, n in self._days.get(account, {}).items() if d >= before}
        month_key = today.strftime("%Y-%m")
        this_month = sum(n for d, n in days.items() if d.startswith(month_key))
        series = []
        year, month = today.year, today.month
        for _ in range(months):
            key = f"{year:04d}-{month:02d}"
            series.append((date(year, month, 1).strftime("%b"), sum(n for d, n in days.items() if d.startswith(key))))
            year, month = (year, month - 1) if month > 1 else (year - 1, 12)
        return {
            "this_month": this_month,
            "daily_average": round(this_month / today.day),
            "since": date(today.year, today.month, 1),
            "today": today,
            "months": list(reversed(series)),
        }
