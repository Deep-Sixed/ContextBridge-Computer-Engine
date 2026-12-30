"""An AI's live view of a computer's screen (docs/webrtc-desktop-design.md, milestone W1): both sides' supervisors.

The gateway's ``live_view`` tool opens a WebRTC connection to the device the first time a client looks, and then answers
from the newest picture that arrived. Setting the connection up is an ordinary device call of the same name, so the
scopes, the person's permission, revocation and the audit log apply to it as to any other tool. The device sends only
while the access session that person granted lives; the pictures themselves go straight from the device to the gateway.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib.util
import json
import os
import queue
import subprocess
import sys
import threading
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .audit import current_call, mark_started
from .capture import CaptureError, capture_supported
from .policy import DesktopPolicy, PolicyViolation
from .proctree import ProcessTree

ANSWER_SECONDS = 30.0  # to start a worker and gather addresses
MAX_LINE = 32 * 1024 * 1024
MAX_OFFER = 64 * 1024
MAX_VIEWS = 4  # live views open on this gateway at once
MAX_WAIT_SECONDS = 20.0
FIRST_PICTURE_SECONDS = 10.0
GAP_SECONDS = 3.0


class LiveViewError(CaptureError):
    """A live view that could not be shown; the message starts with ``live_unavailable``."""


def live_installed() -> bool:
    """Whether the optional packages are here (``pip install contextbridge[live-view]``)."""
    return all(importlib.util.find_spec(name) is not None for name in ("aiortc", "av", "PIL"))


def live_supported() -> bool:
    """Whether this computer can show its screen live: Windows only for now."""
    return capture_supported() and live_installed()


class Worker:
    """One :mod:`.live_worker` process. Calls block, so use them off the event loop."""

    def __init__(self, role: str) -> None:
        from .remote_desktop import _worker_env

        self._tree = ProcessTree(
            [sys.executable, "-m", "contextbridge.computer.live_worker", role], cwd=os.path.expanduser("~"),
            env=_worker_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            require_containment=True)
        self._replies: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._lock = threading.Lock()
        self._stopped = False
        self._stopping = threading.Lock()
        threading.Thread(target=self._read, name="live-view-replies", daemon=True).start()

    def _read(self) -> None:
        with contextlib.suppress(OSError, ValueError):  # closed underneath, or not JSON: the worker is of no more use
            while line := self._tree.proc.stdout.readline(MAX_LINE):
                self._replies.put(json.loads(line))
        self._replies.put(None)

    def ask(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Send ``message`` and wait for the answer. A worker that fails or doesn't answer is stopped."""
        with self._lock:
            try:
                self._tree.proc.stdin.write(json.dumps(message).encode() + b"\n")
                self._tree.proc.stdin.flush()
                reply = self._replies.get(timeout=timeout)
            except (OSError, ValueError, queue.Empty):
                reply = None
        if reply is None or "error" in reply:
            self.stop()
            raise LiveViewError(f"live_unavailable: {(reply or {}).get('error') or 'the live view stopped'}")
        return reply

    @property
    def running(self) -> bool:
        return not self._stopped and self._tree.proc.poll() is None

    def stop(self) -> None:
        with self._stopping:  # once: afterwards its process number may belong to something else
            if self._stopped:
                return
            self._stopped = True
        self._tree.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._tree.proc.wait(5)
        self._tree.release()


# ------------------------------------------------------------------------------------------------------- the device

class LiveSender:
    """The device's side: at most one live view, bound to the access session it was opened in."""

    source = "screen"  # tests use a generated picture

    def __init__(self, policy: DesktopPolicy, sensitive_processes: frozenset[str], sensitive_titles: tuple[str, ...],
                 start: Callable[[str], Worker] = Worker) -> None:
        self._policy, self._start = policy, start
        self._sensitive = {"sensitive_processes": sorted(sensitive_processes), "sensitive_titles": list(sensitive_titles)}
        self._lock = threading.Lock()
        self._worker: Worker | None = None

    def open(self, access: Any, session: Any, offer: str, monitor: int) -> dict[str, Any]:
        if not isinstance(offer, str) or not 0 < len(offer) <= MAX_OFFER:
            raise ValueError("offer must be a WebRTC session description")
        if isinstance(monitor, bool) or not 0 <= monitor < 64:
            raise ValueError("monitor must be an index from get_desktop_session")
        mark_started(level="desktop", monitor=monitor, access_id=session.access_id)
        live = self._policy.live
        with self._lock:
            self._stop()
            worker = self._start("send")
            # From here on the end of the session stops the worker, whoever ends it.
            self._worker = worker
            session.on_end.append(worker.stop)
        try:
            answer = worker.ask(
                {"offer": offer, "monitor": monitor, "fps": live.max_fps, "kbit": live.max_bitrate_mbit * 1000,
                 "max_pixels": self._policy.max_capture_pixels, "stun": list(live.stun_servers), "source": self.source,
                 **self._sensitive}, ANSWER_SECONDS)
            access.still_live(session)  # ended before the worker was known to it
        except Exception:
            worker.stop()
            raise
        return answer

    def _stop(self) -> None:
        worker, self._worker = self._worker, None
        if worker is not None:
            worker.stop()

    def shutdown(self) -> None:
        with self._lock:
            self._stop()


# ------------------------------------------------------------------------------------------------------ the gateway

@dataclass
class _View:
    worker: Worker
    monitor: int
    place: dict[str, Any]
    connection: Any  # the agent's connection it was opened over
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class LiveViews:
    """The gateway's side: one live view per client grant and device."""

    def __init__(self, router: Any, start: Callable[[str], Worker] = Worker) -> None:
        self._router, self._start = router, start
        self._views: OrderedDict[tuple[str, str], _View] = OrderedDict()
        self._opening: dict[tuple[str, str], asyncio.Lock] = {}

    async def look(self, device: str, *, monitor: int = 0, after: int | None = None, wait: float = 0) -> dict[str, Any]:
        if not live_installed():
            raise LiveViewError("live_unavailable: this gateway doesn't have the live view packages; its owner can add "
                                "them with pip install contextbridge[live-view]")
        if not 0 <= wait <= MAX_WAIT_SECONDS:
            raise ValueError(f"wait_seconds must be from 0 to {MAX_WAIT_SECONDS:g}")
        call = current_call()
        if call is None or not call.transfer_owner:
            raise PolicyViolation("live_view needs an authenticated client")
        key = (call.transfer_owner, device)
        async with self._opening.setdefault(key, asyncio.Lock()):
            view = self._views.get(key)
            if view is not None and (view.monitor != monitor or not view.worker.running
                                     or view.connection is not self._connection(device)):
                await self._drop(key)
                view = None
            if view is not None:
                self._views.move_to_end(key)
                picture = await self._ask(key, view, after, wait, GAP_SECONDS)
                if picture is not None:
                    mark_started(level="desktop", monitor=monitor)
                    return self._result(view, picture)
                # The device stopped sending. Asking it again gives the reason, such as consent_required.
            view = await self._open(key, device, monitor)
            picture = await self._ask(key, view, None, 0, FIRST_PICTURE_SECONDS)
            if picture is None:
                raise LiveViewError("live_unavailable: the device sent no picture; its screen may be locked or showing a "
                                    "Windows permission prompt")
            return self._result(view, picture)

    def _connection(self, device: str) -> Any:
        return self._router.hub.connection(device) if self._router.hub is not None else None

    async def _open(self, key: tuple[str, str], device: str, monitor: int) -> _View:
        while len(self._views) >= MAX_VIEWS:
            await self._drop(next(iter(self._views)))
        connection = self._connection(device)
        worker = await asyncio.to_thread(self._start, "receive")
        try:
            offer = await asyncio.to_thread(worker.ask, {"op": "offer"}, ANSWER_SECONDS)
            place = await self._router.call(device, "live_view", {"offer": offer["offer"], "monitor": monitor})
            answer = place.pop("answer", None)
            if not isinstance(answer, str) or len(answer) > MAX_OFFER:
                raise LiveViewError("live_unavailable: the device sent no answer")
            reply = await asyncio.to_thread(
                worker.ask, {"op": "answer", "sdp": answer, "address": getattr(connection, "address", None)}, ANSWER_SECONDS)
            if not reply.get("connected"):
                raise LiveViewError("live_unavailable: no direct route between the device and this gateway was found; "
                                    "desktop.live.stun_servers in the device's config may help")
        except BaseException:
            await asyncio.shield(asyncio.to_thread(worker.stop))
            raise
        view = self._views[key] = _View(worker, monitor, _place(place), connection)
        return view

    async def _ask(self, key: tuple[str, str], view: _View, after: int | None, wait: float, grace: float) -> dict[str, Any] | None:
        try:
            reply = await asyncio.to_thread(
                view.worker.ask, {"op": "view", "after": after, "wait": wait, "grace": grace}, max(wait, grace) + 10)
        except LiveViewError:
            reply = {}
        if "image" in reply:
            return reply
        await self._drop(key)
        return None

    @staticmethod
    def _result(view: _View, picture: dict[str, Any]) -> dict[str, Any]:
        place = view.place
        scale = picture["width"] / place["screen_width"] if place.get("screen_width") else 1.0
        return {**picture, "level": "desktop", "monitor": view.monitor, "monitors": place.get("monitors"),
                "origin": place.get("origin"), "scale": round(scale, 6)}

    async def _drop(self, key: tuple[str, str]) -> None:
        view = self._views.pop(key, None)
        if view is not None:
            await asyncio.to_thread(view.worker.stop)

    def close(self, owner: str | None = None) -> None:
        """Stop the live views of ``owner`` (a revoked grant), or all of them."""
        for key in [k for k in self._views if owner is None or k[0] == owner]:
            view = self._views.pop(key, None)
            if view is not None:
                threading.Thread(target=view.worker.stop, name="live-view-stop", daemon=True).start()


def _place(value: dict[str, Any]) -> dict[str, Any]:
    """Where the picture is on the device, as the device says: whole numbers only."""
    def whole(number: Any) -> int | None:
        return number if isinstance(number, int) and not isinstance(number, bool) and abs(number) < 1_000_000 else None

    origin = value.get("origin") if isinstance(value.get("origin"), dict) else {}
    return {**{k: whole(value.get(k)) for k in ("monitors", "screen_width", "screen_height")},
            "origin": {"x": whole(origin.get("x")), "y": whole(origin.get("y"))}}


