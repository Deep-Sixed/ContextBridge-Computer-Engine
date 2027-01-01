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
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from .audit import current_call, mark_started
from .capture import CaptureError, Chooser, Window, capture_supported
from .live_input import LiveInput, describe, plan
from .policy import DesktopPolicy, PolicyViolation
from .proctree import ProcessTree

ANSWER_SECONDS = 30.0  # to start a worker and gather addresses
MAX_LINE = 32 * 1024 * 1024
MAX_OFFER = 64 * 1024
MAX_VIEWS = 4  # live views open on this gateway at once
MAX_WAIT_SECONDS = 20.0
FIRST_PICTURE_SECONDS = 10.0
GAP_SECONDS = 3.0
ACT_TIMEOUT_SECONDS = 45.0
UNHEARD_SECONDS = 2.5  # an action stops when the gateway has not said for this long that it still waits for it
MAX_WAITING = 4  # actions a device holds while one runs


PAUSED = {"paused": True, "message": "The person at the computer paused this, perhaps for something private. You get no "
          "picture until they go on. Wait, half a minute say, then look again. Your access is still there, so don't ask for "
          "it again."}


class _Paused(Exception):
    """The device answered that the person there has paused the session."""


class LiveViewError(CaptureError):
    """A live view that could not be shown; the message starts with ``live_unavailable``."""


def live_installed() -> bool:
    """Whether the optional packages are here (``pip install contextbridge[live-view]``)."""
    return all(importlib.util.find_spec(name) is not None for name in ("aiortc", "av", "PIL"))


def live_supported() -> bool:
    """Whether this computer can show its screen live: Windows only for now."""
    return capture_supported() and live_installed()


class Lease:
    """How long an action may go on without word that the gateway still waits for it. Once it has ended, it stays so."""

    def __init__(self) -> None:
        self._lock = threading.Lock()  # the worker's messages and the action come from different threads
        self._until: float | None = time.monotonic() + UNHEARD_SECONDS  # None once it has ended

    def _check(self) -> bool:
        if self._until is not None and time.monotonic() > self._until:
            self._until = None
        return self._until is not None

    @property
    def valid(self) -> bool:
        with self._lock:
            return self._check()

    def renew(self) -> None:
        with self._lock:
            if self._check():
                self._until = time.monotonic() + UNHEARD_SECONDS

    def cancel(self) -> None:
        with self._lock:
            self._until = None


class Worker:
    """One :mod:`.live_worker` process. Calls block, so use them off the event loop."""

    def __init__(self, role: str) -> None:
        from .remote_desktop import _worker_env

        self._tree = ProcessTree(
            [sys.executable, "-m", "contextbridge.computer.live_worker", role], cwd=os.path.expanduser("~"),
            env=_worker_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            require_containment=True)
        self._replies: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._inputs: queue.Queue[dict[str, Any] | None] = queue.Queue(MAX_WAITING)
        self._lock = threading.Lock()
        self._writing = threading.Lock()
        self._stopped = False
        self._stopping = threading.Lock()
        self.figures: dict[str, str] = {}  # what the sender last measured
        self._leases: dict[int, Lease] = {}  # of the actions handed over and not finished
        threading.Thread(target=self._read, name="live-view-replies", daemon=True).start()

    def _read(self) -> None:
        with contextlib.suppress(OSError, ValueError):  # closed underneath, or not JSON: the worker is of no more use
            while line := self._tree.proc.stdout.readline(MAX_LINE):
                message = json.loads(line)
                if "figures" in message:
                    self.figures = message["figures"]
                    continue
                if "beat" in message or "cancel" in message:
                    lease = self._leases.get(message.get("beat", message.get("cancel")))
                    if lease is not None:
                        lease.renew() if "beat" in message else lease.cancel()
                    continue
                if "input" not in message:
                    self._replies.put(message)
                    continue
                try:
                    self._leases[message["input"]] = Lease()
                    self._inputs.put_nowait(message)
                except queue.Full:
                    self._leases.pop(message["input"], None)
                    self.tell({"op": "acted", "id": message["input"],
                               "result": {"outcome": "refused", "reason": "too many actions at once"}})
        self._replies.put(None)
        with contextlib.suppress(queue.Full):
            self._inputs.put_nowait(None)

    def tell(self, message: dict[str, Any]) -> None:
        with self._writing, contextlib.suppress(OSError, ValueError):  # it has ended
            self._tree.proc.stdin.write(json.dumps(message).encode() + b"\n")
            self._tree.proc.stdin.flush()

    def answer_inputs(self, run: Callable[[dict[str, Any], Any, Callable[[], bool]], dict[str, Any]]) -> None:
        """Run the actions the worker hands over, one after another, and tell it how each went."""
        def serve() -> None:
            while self.running:
                with contextlib.suppress(queue.Empty):
                    message = self._inputs.get(timeout=1)
                    if message is None:
                        return
                    lease = self._leases[message["input"]]
                    result = run(message["action"], message.get("front"), lambda: lease.valid)  # noqa: B023 -- used at once
                    self._leases.pop(message["input"], None)
                    self.tell({"op": "acted", "id": message["input"], "result": result})

        threading.Thread(target=serve, name="live-input", daemon=True).start()

    def ask(self, message: dict[str, Any], timeout: float) -> dict[str, Any]:
        """Send ``message`` and wait for the answer. A worker that fails or doesn't answer is stopped."""
        with self._lock:
            self.tell(message)
            try:
                reply = self._replies.get(timeout=timeout)
            except queue.Empty:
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

    def __init__(self, policy: DesktopPolicy, chooser: Chooser, start: Callable[[str], Worker] = Worker) -> None:
        self._policy, self._chooser, self._start = policy, chooser, start
        self._sensitive = {"sensitive_processes": sorted(chooser.sensitive_processes),
                           "sensitive_titles": list(chooser.sensitive_titles)}
        self.owner_in_control: Callable[[], bool] = lambda: False  # set by the agent: the owner's own remote desktop
        self._lock = threading.Lock()
        self._worker: Worker | None = None
        self._turn = threading.Lock()  # for the mouse and keyboard, across one view and the next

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
            session.on_end.append(worker.stop)  # and a pause
            session.figures = lambda: worker.figures if worker.running else {}
        try:
            access.still_live(session)
            answer = worker.ask(
                {"offer": offer, "monitor": monitor, "fps": live.max_fps, "kbit": live.max_bitrate_mbit * 1000,
                 "max_pixels": self._policy.max_capture_pixels, "stun": list(live.stun_servers), "source": self.source,
                 "control": session.mode == "control", **self._sensitive}, ANSWER_SECONDS)
            if session.mode == "control":
                actions = self._input(access, session, answer, worker)
                session.on_end.insert(0, actions.stop)
                worker.answer_inputs(actions.run)
            access.still_live(session)  # ended before the worker was known to it
        except Exception:
            worker.stop()
            access.still_live(session)  # says so if a pause or the end is why
            raise
        return {**answer, "mode": session.mode}

    def _input(self, access: Any, session: Any, place: dict[str, Any], worker: Worker) -> LiveInput:
        call = current_call()

        def record(event: str, **fields: Any) -> None:
            if call is not None:
                call.log.record(event, client=call.client, access_id=session.access_id,
                                **({"device": call.device} if call.device else {}), **fields)

        def occupied() -> str | None:
            if access.prompt_open:
                return "a permission prompt is open on the computer"
            if self.owner_in_control():
                return "owner"
            return None if self.usable() else "the screen is locked or showing a Windows permission prompt"

        def allowed() -> None:
            access.still_live(session)
            if not worker.running:  # the connection is lost, or another view took its place: nobody is looking any more
                raise LiveViewError("live_unavailable: the live view ended")

        def acted() -> None:
            session.actions += 1

        origin = place["origin"]
        return LiveInput((origin["x"], origin["y"], place["screen_width"], place["screen_height"]), self._chooser,
                         self.backend, self.windows, allowed=allowed, occupied=occupied,
                         record=record, bar=lambda: session.banner, acted=acted, turn=self._turn)

    # Windows itself, kept apart so that tests can stand in for it.

    @staticmethod
    def backend() -> Any:  # pragma: no cover - Windows
        from .remote_input import WindowsBackend

        return WindowsBackend()

    @staticmethod
    def windows() -> Sequence[Window]:  # pragma: no cover - Windows
        from .capture import _windows_screen
        from .desktop import per_monitor_dpi

        with per_monitor_dpi():
            return _windows_screen().windows()

    @staticmethod
    def usable() -> bool:  # pragma: no cover - Windows
        from .desktop import _windows_session

        return bool(_windows_session().get("usable"))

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
    size: dict[str, int] = field(default_factory=dict)  # of the pictures given out
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class LiveViews:
    """The gateway's side: one live view per client grant and device."""

    def __init__(self, router: Any, start: Callable[[str], Worker] = Worker) -> None:
        self._router, self._start = router, start
        self._views: OrderedDict[tuple[str, str], _View] = OrderedDict()
        self._opening: dict[tuple[str, str], asyncio.Lock] = {}
        self._actions = 0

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
            try:
                view = await self._open(key, device, monitor)
            except _Paused:
                return dict(PAUSED)
            picture = await self._ask(key, view, None, 0, FIRST_PICTURE_SECONDS)
            if picture is None:
                raise LiveViewError("live_unavailable: the device sent no picture; its screen may be locked or showing a "
                                    "Windows permission prompt")
            return self._result(view, picture)

    async def forget(self, device: str) -> None:
        """Drop the caller's live view: it is giving its access back, or asking for another."""
        call = current_call()
        if call is not None and call.transfer_owner:
            await self._drop((call.transfer_owner, device))

    async def act(self, device: str, frame: int, action: dict[str, Any]) -> dict[str, Any]:
        """Carry out one action, decided on picture ``frame``, over the client's open live view."""
        call = current_call()
        if call is None or not call.transfer_owner:
            raise PolicyViolation("live_act needs an authenticated client")
        key = (call.transfer_owner, device)
        async with self._opening.setdefault(key, asyncio.Lock()):
            view = self._views.get(key)
            if view is None or not view.worker.running or view.connection is not self._connection(device):
                raise LiveViewError("live_unavailable: there is no live view open; look with live_view first")
            if view.place.get("mode") != "control":
                raise PolicyViolation("consent_required: the person at the computer allowed viewing only; end that access and "
                                      "call request_desktop_access with mode: control")
            # From pixels in the picture to a share of it: the device maps that to its own monitor.
            for name, size in (("x", "width"), ("y", "height"), ("to_x", "width"), ("to_y", "height")):
                if action.get(name) is None:
                    action.pop(name, None)
                elif not 0 <= action[name] < view.size[size]:
                    raise ValueError(f"{name} lies outside the picture")
                else:
                    action[name] = (action[name] + 0.5) / view.size[size]
            plan(action)  # malformed ones end here; the device checks again
            mark_started(level="desktop", monitor=view.monitor, **describe(action))
            self._actions += 1
            try:
                reply = await asyncio.to_thread(
                    view.worker.ask, {"op": "act", "id": self._actions, "frame": frame, "action": action}, ACT_TIMEOUT_SECONDS)
            except asyncio.CancelledError:
                # Nobody waits for it any more. Without this view the device hears that, and stops.
                asyncio.get_running_loop().run_in_executor(None, view.worker.stop)
                raise
            except LiveViewError:
                await self._drop(key)
                raise LiveViewError("indeterminate: the live view was lost, so the action may have run or not; look before "
                                    "you try again") from None
            result = reply.pop("result")
            if result.get("outcome") != "completed":
                sent = f" ({result['characters_sent']} characters were typed)" if "characters_sent" in result else ""
                raise LiveViewError(f"{str(result.get('outcome'))[:20]}: {str(result.get('reason'))[:300]}{sent}")
            if "image" not in reply:
                raise LiveViewError("completed, but no picture followed; look with live_view")
            return self._result(view, reply)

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
            if place.get("paused") is True:
                raise _Paused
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
        view.size = {"width": picture["width"], "height": picture["height"]}
        scale = picture["width"] / place["screen_width"] if place.get("screen_width") else 1.0
        return {**picture, "level": "desktop", "monitor": view.monitor, "monitors": place.get("monitors"),
                "origin": place.get("origin"), "scale": round(scale, 6), "mode": place.get("mode")}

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
            "origin": {"x": whole(origin.get("x")), "y": whole(origin.get("y"))},
            "mode": "control" if value.get("mode") == "control" else "view"}
