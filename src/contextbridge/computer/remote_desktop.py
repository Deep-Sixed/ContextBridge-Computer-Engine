"""Remote desktop for the device's owner, on the device (milestones R1 and R2a; docs/remote-desktop-design.md).

The gateway decides who may connect and sends ``remote_desktop`` messages over the agent's existing connection.
This module asks the person at the computer, opens a listener on 127.0.0.1 that Tailscale Serve passes viewers to,
checks each viewer itself, and streams the screen. It is not a tool: no scope, grant or MCP client reaches it.

A viewer is accepted only with the single-use ticket the gateway issued **and** Tailscale's word that it is a
machine of the same user this device is signed in as.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import importlib.util
import json
import math
import os
import secrets
import statistics
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from websockets.asyncio.server import ServerConnection, serve
from websockets.datastructures import Headers
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Request, Response

from . import tailnet_serve
from .consent import ALLOW, DENY, DENY_TODAY, DISMISSED, HOTKEY_TEXT, SessionStatus
from .policy import RemoteDesktopPolicy
from .proctree import ProcessTree
from .remote_input import InputThread, WindowsBackend
from .stream_worker import DELTA, HEADER, KEY, STATUS

LEASE_SECONDS = 10.0
TICKET_SECONDS = 30.0
RESUME_SECONDS = 10.0
PROMPT_SECONDS = 60.0
COOLDOWN_SECONDS = 300.0
FIRST_MESSAGE_SECONDS = 5.0
MAX_BAD_TICKETS = 5
MAX_FRAME_BYTES = 32 * 1024 * 1024
MIN_KBIT = 1500
MIN_WINDOW, MAX_WINDOW = 3, 10
STATIC = Path(__file__).parent / "static"
PAGES = {"/": ("viewer.html", "text/html; charset=utf-8"), "/viewer.js": ("viewer.js", "text/javascript; charset=utf-8"),
         "/viewer.css": ("viewer.css", "text/css; charset=utf-8")}
STREAM_PATH = "/stream"
ROUTE_NAMES = {"direct": "Direct", "peer_relay": "Peer relay", "derp": "DERP"}
BANNER_TITLE = "ContextBridge: your screen is being viewed"
CONTROL_BANNER_TITLE = "ContextBridge: your computer is being controlled"
INPUT_MESSAGES = frozenset({"move", "by", "button", "wheel", "key", "text", "release"})
POINTER_SECONDS = 0.05


def supported() -> bool:
    """Whether this computer can stream its screen: Windows, with the remote-desktop extra installed."""
    return os.name == "nt" and importlib.util.find_spec("av") is not None


@dataclass(frozen=True)
class OwnerPrompt:
    """What the person at the computer is asked. Unlike the AI's prompt, it says a person is asking."""

    minutes: int
    hotkey: bool = True
    control: bool = False

    @property
    def title(self) -> str:
        return f"ContextBridge: someone is asking to {'control your computer' if self.control else 'see your screen'}"

    @property
    def heading(self) -> str:
        return f"A person is asking to {'control your computer' if self.control else 'see your screen'}."

    @property
    def allow_label(self) -> str:
        return "Allow control" if self.control else "Allow viewing"

    @property
    def paragraphs(self) -> tuple[str, ...]:
        stop = f"with {HOTKEY_TEXT} or the Stop button on the banner" if self.hotkey else "with the Stop button on the banner"
        return (
            "They signed in to ContextBridge as this device's owner, with a fresh authenticator code. This is a person, "
            "not an AI assistant.",
            f"They will see everything on your screen, live, for up to {_duration(self.minutes)}. " + (
                "They will also be able to use your mouse and keyboard, in any program." if self.control
                else "They cannot use your mouse or keyboard."),
            "If this isn't you and nobody told you to expect it, choose Deny.",
            f"You can stop it at any time {stop}.",
        )


def _duration(minutes: int) -> str:
    hours, rest = divmod(minutes, 60)
    parts = [f"{n} {unit}{'' if n == 1 else 's'}" for n, unit in ((hours, "hour"), (rest, "minute")) if n]
    return " ".join(parts) or "a minute"


class Refused(Exception):
    """The session can't open or go on; the message is shown to the owner."""


@dataclass
class Session:
    session_id: str
    ticket: bytes  # SHA-256 of the ticket; emptied once used
    minutes: int
    lease: float
    control: bool = False
    machines: frozenset[str] | None = None  # the only Tailscale machines that may view; None: any of the owner's
    state: str = "asking"  # asking, ready, live, ended
    reason: str = ""
    ticket_until: float = 0.0
    deadline: float = 0.0
    bad_tickets: int = 0
    resume: bytes = b""  # SHA-256 of what the page shows to reconnect
    viewer_address: str = ""
    viewer: tailnet_serve.Viewer | None = None
    left_at: float | None = None
    connection: ServerConnection | None = None
    routes: list[str] = field(default_factory=list)
    sent_bytes: int = 0
    measured: deque[tuple[float, int, int]] = field(default_factory=lambda: deque(maxlen=2))  # when, bytes, frames
    acked: int = 0
    clicks: int = 0
    keys: int = 0
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    os_session: tuple[Any, Any] = (None, None)


class Flow:
    """How many frames may be on their way, and at what bitrate, from how the viewer keeps up. No I/O, so the rules
    are tested by themselves. A stalled viewer holds at most ``MAX_WINDOW`` frames and nothing queues behind them."""

    def __init__(self, fps: int, max_kbit: int) -> None:
        self.fps, self.max_kbit = fps, max_kbit
        self.kbit = min(max_kbit, 8000)
        self.window = MIN_WINDOW
        self.granted = 0  # frames the worker may still send
        self.sent: dict[int, float] = {}  # frames sent and not yet drawn
        self.ages: deque[tuple[float, float]] = deque(maxlen=600)  # (when, seconds from capture to drawn and back)
        self.rtt = 0.0
        self._best = math.inf

    def restart(self) -> int:
        """Start over for a new connection; returns the credit to give the worker."""
        self.sent.clear()
        self.granted = self.window
        return self.granted

    def arrived(self) -> None:
        self.granted = max(0, self.granted - 1)

    def shown(self, stamp: int, now: float) -> bool:
        """The viewer drew the frame captured at ``stamp`` (microseconds). False for one it wasn't sent."""
        if self.sent.pop(stamp, None) is None:
            return False
        self.ages.append((now, max(0.0, now - stamp / 1e6)))
        return True

    def grant(self) -> int:
        """How many more frames to allow the worker now, counted as given."""
        more = max(0, self.window - len(self.sent) - self.granted)
        self.granted += more
        return more

    def adjust(self, now: float) -> None:
        """Once a second: resize the window for the round trip, and the bitrate for how late frames are."""
        self.window = min(MAX_WINDOW, max(MIN_WINDOW, math.ceil(self.rtt * self.fps) + 2))
        recent = [age for when, age in self.ages if now - when <= 1.0]
        if not recent:
            if self.sent:  # frames are out and none came back
                self.kbit = max(MIN_KBIT, round(self.kbit * 0.5))
            return
        age = statistics.median(recent)
        self._best = min(self._best * 1.01, age)  # drifts up, so a route that got slower becomes the new normal
        if age > self._best + 0.12:
            self.kbit = max(MIN_KBIT, round(self.kbit * 0.7))
        else:
            self.kbit = min(self.max_kbit, round(self.kbit * 1.08))

    def latency_ms(self, now: float) -> float | None:
        """Capture to drawn, for the last second: the measured time less half a round trip for the way back."""
        recent = [age for when, age in self.ages if now - when <= 1.0]
        return round(max(0.0, statistics.median(recent) - self.rtt / 2) * 1000, 1) if recent else None


class Worker:
    """The capture process. Frames reach ``on_record`` on the event loop."""

    def __init__(self, command: Sequence[str], on_record: Callable[[int, int, bytes], None],
                 on_exit: Callable[[], None]) -> None:
        self._loop = asyncio.get_running_loop()
        self._on_record, self._on_exit = on_record, on_exit
        self._tree = ProcessTree(list(command), cwd=os.path.expanduser("~"), env=_worker_env(), stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, require_containment=True)
        threading.Thread(target=self._read, name="remote-desktop-frames", daemon=True).start()

    def tell(self, command: str) -> None:
        with contextlib.suppress(OSError, ValueError):
            self._tree.proc.stdin.write(command.encode() + b"\n")
            self._tree.proc.stdin.flush()

    def _read(self) -> None:
        out = self._tree.proc.stdout
        with contextlib.suppress(OSError, ValueError, RuntimeError):  # closed underneath, or the loop has stopped
            while True:
                head = out.read(HEADER.size)
                if len(head) < HEADER.size:
                    break
                length, kind, stamp = HEADER.unpack(head)
                if length > MAX_FRAME_BYTES:
                    break
                data = out.read(length)
                if len(data) < length:
                    break
                self._loop.call_soon_threadsafe(self._on_record, kind, stamp, data)
        with contextlib.suppress(RuntimeError):
            self._loop.call_soon_threadsafe(self._on_exit)

    def stop(self) -> None:
        """Ends capture at once. Blocks briefly, so call it off the event loop."""
        self._tree.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._tree.proc.wait(5)
        self._tree.release()


def _worker_env() -> dict[str, str]:
    """Only what Python, the graphics drivers and FFmpeg need; no credentials from the agent's environment."""
    keep = ("PATH", "SystemRoot", "windir", "SystemDrive", "TEMP", "TMP", "LOCALAPPDATA", "ProgramData", "ProgramFiles",
            "USERPROFILE", "HOME", "LANG", "VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME")
    return {k: v for k in keep if (v := os.environ.get(k))}


class RemoteDesktop:
    """The device's one remote desktop session. Everything but the blocking calls runs on the agent's event loop."""

    def __init__(
        self,
        policy: RemoteDesktopPolicy,
        ui: Any,
        *,
        device: str,
        report: Callable[[dict[str, Any]], Awaitable[None]],
        log: Callable[..., None] = lambda event, **fields: None,
        served: Callable[[int], tailnet_serve.Served] = tailnet_serve.served,
        tailnet: Callable[[], dict[str, Any]] = tailnet_serve.status,
        worker_command: Sequence[str] | None = None,
        clock: Callable[[], float] = time.perf_counter,  # the clock frames are stamped with
        input_backend: Callable[[], Any] | None = None,
        input_refused: Callable[[], bool] = lambda: False,  # an AI's request is on the screen, say
        state: Path | None = None,  # where a refusal is remembered, so restarting the agent doesn't forget it
    ) -> None:
        self.policy, self.ui, self.device = policy, ui, device
        self._report, self._log, self._served, self._tailnet, self._clock = report, log, served, tailnet, clock
        self._command = tuple(worker_command or (
            sys.executable, "-m", "contextbridge.computer.stream_worker", "screen", str(policy.max_fps),
            str(min(8000, policy.max_bitrate_mbit * 1000))))
        self._input_backend, self._input_refused = input_backend, input_refused
        self._input: InputThread | None = None
        self._session: Session | None = None
        self._used: deque[str] = deque(maxlen=1024)
        self._refusal = state / "remote-desktop-refused.json" if state is not None else None
        self._refused_until = self._load_refusal()  # wall clock
        self._tasks: set[asyncio.Task[Any]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._site: tailnet_serve.Served | None = None
        self._worker: Worker | None = None
        self._flow = Flow(policy.max_fps, policy.max_bitrate_mbit * 1000)
        self._waiting_for_key = True
        self._outgoing: asyncio.Queue[tuple[int, int, bytes] | str] = asyncio.Queue()
        self.capture: dict[str, Any] = {}

    # ------------------------------------------------------------------------------------------ the gateway's side

    def handle(self, message: dict[str, Any]) -> None:
        """A ``remote_desktop`` message from the gateway. Malformed ones are ignored: nothing opens."""
        self._loop = asyncio.get_running_loop()
        op, session_id = message.get("op"), message.get("session")
        if not isinstance(session_id, str) or not 16 <= len(session_id) <= 64:
            return
        current = self._session
        if op == "open":
            self._open(session_id, message)
        elif current is not None and current.session_id == session_id:
            if op == "renew":
                current.lease = self._clock() + LEASE_SECONDS
            elif op == "close":
                self.end(str(message.get("reason") or "closed")[:64])

    def _open(self, session_id: str, message: dict[str, Any]) -> None:
        def refuse(why: str) -> None:
            self._log("remote_desktop_refused", session=session_id, reason=why)
            self._spawn(self._tell({"session": session_id, "state": "ended", "reason": why}))

        ticket, minutes = message.get("ticket_sha256"), message.get("minutes")
        now = self._clock()
        if session_id in self._used:
            return refuse("this session was already used")
        self._used.append(session_id)
        mode = message.get("mode")
        if self.policy.mode not in ("view", "control") or mode not in ("view", "control"):
            return refuse("remote desktop is off on this device (remote_desktop.mode)")
        if mode == "control" and self.policy.mode != "control":
            return refuse("this device allows viewing only (remote_desktop.mode)")
        if not isinstance(ticket, str) or len(ticket) != 64 or any(c not in "0123456789abcdef" for c in ticket):
            return refuse("the request was malformed")
        if self._session is not None:
            return refuse("another remote desktop session is open on this device")
        if (wait := self._refused_until - time.time()) > 0:
            left = max(1, math.ceil(wait / 60))
            return refuse(f"the person at the device stopped or refused the last session; try again in {left} "
                          f"minute{'' if left == 1 else 's'}")
        machines = message.get("machines")
        if machines is not None and not (isinstance(machines, list) and 0 < len(machines) <= 50
                                         and all(isinstance(m, str) and m for m in machines)):
            return refuse("the request was malformed")
        limit = self.policy.max_minutes
        wanted = minutes if isinstance(minutes, int) and not isinstance(minutes, bool) and minutes > 0 else limit
        session = Session(session_id, bytes.fromhex(ticket), min(wanted, limit), now + LEASE_SECONDS, mode == "control",
                          None if machines is None else frozenset(machines))
        self._session = session
        self._spawn(self._run(session))

    def _load_refusal(self) -> float:
        """Until when the person refused, as saved. A time that can't be right (past the longest refusal, a day, or
        unreadable) counts as a fresh refusal: a damaged file must not open the way to a new prompt."""
        if self._refusal is None:
            return 0.0
        try:
            until = float(json.loads(self._refusal.read_text(encoding="utf-8"))["until"])
        except FileNotFoundError:
            return 0.0
        except (OSError, ValueError, KeyError, TypeError):
            return time.time() + COOLDOWN_SECONDS
        return until if until <= time.time() + 26 * 3600 else time.time() + COOLDOWN_SECONDS

    def _refuse_until(self, until: float) -> None:
        self._refused_until = max(self._refused_until, until)
        if self._refusal is not None:
            with contextlib.suppress(OSError):  # it still holds in memory
                self._refusal.parent.mkdir(parents=True, exist_ok=True)
                temporary = self._refusal.with_suffix(".tmp")
                temporary.write_text(json.dumps({"until": self._refused_until}), encoding="utf-8")
                os.replace(temporary, self._refusal)

    def end(self, why: str) -> None:
        """End the session, if any; the first reason counts. On the event loop only."""
        session = self._session
        if session is not None and not session.reason:
            session.reason = why
            session.wake.set()

    def _end_from_thread(self, session: Session, why: str) -> None:
        def end() -> None:
            if self._session is session:
                self.end(why)

        loop = self._loop
        if loop is not None:
            with contextlib.suppress(RuntimeError):
                loop.call_soon_threadsafe(end)

    def _stopped(self, session: Session, why: str) -> None:
        """The banner's Stop or its keys, on the banner's thread. The viewer can press them too: that is the owner
        leaving, not someone here refusing, so it starts no cooldown."""
        played = self._input
        if why in ("stop_button", "hotkey") and played is not None:
            time.sleep(0.05)  # for the press to be heard on the thread that tells them apart
            if not played.pressed_here():
                why = "disconnected"
        self._end_from_thread(session, why)

    async def machine(self) -> str:
        """This device's own Tailscale machine ID, or empty while Tailscale doesn't say."""
        try:
            return tailnet_serve.own_machine(await asyncio.to_thread(self._tailnet))
        except tailnet_serve.TailscaleUnavailable:
            return ""

    async def shutdown(self) -> None:
        self.end("agent_stopped")
        if self._tasks:
            await asyncio.wait(list(self._tasks), timeout=10)

    def _spawn(self, work: Any) -> None:
        task = asyncio.ensure_future(work)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _tell(self, fields: dict[str, Any]) -> None:
        with contextlib.suppress(Exception):  # the gateway may be away; its lease decides what happens then
            await self._report({"type": "remote_desktop", **fields})

    # ------------------------------------------------------------------------------------------------- a session

    async def _run(self, session: Session) -> None:
        banner = server = None
        watch = asyncio.ensure_future(self._watch(session))
        try:
            self._site = await asyncio.to_thread(self._served, self.policy.port)
            await self._ask(session)
            server = await self._listen()
            session.ticket_until = self._clock() + TICKET_SECONDS
            session.state = "ready"
            await self._tell({"session": session.session_id, "state": "ready", "url": self._site.origin + "/"})
            while session.state == "ready" and not session.reason:
                if self._clock() > session.ticket_until:
                    raise Refused("no viewer connected in time")
                await self._pause(session, 0.25)
            if session.reason:
                return
            banner = await asyncio.to_thread(self.ui.show_session_bar, lambda: self._bar_status(session),
                                             lambda why: self._stopped(session, why),
                                             title=CONTROL_BANNER_TITLE if session.control else BANNER_TITLE)
            if session.reason:
                return
            if session.control:
                self._input = await asyncio.to_thread(self._start_input, banner)
            self._start_worker(session)
            await self._tell({"session": session.session_id, "state": "live", **self._summary(session)})
            await self._pump(session)
        except (Refused, tailnet_serve.TailscaleUnavailable) as exc:
            session.reason = session.reason or str(exc)
        except Exception as exc:  # noqa: BLE001 -- whatever failed, the session ends and says so
            session.reason = session.reason or f"it failed on the device ({type(exc).__name__})"
        finally:
            session.state = "ended"
            session.reason = session.reason or "closed"
            watch.cancel()
            played, self._input = self._input, None
            if played is not None:  # first of all: nothing stays pressed
                await asyncio.to_thread(played.close)
                session.clicks, session.keys = played.state.clicks, played.state.presses
            worker, self._worker = self._worker, None
            if worker is not None:  # nothing is captured from here on
                await asyncio.to_thread(worker.stop)
            if session.connection is not None:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(session.connection.close(4000, session.reason[:100]), 2)
            if server is not None:
                server.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(server.wait_closed(), 3)
            if banner is not None:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(banner.close)
            if session.reason in ("stop_button", "hotkey", "denied"):
                self._refuse_until(time.time() + COOLDOWN_SECONDS)
            self._session = None
            summary = self._summary(session)
            self._log("remote_desktop_ended", session=session.session_id, reason=session.reason, **summary)
            await self._tell({"session": session.session_id, "state": "ended", "reason": session.reason, **summary})

    @staticmethod
    async def _pause(session: Session, seconds: float) -> None:
        """Wait, but not past the session's end."""
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(session.wake.wait(), seconds)
        if not session.reason:
            session.wake.clear()

    async def _ask(self, session: Session) -> None:
        desktop = await asyncio.to_thread(self.ui.session)
        if not desktop.get("usable"):
            what = "it can't be shown" if self.policy.unattended else "nobody can answer at the device"
            raise Refused(f"{what}: {desktop.get('reason') or 'there is no usable desktop'}")
        if self.policy.unattended:  # this device's own setting; the gateway can't choose it
            self._log("remote_desktop_decided", session=session.session_id, button="unattended", user=desktop.get("user"))
            session.os_session = _identity(desktop)
            session.deadline = self._clock() + session.minutes * 60
            return
        await self._tell({"session": session.session_id, "state": "asking"})
        prompt = OwnerPrompt(session.minutes, hotkey=await asyncio.to_thread(self.ui.hotkey_available),
                             control=session.control)
        answer = await asyncio.to_thread(self.ui.ask, prompt, PROMPT_SECONDS, lambda: bool(session.reason))
        self._log("remote_desktop_decided", session=session.session_id, button=answer, user=desktop.get("user"))
        if session.reason:
            raise Refused(session.reason)
        if answer == DENY_TODAY:
            tomorrow = (datetime.now() + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            self._refuse_until(tomorrow.timestamp())
        if answer in (DENY, DENY_TODAY, DISMISSED):
            session.reason = "denied"
            raise Refused("denied")
        if answer != ALLOW:
            raise Refused("nobody at the device answered")
        after = await asyncio.to_thread(self.ui.session)
        if not after.get("usable") or _identity(after) != _identity(desktop):
            raise Refused("the desktop session changed while the prompt was open")
        session.os_session = _identity(after)
        session.deadline = self._clock() + session.minutes * 60

    async def _watch(self, session: Session) -> None:
        """What ends a session from outside it, looked at every second."""
        while not session.reason:
            now = self._clock()
            if now > session.lease:
                self.end("gateway_lost")
            elif session.deadline and now > session.deadline:
                self.end("expired")
            elif session.left_at is not None and now - session.left_at > RESUME_SECONDS:
                self.end("viewer_left")
            elif session.state == "live":
                desktop = await asyncio.to_thread(self.ui.session)
                if desktop.get("locked"):
                    self.end("locked")
                elif not desktop.get("interactive") or _identity(desktop) != session.os_session:
                    self.end("session_changed")
            await asyncio.sleep(0.5)

    def _bar_status(self, session: Session) -> SessionStatus:
        """What the bar on this computer says: who, and the figures the viewer shows. Called on the bar's own thread."""
        left = max(1, math.ceil((session.deadline - self._clock()) / 60))
        viewer = session.viewer
        who = viewer.name if viewer and viewer.name else "The owner"
        route = ROUTE_NAMES.get(viewer.route, "Finding a route") if viewer else "Finding a route"
        latency = self._flow.latency_ms(self._clock())
        bitrate = fps = "\u2013"
        measured = list(session.measured)
        if len(measured) == 2 and (seconds := measured[1][0] - measured[0][0]) > 0:
            bitrate = f"{(measured[1][1] - measured[0][1]) * 8 / seconds / 1e6:.1f} Mbit/s"
            fps = str(round((measured[1][2] - measured[0][2]) / seconds))
        return SessionStatus(
            f"{who} is {'controlling this computer' if session.control else 'watching this screen'}",
            (("Connection", route), ("Latency", f"{round(latency)} ms" if latency is not None else "\u2013"),
             ("Bitrate", bitrate), ("FPS", fps), ("Time left", f"{left} min")))

    def _summary(self, session: Session) -> dict[str, Any]:
        return {"viewer": session.viewer.name if session.viewer else None,
                "viewer_machine": session.viewer.machine if session.viewer else None, "routes": list(session.routes),
                "sent_bytes": session.sent_bytes, "frames_shown": session.acked,
                **({"clicks": session.clicks, "keys": session.keys} if session.control else {})}

    # ------------------------------------------------------------------------------------------------ the listener

    async def _listen(self) -> Any:
        try:
            return await serve(self._viewer, "127.0.0.1", self.policy.port, process_request=self._page, compression=None,
                               max_size=4096, max_queue=64, ping_interval=5, ping_timeout=15, server_header=None,
                               open_timeout=5, close_timeout=2)
        except OSError:
            raise Refused(f"port {self.policy.port} on the device is in use by another program "
                          "(remote_desktop.port)") from None

    def _checked(self, headers: Headers) -> str | None:
        """The viewer's tailnet address if Serve vouches for it as this device's own user; None refuses.

        Serve removes these headers from what a browser sends and sets them itself; it sets no login for tagged
        machines or for Funnel."""
        site = self._site
        with contextlib.suppress(Exception):  # a header given twice raises: refused
            if (site is not None and headers.get("Host", "").lower() == site.host
                    and headers.get("Tailscale-Funnel-Request") is None
                    and hmac.compare_digest(headers.get("Tailscale-User-Login", "").encode(), site.login.encode())):
                return headers.get("X-Forwarded-For") or None
        return None

    def _page(self, connection: ServerConnection, request: Request) -> Response | None:
        address = self._checked(request.headers)
        if address is None:
            self._log("remote_desktop_viewer_refused", reason="not this device's Tailscale user, or not through Serve")
            return _response(403, "This page is only for this device's owner, over Tailscale.")
        if request.path == STREAM_PATH:
            if request.headers.get("Origin") != self._site.origin:
                self._log("remote_desktop_viewer_refused", reason="origin")
                return _response(403, "Refused.")
            return None
        page = PAGES.get(request.path)
        if page is None:
            return _response(404, "Not found.")
        body = (STATIC / page[0]).read_bytes()
        return _response(200, body, page[1], connect=f"wss://{self._site.host}")

    async def _viewer(self, connection: ServerConnection) -> None:
        session = self._session
        address = self._checked(connection.request.headers)
        if session is None or address is None or session.reason or not await self._admit(session, connection, address):
            told = session.reason if session is not None and session.reason in ("other_machine", "same_computer") else ""
            await connection.close(*((4000, told) if told else (4001, "refused")))
            return
        previous, session.connection, session.left_at = session.connection, connection, None
        if previous is not None:
            self._spawn(previous.close(4002, "replaced"))
        self._waiting_for_key = True
        while not self._outgoing.empty():
            self._outgoing.get_nowait()
        credit = self._flow.restart()
        token = secrets.token_urlsafe(32)
        session.resume = _digest(token)
        try:
            await connection.send(json.dumps({"type": "welcome", "device": self.device, "resume": token,
                                              "control": session.control,
                                              "seconds": max(0, round(session.deadline - self._clock()))}))
            session.state = "live"
            session.wake.set()
            if self._worker is not None:  # reconnected
                self._worker.tell(f"r {credit}")
            async for raw in connection:
                self._heard(session, connection, raw)
        except ConnectionClosed:
            pass
        finally:
            if session.connection is connection:
                session.connection, session.left_at = None, self._clock()
                if self._input is not None:
                    self._input.put({"type": "release"}, None)

    async def _admit(self, session: Session, connection: ServerConnection, address: str) -> bool:
        try:
            message = json.loads(await asyncio.wait_for(connection.recv(), FIRST_MESSAGE_SECONDS))
            kind, secret = message["type"], message["secret"]
            offered = _digest(secret)
        except (TimeoutError, ConnectionClosed, ValueError, KeyError, TypeError, AttributeError):
            return False
        if self._session is not session or session.reason:
            return False
        now = self._clock()
        if kind == "resume":
            good = (session.state == "live" and address == session.viewer_address and session.resume
                    and hmac.compare_digest(offered, session.resume))
        else:
            good = (kind == "ticket" and session.state == "ready" and now <= session.ticket_until and session.ticket
                    and hmac.compare_digest(offered, session.ticket))
        if not good:
            session.bad_tickets += 1
            self._log("remote_desktop_viewer_refused", session=session.session_id, reason=f"{kind!s}"[:16])
            if session.bad_tickets >= MAX_BAD_TICKETS:
                self.end("too_many_attempts")
            return False
        if kind == "ticket":
            session.ticket = b""  # used, before anything can wait
        else:
            session.resume = b""
        try:
            tailnet = await asyncio.to_thread(self._tailnet)
        except tailnet_serve.TailscaleUnavailable:
            tailnet = {}
        viewer = tailnet_serve.find_viewer(tailnet, address)
        if viewer is None and not session.reason and tailnet_serve.is_this_device(tailnet, address):
            self._log("remote_desktop_viewer_refused", session=session.session_id, reason="same computer")
            self.end("same_computer")
            return False
        if viewer is None or session.reason:
            self._log("remote_desktop_viewer_refused", session=session.session_id, reason="unknown machine")
            if kind == "ticket":
                self.end("the viewing computer isn't one of the owner's Tailscale machines")
            return False
        if session.machines is not None and viewer.machine not in session.machines:
            self._log("remote_desktop_viewer_refused", session=session.session_id, reason="untrusted machine",
                      viewer=viewer.name)
            self.end("other_machine")
            return False
        session.viewer, session.viewer_address = viewer, address
        self._route(session, viewer)
        return True

    # ------------------------------------------------------------------------------------------------- streaming

    @property
    def in_control(self) -> bool:
        """Whether the owner has, or is being given, this computer's mouse and keyboard. An AI waits meanwhile."""
        session = self._session
        return self._input is not None or (session is not None and session.control and not session.reason)

    def _start_input(self, bar: Any = None) -> InputThread:
        if self._input_backend is not None:
            backend = self._input_backend()
        else:
            backend = WindowsBackend()
        return InputThread(backend, refused=self._input_refused, bar=bar)

    def _bounds(self) -> tuple[int, int, int, int] | None:
        """Where on the desktop the picture is, so a click lands where it was aimed."""
        shown, found = self.capture.get("monitor"), self.capture.get("monitors")
        if self.capture.get("capturing") is not True or not isinstance(found, list) or not isinstance(shown, int):
            return None
        return tuple(found[shown]) if shown < len(found) else None

    def _start_worker(self, session: Session) -> None:
        def record(kind: int, stamp: int, data: bytes) -> None:
            if self._session is not session or session.reason:
                return
            if kind == STATUS:
                with contextlib.suppress(ValueError):
                    self.capture = json.loads(data)
                    self._outgoing.put_nowait(json.dumps({
                        "type": "capture", "ok": self.capture.get("capturing") is True,
                        "monitor": self.capture.get("monitor", 0),
                        "monitors": len(self.capture.get("monitors") or [])}))
                return
            self._flow.arrived()
            if session.connection is None or (self._waiting_for_key and kind == DELTA):
                return
            self._waiting_for_key = False
            self._flow.sent[stamp] = self._clock()
            self._outgoing.put_nowait((kind, stamp, data))

        def exited() -> None:
            if self._session is session:
                self.end("capture_stopped")

        self.capture = {}
        self._worker = Worker((*self._command, *(["nopointer"] if session.control else [])), record, exited)
        self._worker.tell(f"r {self._flow.restart()}")

    def _heard(self, session: Session, connection: ServerConnection, raw: str | bytes) -> None:
        """A message from the viewer. Without control, nothing here can become input."""
        try:
            message = json.loads(raw)
            kind, value = message["type"], message.get("t")
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        if session.connection is not connection:
            return
        worker = self._worker
        if self._input is not None:
            self._input.heard()
        if kind in INPUT_MESSAGES:
            if session.control and self.policy.mode == "control" and self._input is not None and not session.reason:
                self._input.put(message, self._bounds())
        elif kind == "monitor" and isinstance(value, int) and not isinstance(value, bool) and worker is not None:
            if 0 <= value < len(self.capture.get("monitors") or []):
                worker.tell(f"m {value}")
        elif kind == "shown" and isinstance(value, int) and not isinstance(value, bool):
            if self._flow.shown(value, self._clock()):
                session.acked += 1
                self._grant()
        elif kind == "ping" and isinstance(value, (int, float)):
            self._outgoing.put_nowait(json.dumps({"type": "pong", "t": value}))
        elif kind == "rtt" and isinstance(value, (int, float)) and 0 <= value < 60_000:
            self._flow.rtt = float(value) / 1000
        elif kind == "keyframe" and worker is not None:
            worker.tell("k")
        elif kind == "bye":
            self.end("disconnected")

    def _grant(self) -> None:
        if self._worker is not None and (more := self._flow.grant()):
            self._worker.tell(f"f {more}")

    async def _pump(self, session: Session) -> None:
        """Send what the worker makes until the session ends."""
        beat = asyncio.ensure_future(self._beat(session))
        pointer = asyncio.ensure_future(self._pointer(session)) if self._input is not None else None
        ending = asyncio.ensure_future(session.wake.wait())
        try:
            while not session.reason:
                item = asyncio.ensure_future(self._outgoing.get())
                while not item.done() and not session.reason:
                    if ending.done():
                        session.wake.clear()
                        ending = asyncio.ensure_future(session.wake.wait())
                    await asyncio.wait({item, ending}, return_when=asyncio.FIRST_COMPLETED)
                if session.reason:
                    item.cancel()
                    return
                message, connection = item.result(), session.connection
                if connection is None:
                    continue
                if not isinstance(message, str):
                    kind, stamp, data = message
                    message = bytes([kind]) + stamp.to_bytes(8, "big") + data
                sending = asyncio.ensure_future(connection.send(message))
                while not sending.done() and not session.reason:  # a stalled viewer must not outlast Stop
                    await asyncio.wait({sending}, timeout=0.2)
                if not sending.done():
                    sending.cancel()
                    return
                if sending.exception() is None:
                    session.sent_bytes += len(message)
        finally:
            beat.cancel()
            if pointer is not None:
                pointer.cancel()
            ending.cancel()

    async def _pointer(self, session: Session) -> None:
        """Where the pointer is and its shape, when they change: with control the viewer draws it."""
        last = connection = None
        while (played := self._input) is not None:
            await asyncio.sleep(POINTER_SECONDS)
            bounds, found = self._bounds(), None
            with contextlib.suppress(Exception):  # the secure desktop, say
                found = played.backend.pointer()
            if session.connection is not connection:
                connection, last = session.connection, None  # a new viewer hasn't heard any
            if connection is None or bounds is None or found is None or found == last:
                continue
            last = found
            x, y = (found[0] - bounds[0]) / bounds[2], (found[1] - bounds[1]) / bounds[3]
            self._outgoing.put_nowait(json.dumps({"type": "pointer", "x": round(x, 5), "y": round(y, 5),
                                                  "shape": found[2]}))

    async def _beat(self, session: Session) -> None:
        """Every second: adjust the stream, look up the route, and tell the viewer; every fifth, the gateway."""
        count = 0
        while True:
            await asyncio.sleep(1)
            now = self._clock()
            count += 1
            if session.connection is None:
                continue
            self._flow.adjust(now)
            session.measured.append((now, session.sent_bytes, session.acked))
            if self._worker is not None:
                self._worker.tell(f"b {self._flow.kbit}")
            self._grant()
            with contextlib.suppress(tailnet_serve.TailscaleUnavailable):
                viewer = tailnet_serve.find_viewer(await asyncio.to_thread(self._tailnet), session.viewer_address)
                if viewer is None:
                    self.end("the viewing computer left the owner's Tailscale network")
                    return
                self._route(session, viewer)
            assert session.viewer is not None
            self._outgoing.put_nowait(json.dumps({
                "type": "stats", "route": session.viewer.route, "region": session.viewer.region,
                "latency_ms": self._flow.latency_ms(now), "encoder": self.capture.get("encoder"),
                "seconds": max(0, round(session.deadline - now)), **await self._hindrance()}))
            if count % 5 == 0:
                await self._tell({"session": session.session_id, "state": "live", **self._summary(session)})

    async def _hindrance(self) -> dict[str, Any]:
        """Why remote input isn't getting through just now, if it isn't."""
        played = self._input
        if played is None:
            return {}
        if self._input_refused():
            return {"input": "prompt"}
        if played.yielding:
            return {"input": "person"}
        with contextlib.suppress(Exception):
            if await asyncio.to_thread(played.backend.blocked):
                return {"input": "administrator"}
        return {"input": "ok"}

    @staticmethod
    def _route(session: Session, viewer: tailnet_serve.Viewer) -> None:
        session.viewer = viewer
        label = f"derp:{viewer.region}" if viewer.route == "derp" else viewer.route
        if (not session.routes or session.routes[-1] != label) and len(session.routes) < 50:
            session.routes.append(label)


def _identity(desktop: dict[str, Any]) -> tuple[Any, Any]:
    return desktop.get("session_id"), desktop.get("user")


def _digest(secret: str) -> bytes:
    return hashlib.sha256(secret.encode()).digest()


def _response(status: int, body: str | bytes, kind: str = "text/plain; charset=utf-8", *, connect: str = "") -> Response:
    data = body.encode() if isinstance(body, str) else body
    return Response(status, {200: "OK", 403: "Forbidden", 404: "Not Found"}[status], Headers({
        "Content-Type": kind, "Content-Length": str(len(data)), "Connection": "close", "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
        "Content-Security-Policy": ("default-src 'none'; script-src 'self'; style-src 'self'; "
                                    f"connect-src 'self' {connect}".rstrip() + "; frame-ancestors 'none'; base-uri 'none'; "
                                    "form-action 'none'"),
    }), data)
