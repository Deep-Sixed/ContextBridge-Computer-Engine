"""Consent from the person at the computer, for viewing (phase 2, milestone 2.3c; docs/phase-2-desktop-design.md).

``request_desktop_access`` shows a prompt on the computer's own screen that says an AI is asking, and
``capture_screen`` works only while the access session a person granted there is live. This module holds the
rules: what the prompt says, who may ask and how often, what a session covers and what ends it. The windows
themselves are in :mod:`.consent_windows`, behind :class:`ConsentUI`, so the rules are tested on every platform.

The prompt is disclosure and consent, **not** a security boundary against a client that can run programs as the
same user (see "What the on-screen prompt can and cannot guarantee" in the design).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import secrets
import threading
import time
import unicodedata
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Protocol

from .audit import CallAudit, current_call, mark_started, transfer_owner_key
from .policy import DesktopConsentPolicy, PolicyViolation

MINUTES = (15, 30, 60)
MAX_REASON = 200
MAX_NAME = 60
HOTKEY_TEXT = "Ctrl+Alt+Shift+S"
HOUR = 3600.0
WATCH_SECONDS = 1.0
MAX_FENCED = 4096
MAX_CLIENTS = 1024

# Buttons and other ways a prompt ends.
ALLOW, DENY, DENY_TODAY = "allow", "deny", "deny_today"
DISMISSED, TIMEOUT, CANCELLED, INTERRUPTED = "dismissed", "timeout", "cancelled", "interrupted"


class ConsentRequired(PolicyViolation):
    """No live access session covers the call; the message starts with ``consent_required``."""


class Paused(ConsentRequired):
    """The person at the computer has paused the caller's session; the message starts with ``paused``."""


class PromptLimited(PolicyViolation):
    """The client may not show a prompt now; the message starts with ``prompt_limited``."""


# ---------------------------------------------------------------------------------------------------- wording

_DOUBLE_QUOTES = dict.fromkeys(map(ord, '"\u201c\u201d\u201e\u201f\u00ab\u00bb\u2033\u2036\u301d\u301e\u301f\uff02'), "'")


def clean_text(text: str, limit: int) -> str:
    """Text from a client as the prompt may show it: one line, no control, formatting or invisible characters
    (which could reorder or fake the prompt's own words), no double quote that could close the quotation it is
    shown in, at most ``limit`` characters."""
    kept = "".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp", "Zs") else c
                   for c in text if unicodedata.category(c) not in ("Cf", "Cs", "Co", "Cn"))
    kept = " ".join(kept.translate(_DOUBLE_QUOTES).split())
    return kept if len(kept) <= limit else kept[: limit - 1].rstrip() + "\u2026"


def normalize_level(level: Any) -> str:
    """``application`` (the chosen programs) or ``desktop`` (the whole screen, live)."""
    value = level.strip().lower() if isinstance(level, str) else None
    if value not in ("application", "desktop"):
        raise ValueError("level must be application or desktop")
    return value


def normalize_mode(mode: Any) -> str:
    """``view``, or ``control``: the mouse and keyboard too."""
    value = mode.strip().lower() if isinstance(mode, str) else None
    if value not in ("view", "control"):
        raise ValueError("mode must be view or control")
    return value


# Why an AI gives its access back, for the audit log. Anything else counts as unspecified: a word must never keep an
# assistant from leaving.
MAX_BAR_NAME = 32  # of a client's name on the bar
PAUSED_HEADLINE = "Paused: the AI can\u2019t see this screen or use the mouse"
END_REASONS = ("task_complete", "no_longer_needed", "sensitive_information", "cannot_continue_safely", "user_request")


def normalize_end_reason(reason: Any) -> str:
    value = reason.strip().lower() if isinstance(reason, str) else ""
    return value if value in END_REASONS else "unspecified"


def program_label(path: str) -> str:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    return name[:-4] if name.lower().endswith(".exe") else name


@dataclass(frozen=True)
class Prompt:
    """Everything the prompt shows. The words are fixed here; only the quoted parts come from the client."""

    client_name: str
    applications: tuple[str, ...]  # full paths
    minutes: int
    reason: str
    hotkey: bool = True  # whether the stop hotkey could be registered
    level: str = "application"  # desktop: the whole screen, live

    control: bool = False  # and the mouse and keyboard

    @property
    def title(self) -> str:
        return f"ContextBridge: an AI is asking to {'control your computer' if self.control else 'see your screen'}"

    @property
    def heading(self) -> str:
        return f"An AI assistant is asking to {'see and control your computer' if self.control else 'see your screen'}."

    @property
    def allow_label(self) -> str:
        return "Allow control" if self.control else "Allow viewing"

    @property
    def labels(self) -> str:
        return ", ".join(program_label(a) for a in self.applications)

    @property
    def paragraphs(self) -> tuple[str, ...]:
        stop = f"with {HOTKEY_TEXT} or the Stop button on the banner" if self.hotkey else \
            "with the Stop button on the banner"
        return (
            "This is an AI system, not a person, connected through ContextBridge on behalf of this device's owner. "
            f"The client calls itself \u201c{self.client_name}\u201d.",
            f"It will be able to: see only {self.labels}, for {self.minutes} minutes." if self.level == "application" else
            f"It will be able to: watch EVERYTHING on your screen, live, for {self.minutes} minutes. The common "
            "password managers and Windows sign-in prompts are hidden. A password shown anywhere else is not: close it, or "
            "pause first. " + (
                "It will also USE YOUR MOUSE AND KEYBOARD, in any program: it can open, change, send and delete things as "
                "you could. Your own mouse and keyboard always take over." if self.control
                else "It can't use your mouse or keyboard."),
            f"The AI's reason (written by the AI): \u201c{self.reason}\u201d" if self.reason
            else "The AI gave no reason.",
            f"You can {'pause or ' if self.level == 'desktop' else ''}stop it at any time {stop}.",
        )

    @property
    def text(self) -> str:
        return "\n\n".join((self.heading, *self.paragraphs))


def minutes_left(seconds: float) -> int:
    """For showing: rounded up, but not for the hair that adding to and subtracting from a clock can leave."""
    return max(1, math.ceil(round(seconds, 3) / 60))


def banner_text(client_name: str, applications: tuple[str, ...], seconds_left: float) -> str:
    left = minutes_left(seconds_left)
    labels = ", ".join(program_label(a) for a in applications)
    return (f"An AI assistant (calls itself \u201c{client_name}\u201d) can view: {labels}. "
            f"{left} minute{'' if left == 1 else 's'} left.")


@dataclass(frozen=True)
class SessionStatus:
    """What the bar on the computer says while someone sees the whole screen."""

    headline: str  # who is doing what
    figures: tuple[tuple[str, str], ...] = ()  # each with its label, as in the viewer
    paused: bool = False  # by the person here


def bar_status(client_name: str, seconds_left: float, figures: tuple[tuple[str, str], ...], control: bool = False) -> SessionStatus:
    """The bar during an AI's session with the whole screen: the same as during the owner's remote desktop."""
    name = client_name if len(client_name) <= MAX_BAR_NAME else client_name[:MAX_BAR_NAME - 1] + "\u2026"
    return SessionStatus(
        f"An AI calling itself \u201c{name}\u201d {'is controlling this computer' if control else 'is watching this screen'}",
        (*figures, ("Time left", f"{minutes_left(seconds_left)} min")))


# ------------------------------------------------------------------------------------------------- the screen

class Banner(Protocol):
    def close(self) -> None: ...


class SessionBar(Banner, Protocol):
    """A bar the viewer doesn't see, so its clicks must not land on it."""

    def let_through(self) -> None:
        """A remote click or move comes next: let it through to what lies under the bar, for a moment."""

    def solid(self) -> None:
        """The person at the computer is there: they can press Stop."""


class ConsentUI(Protocol):
    """The device's own screen. Implementations never report ALLOW for anything but a physical click or key."""

    def session(self) -> dict[str, Any]:
        """The desktop session as get_desktop_session describes it, plus ``user``."""

    def hotkey_available(self) -> bool: ...

    def ask(self, prompt: Prompt, timeout: float, cancelled: Callable[[], bool]) -> str:
        """Show the prompt and wait; returns one of the endings above, or another of the prompt's own answers."""

    def show_banner(self, text: Callable[[], str], on_stop: Callable[[str], None], *, title: str = ...,
                    bottom: bool = ...) -> Banner:
        """Put the banner up (raising if it can't be shown). ``on_stop(reason)`` is called when the person
        stops the session, the session locks or changes, or the banner disappears for any other reason."""

    def show_session_bar(self, status: Callable[[], SessionStatus], on_stop: Callable[[str], None], *,
                         title: str, on_pause: Callable[[bool], None] | None = None) -> SessionBar:
        """The same while someone sees the whole screen, the owner or an AI: a bar with the session's figures, left out of
        what is captured. It keeps the labels ``status`` first gives. With ``on_pause`` it can also pause, however that is
        pressed, and go on again, by a physical click only."""


# ------------------------------------------------------------------------------------------------ prompt limits

class PromptLimits:
    """How often each client may ask. Kept on disk, so restarting the agent doesn't forget a refusal."""

    def __init__(self, policy: DesktopConsentPolicy, path: Path | None, now: Callable[[], float] = time.time) -> None:
        self._policy = policy
        self._path = path
        self._now = now
        self._lock = threading.Lock()
        self._clients: dict[str, dict[str, Any]] = {}
        if path is not None:
            with contextlib.suppress(OSError, ValueError):
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    for key, entry in loaded.items():
                        with contextlib.suppress(KeyError, TypeError, ValueError):
                            self._clients[str(key)] = {"prompts": [float(t) for t in entry["prompts"]],
                                                       "until": float(entry["until"])}

    def check(self, client: str, chosen: int | None = None) -> None:
        """``chosen`` is the hourly limit from the gateway's dashboard. A limit in this device's own config wins."""
        limit = self._policy.max_prompts_per_hour if chosen is None or self._policy.prompts_fixed else chosen
        now = self._now()
        with self._lock:
            entry = dict(self._clients.get(client) or {"prompts": [], "until": 0.0})
        if entry["until"] > now:
            raise PromptLimited(f"prompt_limited: the person at the computer refused; this client may ask again in "
                                f"{_minutes(entry['until'] - now)}")
        recent = [t for t in entry["prompts"] if now - HOUR < t]
        if len(recent) >= limit:
            raise PromptLimited(f"prompt_limited: this client has already asked {len(recent)} times in the last hour; "
                                f"try again in {_minutes(min(recent) + HOUR - now)}")

    def prompted(self, client: str) -> None:
        now = self._now()
        with self._lock:
            entry = self._clients.setdefault(client, {"prompts": [], "until": 0.0})
            entry["prompts"] = [t for t in entry["prompts"] if now - HOUR < t] + [now]
            self._save()

    def refused(self, client: str, *, today: bool = False) -> None:
        now = self._now()
        until = now + self._policy.prompt_cooldown_minutes * 60
        if today:
            midnight = (datetime.fromtimestamp(now) + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            until = max(until, midnight.timestamp())
        with self._lock:
            entry = self._clients.setdefault(client, {"prompts": [], "until": 0.0})
            entry["until"] = max(entry["until"], until)
            self._save()

    def _save(self) -> None:
        now = self._now()
        self._clients = {k: e for k, e in self._clients.items()
                         if e["until"] > now or any(now - HOUR < t for t in e["prompts"])}
        while len(self._clients) > MAX_CLIENTS:
            self._clients.pop(next(iter(self._clients)))
        if self._path is None:
            return
        # The limits still hold in memory when they can't be saved.
        with contextlib.suppress(OSError):
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._path.with_suffix(".tmp")
            temporary.write_text(json.dumps(self._clients), encoding="utf-8")
            os.replace(temporary, self._path)


def _minutes(seconds: float) -> str:
    n = minutes_left(seconds)
    return f"{n} minute{'' if n == 1 else 's'}"


# ----------------------------------------------------------------------------------------------------- sessions

@dataclass
class AccessSession:
    access_id: str
    owner: str
    client: str
    client_name: str
    applications: tuple[str, ...]
    os_session: tuple[Any, Any]  # (session id, signed-in user)
    minutes: int
    deadline: float  # monotonic
    expires_at: float  # wall clock, for people
    record: Callable[..., None] | None = None
    banner: Banner | None = None
    ended: str | None = None  # why it ended; set once, possibly before it came into force
    level: str = "application"
    mode: str = "view"
    on_end: list[Callable[[], None]] = field(default_factory=list)  # what stops with it, such as a live view
    figures: Callable[[], dict[str, str]] = dict  # what the live view measures, for the bar
    actions: int = 0  # of the AI's, with the mouse and keyboard
    paused: bool = False  # by the person at the computer: nothing is captured and no action runs until they go on

    def status(self, seconds_left: float) -> SessionStatus:
        control, now = self.mode == "control", self.figures()
        labels, paused = ("Connection", "Latency", "Bitrate", "FPS"), self.paused
        found = bar_status(self.client_name, seconds_left, (
            *((label, now.get(label, "Not looking" if label == "Connection" else "\u2013")) for label in labels),
            *((("Actions", str(self.actions)),) if control else ())), control)
        return replace(found, headline=PAUSED_HEADLINE, paused=True) if paused else found


@dataclass
class _Pending:
    owner: str
    cancelled: threading.Event = field(default_factory=threading.Event)


def _identity(call: CallAudit | None) -> tuple[str, str, str]:
    """(owner, stable client key, client name) of the current call, as the gateway authenticated them."""
    if call is None:
        key = transfer_owner_key("engine", "local")
        return key, key, "local"
    if not isinstance(call.transfer_owner, str) or not call.transfer_owner:
        raise PolicyViolation("Caller ownership is missing; upgrade the gateway and agent.")
    name = clean_text(call.caller_name or "", MAX_NAME) or "Unnamed client"
    return call.transfer_owner, call.caller_key or call.transfer_owner, name


def _os_identity(session: dict[str, Any]) -> tuple[Any, Any]:
    return session.get("session_id"), session.get("user")


class DesktopAccess:
    """The device's one access session and its prompt. One client at a time: a second one is told to wait."""

    def __init__(
        self,
        policy: DesktopConsentPolicy,
        applications: tuple[str, ...],
        ui: ConsentUI,
        *,
        state: Path | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        now: Callable[[], float] = time.time,
        watch: bool = True,
        application: bool = True,
        live: bool = False,
        control: bool = False,
        gate: threading.Lock | None = None,
    ) -> None:
        self.policy = policy
        self._gate = gate or threading.Lock()  # one prompt on the screen, whichever tool asks
        self.levels = {"application": application, "desktop": live}  # which this device offers
        self.control = control
        self.applications = applications
        self.ui = ui
        self.limits = PromptLimits(policy, state / "desktop-prompts.json" if state is not None else None, now)
        self.on_watch: list[Callable[[], None]] = []  # extra checks to run while a session or prompt is live
        self._monotonic = monotonic
        self._now = now
        self._watch = watch
        self._lock = threading.RLock()
        self._session: AccessSession | None = None
        self._pending: _Pending | None = None
        self._fenced: OrderedDict[str, None] = OrderedDict()
        self._closed = False

    # ------------------------------------------------------------------------------------------------ asking

    def request(self, *, mode: str = "view", level: str = "application", minutes: int = 15,
                reason: str = "") -> dict[str, Any]:
        mode, level = normalize_mode(mode), normalize_level(level)
        if not self.levels[level]:
            raise PolicyViolation("this device doesn't offer the whole desktop (desktop.live); ask for level: application"
                                  if level == "desktop" else
                                  "this device doesn't offer chosen applications (desktop.capture); ask for level: desktop")
        if mode == "control" and level != "desktop":
            raise PolicyViolation("mode: control is available only with level: desktop, not for chosen applications yet "
                                  "(phase 2 milestone 2.4)")
        if mode == "control" and not self.control:
            raise PolicyViolation("this device doesn't let an AI use its mouse and keyboard (desktop.live.control); ask for "
                                  "mode: view")
        if minutes not in MINUTES:
            raise ValueError("minutes must be 15, 30 or 60")
        if minutes > self.policy.max_minutes:
            raise PolicyViolation(f"this device allows at most {self.policy.max_minutes} minutes (desktop.consent.max_minutes)")
        if len(reason) > MAX_REASON:
            raise ValueError(f"reason must be at most {MAX_REASON} characters")
        if level == "application" and not self.applications:
            raise PolicyViolation("desktop.applications is empty, so there is nothing to ask to see")
        if "per_session" not in self.policy.allowed_modes:
            raise PolicyViolation("desktop.consent.allowed_modes does not include per_session, so no access session "
                                  "can be granted on this device")
        call = current_call()
        owner, client, name = _identity(call)

        # Look at the desktop before taking the lock: it can take a moment.
        desktop = self.ui.session()
        with self._lock:
            if self._closed or owner in self._fenced:
                raise PolicyViolation("this client's access was revoked")
            live = self._live()
            if live is not None:
                if live.owner != owner:
                    raise PromptLimited("prompt_limited: another client has desktop access on this device now")
                if (live.level, live.mode) != (level, mode):
                    raise PolicyViolation(f"you already have access with level: {live.level}, mode: {live.mode}; end it with "
                                          "end_desktop_access before asking for another")
                # Asked again, perhaps because the first answer never reached the client. Nothing is extended.
                return {**self._granted(live), "already_active": True}
            if self._pending is not None:
                raise PromptLimited("prompt_limited: a prompt is already open on this device")
            self.limits.check(client, call.prompt_limit if call is not None else None)
            if not self._gate.acquire(blocking=False):
                raise PromptLimited("prompt_limited: a prompt is already open on this device")
            pending = self._pending = _Pending(owner)
        try:
            return self._ask(call, pending, desktop, client, name, mode, level, minutes, reason)
        finally:
            with self._lock:
                self._pending = None
            self._gate.release()

    def _ask(self, call: CallAudit | None, pending: _Pending, desktop: dict[str, Any], client: str, name: str,
             mode: str, level: str, minutes: int, reason: str) -> dict[str, Any]:
        details = {"mode": mode, "level": level, "minutes": minutes,
                   "applications": list(self.applications) if level == "application" else [],
                   "client_name": name, "client_key": client[:12]}
        # The gateway must hear this before anything shows; a dropped connection stops here.
        mark_started(**details)

        def decided(decision: str, button: str, **extra: Any) -> None:
            if call is not None:
                call.emit("desktop_access_decided", decision=decision, button=button, user=desktop.get("user"),
                          os_session=desktop.get("session_id"), **details, **extra)

        if not desktop.get("usable"):
            why = desktop.get("reason") or "there is no desktop to show the prompt on"
            decided("no_one_answered", "none", reason=why)
            return {"decision": "no_one_answered", "reason": why}

        prompt = Prompt(client_name=name, applications=self.applications, minutes=minutes,
                        reason=clean_text(reason, MAX_REASON), hotkey=self.ui.hotkey_available(), level=level, control=mode == "control")
        self.limits.prompted(client)
        stop_watch = threading.Event()
        if self._watch and self.on_watch:
            threading.Thread(target=self._run_checks, args=(stop_watch,), name="consent-prompt-watch", daemon=True).start()
        try:
            answer = self.ui.ask(prompt, float(self.policy.prompt_timeout_seconds), pending.cancelled.is_set)
        finally:
            stop_watch.set()

        if answer in (DENY, DENY_TODAY, DISMISSED):
            self.limits.refused(client, today=answer == DENY_TODAY)
            decided("denied", answer)
            return {"decision": "denied"}
        if answer != ALLOW:  # timeout, cancelled, interrupted, or anything unknown: never consent
            why = {TIMEOUT: "nobody answered the prompt in time", CANCELLED: "the request was cancelled",
                   INTERRUPTED: "the session was locked or left while the prompt was open"}.get(answer, "no answer")
            decided("no_one_answered", answer, reason=why)
            return {"decision": "no_one_answered", "reason": why}

        after = self.ui.session()
        if not after.get("usable") or _os_identity(after) != _os_identity(desktop):
            decided("no_one_answered", INTERRUPTED, reason="the desktop session changed")
            return {"decision": "no_one_answered", "reason": "the desktop session changed while the prompt was open"}

        seconds = minutes * 60
        session = AccessSession(
            access_id=f"acc_{secrets.token_hex(8)}", owner=pending.owner, client=client, client_name=name,
            applications=self.applications if level == "application" else (), level=level, mode=mode, os_session=_os_identity(after), minutes=minutes,
            deadline=self._monotonic() + seconds, expires_at=self._now() + seconds,
            record=self._recorder(call, client),
        )
        # Audited before it takes effect: consent that can't be recorded isn't used.
        decided("granted", ALLOW, access_id=session.access_id)
        try:
            if level == "desktop":
                banner = self.ui.show_session_bar(
                    lambda: session.status(session.deadline - self._monotonic()), lambda why: self._end(session, why),
                    title=f"ContextBridge: an AI can {'control your computer' if mode == 'control' else 'see your screen'}",
                    on_pause=lambda paused: self._pause(session, paused))
            else:
                banner = self.ui.show_banner(
                    lambda: banner_text(name, session.applications, session.deadline - self._monotonic()),
                    lambda why: self._end(session, why))
        except Exception:
            self._end(session, "banner_failed")  # no banner, no access
            raise
        with self._lock:
            session.banner = banner
            if session.ended is None and (pending.cancelled.is_set() or self._closed or pending.owner in self._fenced):
                self._end(session, "withdrawn")
            if session.ended is None:
                self._session = session
        if session.ended is not None:
            self._close_banner(session)  # it may have ended before the banner was known here
            return {"decision": "no_one_answered", "reason": "the access ended before it began"}
        if self._watch:
            threading.Thread(target=self._watch_session, args=(session,), name="consent-watch", daemon=True).start()
        return self._granted(session)

    def _granted(self, session: AccessSession) -> dict[str, Any]:
        return {
            "decision": "granted",
            "access_id": session.access_id,
            "mode": session.mode,
            "level": session.level,
            "applications": list(session.applications),
            "expires_at": datetime.fromtimestamp(session.expires_at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_in_seconds": max(0, int(session.deadline - self._monotonic())),
            **({"paused": True} if session.paused else {}),
        }

    @staticmethod
    def _recorder(call: CallAudit | None, client: str) -> Callable[..., None] | None:
        if call is None:
            return None
        log, name, device = call.log, call.client, call.device
        return lambda event="desktop_access_ended", **fields: log.record(
            event, client=name, client_key=client[:12], **({"device": device} if device else {}), **fields)

    # ------------------------------------------------------------------------------------------------- using

    def _live(self) -> AccessSession | None:
        """The session, unless it has expired (which ends it). Call with the lock held."""
        session = self._session
        if session is not None and self._monotonic() >= session.deadline:
            self._end(session, "expired")
            return None
        return session

    def require(self, level: str = "application") -> AccessSession:
        """The caller's live access session, checked against the desktop as it is now; ConsentRequired if none, or if
        what the person allowed doesn't include ``level``."""
        owner, _, _ = _identity(current_call())
        with self._lock:
            session = self._live()
        if session is None or session.owner != owner:
            raise ConsentRequired("consent_required: the person at the computer has not allowed this client to see the "
                                  "screen, or that access has ended; call request_desktop_access first")
        if session.level != level and level == "desktop":
            raise ConsentRequired("consent_required: the person allowed only the chosen applications; end that access and call "
                                  "request_desktop_access with level: desktop")
        self._check_desktop(session)
        self.still_live(session)
        return session

    def still_live(self, session: AccessSession) -> None:
        """Refuse when ``session`` has ended; called again before a finished capture leaves the device."""
        with self._lock:
            if self._live() is not session:
                raise ConsentRequired("consent_required: the desktop access ended")
            if session.paused:
                raise Paused("paused: the person at the computer paused this; wait, then try again. The access is still "
                             "yours, so don't ask for it again")

    def _check_desktop(self, session: AccessSession) -> None:
        """End the session when its desktop is locked, disconnected or someone else's. A UAC prompt doesn't end it."""
        try:
            desktop = self.ui.session()
        except Exception:  # noqa: BLE001 -- a desktop that can't be described can't be shown to be the same one
            self._end(session, "session_unknown")
            return
        if desktop.get("locked"):
            self._end(session, "locked")
        elif not desktop.get("interactive") or desktop.get("state") not in (None, "active"):
            self._end(session, "disconnected")
        elif _os_identity(desktop) != session.os_session:
            self._end(session, "session_changed")

    # ------------------------------------------------------------------------------------------------- ending

    def end_own(self, reason: Any = None) -> dict[str, Any]:
        """The caller's own session, ended at its request: at once, with nobody asked, and never anyone else's."""
        why = normalize_end_reason(reason)
        owner, _, _ = _identity(current_call())
        with self._lock:
            session = self._live()
        mine = session is not None and session.owner == owner
        mark_started(access_id=session.access_id if mine else None, why=why)
        if mine:
            self._end(session, "client", why=why)
        return {"ended": mine, **({"access_id": session.access_id} if mine else {})}

    def _pause(self, session: AccessSession, paused: bool) -> None:
        """The person's Pause and Resume. Pausing stops the live view itself, so nothing is captured to be held back; the
        AI's next look after Resume opens another. The time goes on running."""
        with self._lock:
            if session.ended is not None or session.paused == paused:
                return
            stops: list[Callable[[], None]] = []
            if paused:
                session.paused = True
                stops, session.on_end = session.on_end, []
        for stop in stops:
            with contextlib.suppress(Exception):
                stop()
        if session.record is not None:
            try:
                session.record("desktop_access_paused" if paused else "desktop_access_resumed", access_id=session.access_id)
            except Exception:  # noqa: BLE001
                return  # like consent: going on again isn't used unless it can be recorded
        if not paused:
            session.paused = False

    def _end(self, session: AccessSession, reason: str, **details: Any) -> None:
        """End ``session`` once, whoever gets here first; safe before it is in force and from the banner's thread."""
        with self._lock:
            if session.ended is not None:
                return
            session.ended = reason
            if self._session is session:
                self._session = None
        if reason in ("stop_button", "hotkey"):
            # Someone who just pressed Stop shouldn't be asked again straight away.
            self.limits.refused(session.client)
        for stop in list(session.on_end):
            with contextlib.suppress(Exception):
                stop()
        self._close_banner(session)
        if session.record is not None:
            with contextlib.suppress(Exception):  # the session has ended whether or not it can be recorded
                session.record(access_id=session.access_id, client_name=session.client_name, reason=reason, **details)

    def _close_banner(self, session: AccessSession) -> None:
        with self._lock:
            banner, session.banner = session.banner, None
        if banner is not None:
            with contextlib.suppress(Exception):
                banner.close()

    def end_all(self, why: str) -> bool:
        """End the session and withdraw any open prompt (gateway gone, agent stopping)."""
        with self._lock:
            session, pending = self._session, self._pending
            if pending is not None:
                pending.cancelled.set()
        if session is not None:
            self._end(session, why)
        return session is not None or pending is not None

    def fence(self, owner: str) -> bool:
        """Permanently refuse ``owner`` (a revoked grant), ending what it has. Returns whether it had anything."""
        with self._lock:
            self._fenced[owner] = None
            while len(self._fenced) > MAX_FENCED:
                self._fenced.popitem(last=False)
            session = self._session if self._session is not None and self._session.owner == owner else None
            pending = self._pending if self._pending is not None and self._pending.owner == owner else None
            if pending is not None:
                pending.cancelled.set()
        if session is not None:
            self._end(session, "revoked")
        return session is not None or pending is not None

    @property
    def prompt_open(self) -> bool:
        """Whether an AI's request, for the screen or for copied text, is on the screen now; the owner's remote input
        and an AI's live control are held back meanwhile."""
        with self._lock:
            return self._pending is not None or self._gate.locked()

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
        self.end_all("agent_stopped")

    # ------------------------------------------------------------------------------------------------ watching

    def _run_checks(self, stop: threading.Event) -> None:
        while not stop.wait(WATCH_SECONDS):
            self._checks()

    def _checks(self) -> None:
        for check in list(self.on_watch):
            with contextlib.suppress(Exception):
                check()

    def _watch_session(self, session: AccessSession) -> None:
        while True:
            with self._lock:
                if self._live() is not session:
                    return
                left = session.deadline - self._monotonic()
            self._checks()
            self._check_desktop(session)
            time.sleep(min(WATCH_SECONDS, max(0.01, left)))


def client_key(listener: str, client: str) -> str:
    """The stable key prompt limits count by: the client itself, not one of its grants, so approving it again
    doesn't reset them."""
    return hashlib.sha256(json.dumps(["desktop-client", listener, client], separators=(",", ":")).encode()).hexdigest()
