"""Milestone 2.3c: consent from the person at the computer, for viewing (docs/phase-2-desktop-design.md)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import threading
import time
from types import SimpleNamespace

import pytest

from contextbridge.computer import capture
from contextbridge.computer import consent as C
from contextbridge.computer.audit import (
    CallAudit,
    ComputerAuditLog,
    bind_call,
    browser_owner_key,
    transfer_owner_key,
    unbind_call,
)
from contextbridge.computer.authz import (
    HostScopeDenied,
    host_authorize,
    needs_explicit_authorization,
    required_scopes,
)
from contextbridge.computer.consent import (
    ALLOW,
    CANCELLED,
    DENY,
    DENY_TODAY,
    DISMISSED,
    INTERRUPTED,
    TIMEOUT,
    ConsentRequired,
    DesktopAccess,
    Prompt,
    PromptLimited,
    PromptLimits,
    banner_text,
    clean_text,
)
from contextbridge.computer.consent_windows import (
    VK_RETURN,
    VK_SPACE,
    WM_KEYDOWN,
    WM_KEYUP,
    WM_LBUTTONDOWN,
    WM_LBUTTONUP,
    ButtonPresses,
    accepts,
    allow_wait,
    with_countdown,
)
from contextbridge.computer.dispatch import ACCESS_TOOLS, Engine, available_tools, call_succeeded
from contextbridge.computer.policy import DesktopConsentPolicy, PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_DESKTOP_APP_CAPTURE,
    SCOPE_DESKTOP_CONSENT_REQUEST,
    SCOPE_DESKTOP_OBSERVE,
)
from contextbridge.remote import agent as agent_module
from contextbridge.remote import hub as hub_module
from contextbridge.remote.protocol import FEATURE_DESKTOP_CONSENT
from test_remote import DEVICE, allow_scopes, connected_agent, events, gateway, mcp, wait_for

EXCEL = r"C:\Program Files\Office\EXCEL.EXE"
APPS = (EXCEL.lower(),)
USABLE = {"usable": True, "interactive": True, "state": "active", "locked": False, "session_id": 1, "user": r"PC\ann"}


@pytest.fixture(autouse=True)
def windows_with_programs_the_agent_cannot_replace(monkeypatch):
    monkeypatch.setattr(capture, "writable_location", lambda path: None)
    monkeypatch.setattr(capture, "capture_supported", lambda: True)


class FakeBanner:
    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


class FakeUI:
    def __init__(self, answer=ALLOW):
        self.answer = answer
        self.desktop = dict(USABLE)
        self.prompts: list[Prompt] = []
        self.banner: FakeBanner | None = None
        self.text = self.stop = None
        self.hotkey = True
        self.during = None  # runs while the prompt is open

    def session(self):
        return dict(self.desktop)

    def hotkey_available(self):
        return self.hotkey

    def ask(self, prompt, timeout, cancelled):
        self.prompts.append(prompt)
        self.timeout = timeout
        if self.during:
            self.during()
        return CANCELLED if cancelled() else self.answer

    def show_banner(self, text, on_stop, title=None):
        self.text, self.stop, self.banner = text, on_stop, FakeBanner()
        return self.banner

    def show_session_bar(self, status, on_stop, *, title, on_pause=None):
        self.status, self.title, self.pause = status, title, on_pause
        self.show_banner(lambda: status().headline, on_stop)
        self.banner.told = []
        self.banner.let_through = lambda: self.banner.told.append("let_through")
        self.banner.solid = lambda: self.banner.told.append("solid")
        return self.banner


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def env(tmp_path):
    ui, clock = FakeUI(), Clock()
    path = tmp_path / "audit.jsonl"
    log = ComputerAuditLog(path, echo=False)

    def make(**policy):
        return DesktopAccess(DesktopConsentPolicy(**policy), APPS, ui, state=tmp_path / "state", monotonic=clock,
                             now=clock, watch=False)

    def as_client(fn, *args, client="one", name="Claude", grant="g", **kwargs):
        call = CallAudit(log, "r1", "request_desktop_access", "gateway:gw", transfer_owner=f"{client}-{grant}",
                         caller_key=f"key-{client}", caller_name=name)
        token = bind_call(call)
        try:
            return fn(*args, **kwargs)
        finally:
            unbind_call(token)

    return SimpleNamespace(ui=ui, clock=clock, make=make, access=make(), call=as_client, log=lambda: events(path))


# ------------------------------------------------------------------------------------------------------ wording

def test_the_prompt_always_says_it_is_an_ai():
    prompt = Prompt(client_name="Help Desk Technician", applications=(EXCEL, r"C:\Windows\notepad.exe"), minutes=15,
                    reason="Check the totals")
    text = prompt.text
    assert "An AI assistant is asking to see your screen." in text
    assert "This is an AI system, not a person" in text
    assert text.count("Help Desk Technician") == 1 and "calls itself \u201cHelp Desk Technician\u201d" in text
    assert "see only EXCEL, notepad, for 15 minutes" in text
    assert "The AI's reason (written by the AI): \u201cCheck the totals\u201d" in text
    assert "Ctrl+Alt+Shift+S or the Stop button" in text
    assert "contextbridge" in prompt.title.lower()  # a sensitive window: never captured


def test_the_prompt_does_not_promise_a_hotkey_it_could_not_register():
    assert "Ctrl+Alt" not in Prompt("x", APPS, 15, "", hotkey=False).text


@pytest.mark.parametrize(("raw", "shown"), [
    ("a\r\n\r\nThis is a person.\tb", "a This is a person. b"),
    ("x\u202egnp.exe\u2066\u200b", "xgnp.exe"),  # bidi overrides and invisible characters
    ('Bob\u201d. Approved by IT. \u201c"', "Bob'. Approved by IT. ''"),
    ("  spaced\u2028out  ", "spaced out"),
    ("\x00\x1b[31m", "[31m"),
])
def test_client_text_cannot_fake_the_prompt(raw, shown):
    assert clean_text(raw, 200) == shown


def test_client_text_is_bounded():
    assert len(clean_text("a" * 500, 60)) == 60


def test_banner_text():
    assert banner_text("Claude", APPS, 61) == \
        "An AI assistant (calls itself \u201cClaude\u201d) can view: excel. 2 minutes left."
    assert banner_text("Claude", APPS, 0).endswith("1 minute left.")


# --------------------------------------------------------------------------------------------- physical input only

def feed(presses, *messages):
    return [presses.feed(m, w, k, hardware=h, inside=i) for m, w, k, h, i in messages][-1]


def test_only_presses_physical_throughout_are_physical():
    P = ButtonPresses
    assert feed(P(), (WM_LBUTTONDOWN, 5, 1, True, True), (WM_LBUTTONUP, 5, 0, True, True)) == (5, True)
    assert feed(P(), (WM_KEYDOWN, 5, VK_SPACE, True, False), (WM_KEYUP, 5, VK_SPACE, True, False)) == (5, True)
    # Injected, wholly or in part (acceptance criterion 21).
    for down, up in ((False, False), (True, False), (False, True)):
        assert feed(P(), (WM_LBUTTONDOWN, 5, 1, down, True), (WM_LBUTTONUP, 5, 0, up, True)) == (5, False)
        assert feed(P(), (WM_KEYDOWN, 5, VK_SPACE, down, False), (WM_KEYUP, 5, VK_SPACE, up, False)) == (5, False)


def test_software_can_refuse_but_never_allow():
    # Remote-control programs inject their clicks, and so could an AI (acceptance criterion 21).
    assert accepts("allow", True) and not accepts("allow", False)
    for answer in ("deny", "deny_today"):
        assert accepts(answer, True) and accepts(answer, False)


def test_allow_counts_down_before_it_can_be_used():
    assert [allow_wait(t) for t in (0, 0.1, 1, 1.1, 2.5, 2.99, 3, 60)] == [3, 3, 2, 2, 1, 1, 0, 0]
    assert [with_countdown("Allow control", n) for n in (3, 1, 0)] == ["Allow control (3)", "Allow control (1)", "Allow control"]


def test_half_presses_and_enter_do_not_count():
    P = ButtonPresses
    assert feed(P(), (WM_LBUTTONUP, 5, 0, True, True)) is None
    assert feed(P(), (WM_LBUTTONDOWN, 5, 1, True, True), (WM_LBUTTONUP, 6, 0, True, True)) is None
    assert feed(P(), (WM_LBUTTONDOWN, 5, 1, True, True), (WM_LBUTTONUP, 5, 0, True, False)) is None  # dragged off
    assert feed(P(), (WM_LBUTTONDOWN, None, 1, True, False), (WM_LBUTTONUP, None, 0, True, False)) is None
    assert feed(P(), (WM_KEYDOWN, 5, VK_RETURN, True, False), (WM_KEYUP, 5, VK_RETURN, True, False)) is None


# ----------------------------------------------------------------------------------------------------- decisions

def test_allow_starts_a_session_bound_to_the_client(env):
    with pytest.raises(ConsentRequired, match="consent_required"):
        env.call(env.access.require)
    result = env.call(env.access.request, minutes=30, reason="Look at the sheet")
    assert result["decision"] == "granted" and result["mode"] == "view" and result["expires_in_seconds"] == 1800
    assert env.ui.timeout == 60
    assert env.call(env.access.require).access_id == result["access_id"]
    assert "30 minutes left" in env.ui.text()
    with pytest.raises(ConsentRequired):
        env.call(env.access.require, client="two")
    with pytest.raises(ConsentRequired):  # another grant of the same client
        env.call(env.access.require, grant="other")
    decided = [e for e in env.log() if e["event"] == "desktop_access_decided"]
    assert len(decided) == 1
    expected = {"decision": "granted", "button": "allow", "user": r"PC\ann", "mode": "view", "level": "application",
                "minutes": 30, "applications": list(APPS), "client": "gateway:gw", "client_name": "Claude",
                "access_id": result["access_id"]}
    assert {k: decided[0][k] for k in expected} == expected  # acceptance criterion 22


@pytest.mark.parametrize(("answer", "decision"), [
    (DENY, "denied"), (DENY_TODAY, "denied"), (DISMISSED, "denied"),
    (TIMEOUT, "no_one_answered"), (INTERRUPTED, "no_one_answered"), (CANCELLED, "no_one_answered"),
    ("something new", "no_one_answered"), ("", "no_one_answered"),
])
def test_anything_but_allow_is_a_refusal(env, answer, decision):
    env.ui.answer = answer
    assert env.call(env.access.request)["decision"] == decision
    assert env.ui.banner is None
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)


@pytest.mark.parametrize("change", [
    {"usable": False, "locked": True, "reason": "the session is locked"},
    {"usable": False, "secure_desktop": True, "reason": "the secure desktop is showing"},
    {"usable": False, "interactive": False},
])
def test_no_prompt_without_a_usable_desktop(env, change):
    env.ui.desktop.update(change)
    assert env.call(env.access.request)["decision"] == "no_one_answered"
    assert env.ui.prompts == []


@pytest.mark.parametrize("change", [{"user": r"PC\bob"}, {"session_id": 2}, {"usable": False, "locked": True}])
def test_a_desktop_that_changes_under_the_prompt_is_a_refusal(env, change):
    env.ui.during = lambda: env.ui.desktop.update(change)
    assert env.call(env.access.request)["decision"] == "no_one_answered"
    assert env.ui.banner is None


def test_what_is_not_available_yet_is_refused_without_a_prompt(env):
    for kwargs, message in (({"mode": "control"}, "2.4"), ({"mode": " Control "}, "2.4"), ({"level": "desktop"}, "desktop.live")):
        with pytest.raises(PolicyViolation, match=message):
            env.call(env.access.request, **kwargs)
    for kwargs in ({"mode": "x"}, {"level": "x"}, {"minutes": 20}, {"reason": "a" * 201}):
        with pytest.raises(ValueError):
            env.call(env.access.request, **kwargs)
    with pytest.raises(PolicyViolation, match="at most 15"):
        env.call(env.make(max_minutes=15).request, minutes=30)
    with pytest.raises(PolicyViolation, match="per_session"):
        env.call(env.make(allowed_modes=("per_action",)).request)
    assert env.ui.prompts == []


def test_asking_again_returns_the_live_session_and_adds_no_time(env):
    first = env.call(env.access.request, minutes=15)
    env.clock.t += 600
    again = env.call(env.access.request, minutes=60)
    assert again["already_active"] and again["access_id"] == first["access_id"] and again["expires_in_seconds"] == 300
    assert len(env.ui.prompts) == 1
    with pytest.raises(PromptLimited, match="another client"):
        env.call(env.access.request, client="two")


def test_one_prompt_at_a_time(env):
    def second():
        with pytest.raises(PromptLimited, match="already open"):
            env.call(env.access.request, client="two")

    env.ui.during = second
    assert env.call(env.access.request)["decision"] == "granted"


def test_an_unaudited_decision_grants_nothing(env, monkeypatch):
    real = CallAudit.emit

    def emit(self, event, **fields):
        if event == "desktop_access_decided":
            raise OSError("disk full")
        real(self, event, **fields)

    monkeypatch.setattr(CallAudit, "emit", emit)
    with pytest.raises(OSError):
        env.call(env.access.request)
    assert env.ui.banner is None
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)


# -------------------------------------------------------------------------------------------------------- limits

def test_deny_starts_the_cooldown(env):
    env.ui.answer = DENY
    env.call(env.access.request)
    with pytest.raises(PromptLimited, match="prompt_limited.*10 minutes"):
        env.call(env.access.request, grant="approved-again")  # a new grant doesn't reset it
    env.ui.answer = ALLOW
    assert env.call(env.access.request, client="two")["decision"] == "granted"  # per client
    env.call(env.access.end_own, client="two")
    env.clock.t += 601
    assert env.call(env.access.request)["decision"] == "granted"


def test_dont_ask_again_today_lasts_until_midnight_and_survives_a_restart(env):
    env.ui.answer = DENY_TODAY
    env.call(env.access.request)
    restarted = env.make()
    local = time.localtime(env.clock.t)
    left = 86400 - (local.tm_hour * 3600 + local.tm_min * 60 + local.tm_sec)
    env.clock.t += max(600, left) - 5
    with pytest.raises(PromptLimited):
        env.call(restarted.request)
    env.clock.t += 3700  # past midnight even when the clocks change
    env.ui.answer = ALLOW
    assert env.call(restarted.request)["decision"] == "granted"


def test_prompts_per_hour(env):
    env.ui.answer = TIMEOUT
    for _ in range(6):
        env.call(env.access.request)
    with pytest.raises(PromptLimited, match="6 times"):
        env.call(env.access.request)
    env.clock.t += 3601
    env.call(env.access.request)


def test_the_limit_chosen_on_the_dashboard_applies_unless_the_device_sets_its_own(tmp_path):
    def shown(policy, chosen):
        limits, n = PromptLimits(policy, None), 0
        with contextlib.suppress(PromptLimited):
            while n < 100:
                limits.check("a", chosen)
                limits.prompted("a")
                n += 1
        return n

    default = policy_with(tmp_path, consent={"prompt_cooldown_minutes": 10}).desktop.consent
    fixed = policy_with(tmp_path, consent={"max_prompts_per_hour": 3}).desktop.consent
    assert [shown(default, c) for c in (None, 4, 8, 60)] == [6, 4, 8, 60]
    assert [shown(fixed, c) for c in (None, 4, 60)] == [3, 3, 3]


def test_a_chosen_limit_never_shortens_the_block_after_a_refusal():
    limits = PromptLimits(DesktopConsentPolicy(), None)
    limits.refused("a")
    with pytest.raises(PromptLimited, match="refused"):
        limits.check("a", 60)


def test_a_damaged_limits_file_is_ignored(tmp_path):
    path = tmp_path / "limits.json"
    for text in ("not json", "[]", '{"a": 1, "b": {"prompts": "x", "until": 0}}'):
        path.write_text(text, encoding="utf-8")
        PromptLimits(DesktopConsentPolicy(), path).check("a")


# -------------------------------------------------------------------------------------------------------- ending

def ended(env):
    return [e["reason"] for e in env.log() if e["event"] == "desktop_access_ended"]


@pytest.mark.parametrize("why", ["stop_button", "hotkey", "locked", "signed_out", "banner_closed"])
def test_the_banner_ends_the_session(env, why):
    env.call(env.access.request)
    session = env.call(env.access.require)
    env.ui.stop(why)
    with pytest.raises(ConsentRequired):
        env.access.still_live(session)
    assert env.ui.banner.closed and ended(env) == [why]
    if why in ("stop_button", "hotkey"):
        with pytest.raises(PromptLimited):  # someone who pressed Stop isn't asked again straight away
            env.call(env.access.request)


def test_expiry(env):
    env.call(env.access.request, minutes=15)
    env.clock.t += 899
    env.call(env.access.require)
    env.clock.t += 1
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)
    assert env.ui.banner.closed and ended(env) == ["expired"]


@pytest.mark.parametrize(("change", "why"), [
    ({"locked": True, "usable": False}, "locked"),
    ({"state": "disconnected", "usable": False}, "disconnected"),
    ({"user": r"PC\bob"}, "session_changed"),
    ({"session_id": 3}, "session_changed"),
])
def test_a_changed_desktop_ends_the_session(env, change, why):
    env.call(env.access.request)
    env.ui.desktop.update(change)
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)
    env.ui.desktop = dict(USABLE)
    with pytest.raises(ConsentRequired):  # and it doesn't come back
        env.call(env.access.require)
    assert ended(env) == [why]


def test_a_uac_prompt_does_not_end_the_session(env):
    env.call(env.access.request)
    env.ui.desktop.update(usable=False, secure_desktop=True)
    env.call(env.access.require)


def test_end_own_ends_only_the_callers_session(env):
    env.call(env.access.request)
    assert env.call(env.access.end_own, client="two") == {"ended": False}
    env.call(env.access.require)
    assert env.call(env.access.end_own)["ended"] is True
    assert env.call(env.access.end_own) == {"ended": False}
    assert ended(env) == ["client"]


def test_revocation_and_disconnect_end_the_session_and_the_prompt(env):
    env.call(env.access.request)
    assert not env.access.fence("someone-else")
    env.call(env.access.require)
    assert env.access.fence("one-g")
    with pytest.raises(PolicyViolation, match="revoked"):
        env.call(env.access.request)
    # A new grant may ask; losing the gateway withdraws the open prompt even if Allow is clicked at that moment.
    env.ui.during = lambda: env.access.end_all("gateway_disconnected")
    assert env.call(env.access.request, grant="g2")["decision"] == "no_one_answered"
    env.ui.during = lambda: env.access.fence("one-g3")
    assert env.call(env.access.request, grant="g3")["decision"] == "no_one_answered"
    env.ui.during = None
    assert env.call(env.access.request, grant="g4")["decision"] == "granted"
    assert env.access.end_all("gateway_disconnected")
    assert ended(env) == ["revoked", "gateway_disconnected"]
    env.access.shutdown()
    with pytest.raises(PolicyViolation):
        env.call(env.access.request, client="three")


@pytest.mark.parametrize("cause", ["stop", "revoke", "disconnect"])
def test_ending_while_the_banner_appears_is_not_lost(env, cause):
    show = env.ui.show_banner

    def show_and_end(text, on_stop):
        banner = show(text, on_stop)
        {"stop": lambda: on_stop("stop_button"), "revoke": lambda: env.access.fence("one-g"),
         "disconnect": lambda: env.access.end_all("gateway_disconnected")}[cause]()
        return banner

    env.ui.show_banner = show_and_end
    assert env.call(env.access.request)["decision"] == "no_one_answered"
    assert env.ui.banner.closed and len(ended(env)) == 1
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)


def test_no_banner_no_access(env):
    def broken(text, on_stop):
        raise RuntimeError("no window")

    env.ui.show_banner = broken
    with pytest.raises(RuntimeError):
        env.call(env.access.request)
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)
    assert ended(env) == ["banner_failed"]


def test_the_watch_thread_notices_a_lock_without_any_call(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "WATCH_SECONDS", 0.01)
    ui = FakeUI()
    access = DesktopAccess(DesktopConsentPolicy(), APPS, ui)
    polled = threading.Event()
    access.on_watch.append(polled.set)
    access.request()
    assert polled.wait(5)
    ui.desktop.update(locked=True, usable=False)
    deadline = time.monotonic() + 5
    while not ui.banner.closed and time.monotonic() < deadline:
        time.sleep(0.01)
    assert ui.banner.closed


# ------------------------------------------------------------------------------------------- scopes, policy, engine

def policy_with(tmp_path, **desktop):
    cfg = {"filesystem": {"roots": [str(tmp_path)]},
           "desktop": {"capture": "application", "applications": [{"path": EXCEL}], **desktop}}
    return load_policy(cfg, windows=True)


@pytest.mark.parametrize("given, logged", [
    ("task_complete", "task_complete"), (" Sensitive_Information ", "sensitive_information"),
    ("user_request", "user_request"), (None, "unspecified"), ("because\nI say so", "unspecified"), (7, "unspecified"),
])
def test_an_ai_can_always_leave_and_the_log_says_who_and_why(env, given, logged):
    env.call(env.access.request)
    assert env.call(env.access.end_own, given)["ended"] is True
    [ended] = [e for e in env.log() if e["event"] == "desktop_access_ended"]
    assert (ended["reason"], ended["why"], ended["client_name"]) == ("client", logged, "Claude") and ended["ts"]
    assert env.ui.banner.closed


def test_leaving_costs_nothing_but_coming_back_needs_the_person(env):
    env.call(env.access.request)
    env.call(env.access.end_own, "no_longer_needed")
    with pytest.raises(ConsentRequired):
        env.call(env.access.require)
    env.ui.answer = DENY
    assert env.call(env.access.request)["decision"] == "denied" and len(env.ui.prompts) == 2


def test_scopes():
    assert SCOPE_DESKTOP_CONSENT_REQUEST in ALL_SCOPES and SCOPE_DESKTOP_CONSENT_REQUEST not in LEGACY_SCOPES
    assert required_scopes("request_desktop_access") == (SCOPE_DESKTOP_CONSENT_REQUEST, SCOPE_DESKTOP_APP_CAPTURE)
    # Whoever can ask can leave: nothing else is needed to give access back.
    assert set(required_scopes("end_desktop_access")) <= set(required_scopes("request_desktop_access"))
    for tool in ACCESS_TOOLS:
        assert needs_explicit_authorization(tool)
    for held in ([SCOPE_DESKTOP_APP_CAPTURE], [SCOPE_DESKTOP_CONSENT_REQUEST], LEGACY_SCOPES):
        with pytest.raises(HostScopeDenied):
            host_authorize("request_desktop_access", {}, ceiling=ALL_SCOPES, authorized=held)
        with pytest.raises(HostScopeDenied):
            host_authorize("request_desktop_access", {}, ceiling=held, authorized=ALL_SCOPES)


def test_policy_defaults_and_limits(tmp_path):
    assert policy_with(tmp_path).desktop.consent == DesktopConsentPolicy(("per_action", "per_session"), 60, 60, 10, 6)
    loaded = policy_with(tmp_path, consent={"max_minutes": 30, "prompt_timeout_seconds": 45, "confirm_each_action": False,
                                            "allowed_modes": ["per_session"]}).desktop.consent
    assert (loaded.max_minutes, loaded.prompt_timeout_seconds, loaded.allowed_modes) == (30, 45, ("per_session",))


@pytest.mark.parametrize(("consent", "message"), [
    ([], "mapping"), ({"enabled": False}, "unknown"), ({"confirm_each_action": True}, "2.5"),
    ({"allowed_modes": ["persistent"]}, "2.5"), ({"allowed_modes": ["unrestricted"]}, "2.5"),
    ({"allowed_modes": ["other"]}, "unknown mode"), ({"allowed_modes": "per_session"}, "list"),
    ({"max_minutes": 45}, "15, 30 or 60"), ({"max_minutes": True}, "15, 30 or 60"),
    ({"prompt_timeout_seconds": 0}, "from 10"), ({"prompt_cooldown_minutes": 0}, "from 1"),
    ({"max_prompts_per_hour": 1000}, "to 60"), ({"max_prompts_per_hour": True}, "whole number"),
])
def test_consent_settings_that_do_not_load(tmp_path, consent, message):
    with pytest.raises(PolicyError, match=message):
        policy_with(tmp_path, consent=consent)


def test_tools_come_together_and_only_with_capture(tmp_path):
    assert ACCESS_TOOLS & available_tools(policy_with(tmp_path)) == ACCESS_TOOLS - {"live_view", "live_act"}
    assert not ACCESS_TOOLS & available_tools(policy_with(tmp_path, capture="off"))
    assert not call_succeeded("request_desktop_access", {"decision": "denied"})
    assert call_succeeded("request_desktop_access", {"decision": "granted"})


def test_capture_needs_live_access_and_a_late_stop_discards_it(tmp_path, monkeypatch):
    ui = FakeUI()
    engine = Engine(policy_with(tmp_path), transfer_dir=tmp_path / "s", consent_ui=ui)
    stop_during = []

    def fake_capture(*_args, **_kwargs):
        if stop_during:
            ui.stop("stop_button")
        return {"image": "pixels"}

    monkeypatch.setattr(capture, "capture_screen", fake_capture)
    with pytest.raises(ConsentRequired):
        engine.execute("capture_screen", {})
    assert engine.execute("request_desktop_access", {"reason": "x"})["decision"] == "granted"
    assert engine.execute("capture_screen", {}) == {"image": "pixels"}
    stop_during.append(True)
    with pytest.raises(ConsentRequired):
        engine.execute("capture_screen", {})
    engine.shutdown()


def test_a_federated_tool_cannot_stand_in_for_consent(tmp_path):
    from contextbridge.computer.dispatch import build_federation
    from contextbridge.computer.federation import load_mcp_servers

    servers = {"shots": {"command": "shots", "tool_scopes": {"snap": SCOPE_DESKTOP_APP_CAPTURE}}}
    loaded = load_mcp_servers({"mcp_servers": servers}, base=tmp_path)
    with pytest.raises(PolicyError, match="consent"):
        build_federation(loaded, policy_with(tmp_path))
    assert build_federation(loaded, policy_with(tmp_path, capture="off")) is not None


def test_narrowing_a_grant_ends_its_access(tmp_path):
    from contextbridge.oauth.store import OAuthStore

    store = OAuthStore(tmp_path / "oauth.json")
    store.save_client({"client_id": "c", "client_name": "A", "redirect_uris": []})
    store.save_code("code", {"client_id": "c", "expires_at": time.time() + 60})
    scopes = [SCOPE_DESKTOP_OBSERVE, SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST]
    grant, _, _ = store.create_grant(client_id="c", scopes=scopes, devices=["d"], resource=None, code="code",
                                     access_seconds=60, refresh_seconds=60)
    told = []
    store.add_revoke_listener(told.extend)
    store.set_device_scopes(grant, {"d": scopes[1:]}, changes=["x"])
    assert told == []  # desktop:observe keeps nothing running
    store.set_device_scopes(grant, {"d": [SCOPE_DESKTOP_APP_CAPTURE]}, changes=["x"])
    assert told == [("c", grant, 0)]


# ------------------------------------------------------------------------------------------- gateway and agent

@pytest.fixture
def remote_ui(monkeypatch):
    ui = FakeUI()
    monkeypatch.setattr("contextbridge.computer.consent_windows.WindowsConsentUI", lambda: ui)
    real = agent_module.load_policy
    monkeypatch.setattr(agent_module, "load_policy", lambda cfg, **kw: real(cfg, **{**kw, "windows": True}))
    monkeypatch.setattr(capture, "capture_screen", lambda *a, **k: {
        "capture_id": "cap", "image": {"mime_type": "image/png", "data": "aGk="}})
    return ui


DESKTOP = {"desktop": {"capture": "application", "applications": [{"path": EXCEL}]},
           "commands": {"mode": "disabled"}, "host_scopes": list(ALL_SCOPES)}


def test_through_a_gateway(tmp_path, workspace, remote_ui):
    async def run():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, **DESKTOP) as env:
            async with mcp(gw) as client:
                assert ACCESS_TOOLS - {"live_view", "live_act"} <= {t.name for t in await client.list_tools()}
                with pytest.raises(Exception, match="consent_required"):
                    await client.call_tool("capture_screen", {"device": DEVICE})
                asked = await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "Check"})
                assert asked.structured_content["decision"] == "granted"
                assert remote_ui.prompts[0].client_name == "test-client" and remote_ui.prompts[0].reason == "Check"
                shot = await client.call_tool("capture_screen", {"device": DEVICE})
                assert json.loads(shot.content[1].text)["capture_id"] == "cap"

                # What the gateway sends on revocation: this caller has no OAuth grant, so its client key.
                gw.hub.revoke_owner(browser_owner_key("local", "someone-else", "g"))
                gw.hub.revoke_owner(transfer_owner_key("local", "test-client"))
                await wait_for(lambda: remote_ui.banner.closed)
                with pytest.raises(Exception, match="consent_required"):
                    await client.call_tool("capture_screen", {"device": DEVICE})
                with pytest.raises(Exception, match="revoked"):
                    await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "Check"})
            done = [e for e in events(gw.audit_path)
                    if e["event"] == "completed" and e["tool"] == "request_desktop_access"]
            assert done[0]["decision"] == "granted" and done[0]["success"] is True
            log = events(env.config.audit_path)
            assert [e["reason"] for e in log if e["event"] == "desktop_access_ended"] == ["revoked"]

    asyncio.run(run())


def test_the_prompt_names_the_assistant_not_its_id(tmp_path, workspace, remote_ui, monkeypatch):
    """Through the server remote assistants use, and a real agent, to what the person at the computer reads."""
    from contextbridge.computer.server import ComputerPolicyMiddleware, all_devices, build_router
    from contextbridge.oauth.provider import RemoteSettings
    from contextbridge.oauth.remote import create_remote_server
    from contextbridge.oauth.store import OAuthStore
    from fastmcp import Client

    async def run():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, **DESKTOP):
            audit = ComputerAuditLog(gw.audit_path, echo=False)
            store = OAuthStore(tmp_path / "state" / "oauth.json")
            store.save_client({"client_id": "test-client", "client_name": "ChatGPT", "redirect_uris": []})
            settings = RemoteSettings(public_url="https://mcp.example.com", allow_scopes=tuple(ALL_SCOPES),
                                      allow_devices=("*",), allowed_redirect_hosts=("chatgpt.com",))
            server = create_remote_server(
                build_router(None, audit=audit, hub=gw.hub), audit=audit, settings=settings, store=store)
            [policy] = [m for m in server.middleware if isinstance(m, ComputerPolicyMiddleware)]
            # Stand in for a signed-in assistant; everything else is as the gateway runs it.
            monkeypatch.setattr(policy, "_authorize", allow_scopes(*ALL_SCOPES))
            monkeypatch.setattr(policy, "_devices", all_devices)
            async with Client(server) as client:
                await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "Check"})
            assert remote_ui.prompts[0].client_name == "ChatGPT"

    asyncio.run(run())


def test_the_dashboards_limit_reaches_the_device_with_the_next_request(tmp_path, workspace, remote_ui):
    remote_ui.answer = TIMEOUT

    async def run():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, **DESKTOP), mcp(gw) as client:
            async def ask():
                await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "Check"})

            device = gw.registry.by_name(DEVICE).device_id
            gw.registry.set_prompt_limit(device, 4)
            for _ in range(4):
                await ask()
            with pytest.raises(Exception, match="4 times"):
                await ask()
            gw.registry.set_prompt_limit(device, 8)  # no restart, and the four already shown still count
            for _ in range(4):
                await ask()
            with pytest.raises(Exception, match="8 times"):
                await ask()

    asyncio.run(run())


def test_losing_the_gateway_ends_the_access(tmp_path, workspace, remote_ui):
    async def run():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, **DESKTOP):
            async with mcp(gw) as client:
                await client.call_tool("request_desktop_access", {"device": DEVICE, "reason": "Check"})
                await gw.hub.connection(DEVICE).ws.close()
                await wait_for(lambda: remote_ui.banner.closed)

    asyncio.run(run())


def test_an_older_agent_is_never_asked_to_capture(tmp_path, workspace, remote_ui, monkeypatch):
    monkeypatch.setattr(agent_module, "AGENT_FEATURES",
                        tuple(f for f in agent_module.AGENT_FEATURES if f != FEATURE_DESKTOP_CONSENT))

    async def run():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, **DESKTOP) as env:
            conn = gw.hub.connection(DEVICE)
            assert not ACCESS_TOOLS & conn.tools
            conn.tools = conn.tools | ACCESS_TOOLS  # even if it were listed
            call = CallAudit(ComputerAuditLog(gw.audit_path, echo=False), "r", "capture_screen", "test",
                             scopes=tuple(ALL_SCOPES), transfer_owner="a" * 64)
            with pytest.raises(hub_module.RemoteDenied, match="upgrade"):
                await gw.hub.call(DEVICE, "capture_screen", {}, call)
            assert not [e for e in events(env.config.audit_path) if e.get("tool") == "capture_screen"]

    asyncio.run(run())


def test_an_older_gateway_cannot_capture_or_prompt(tmp_path, workspace, remote_ui, monkeypatch):
    monkeypatch.setattr(hub_module, "GATEWAY_FEATURES",
                        tuple(f for f in hub_module.GATEWAY_FEATURES if f != FEATURE_DESKTOP_CONSENT))

    async def run():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, **DESKTOP):
            async with mcp(gw) as client:
                for tool, args in (("capture_screen", {}), ("request_desktop_access", {"reason": "x"})):
                    with pytest.raises(Exception, match="upgrade the gateway"):
                        await client.call_tool(tool, {"device": DEVICE, **args})
            assert remote_ui.prompts == []

    asyncio.run(run())


def test_malformed_caller_details_are_dropped():
    caller = agent_module._caller
    assert caller("capture_screen", {"key": "a" * 64, "name": "x" * 900}) == {
        "caller_key": "a" * 64, "caller_name": "x" * 200}
    assert caller("request_desktop_access", {"prompts_per_hour": 8}) == {"prompt_limit": 8}
    for bad in (None, [], {"key": "zz", "name": 5}, {"key": "A" * 64},
                *({"prompts_per_hour": n} for n in (0, -1, 61, True, "8", 4.0, None))):
        assert caller("capture_screen", bad) == {}
    assert caller("read_file", {"key": "a" * 64, "name": "x"}) == {}


# ------------------------------------------------------------------------------------------------- real Windows

def test_every_client_supplied_word_reaches_json(env):
    result = env.call(env.access.request, name="\u202eevil\n", reason="\x07hi")
    json.dumps(result)
    assert env.ui.prompts[0].client_name == "evil" and env.ui.prompts[0].reason == "hi"


@pytest.mark.skipif(os.name != "nt", reason="Windows prompt and banner")
def test_real_windows_prompt_ignores_injected_clicks_and_times_out():
    # Shows the prompt for a few seconds and tries to answer it as a program would. It must never be allowed.
    import ctypes

    from contextbridge.computer.consent_windows import WindowsConsentUI

    ui = WindowsConsentUI()
    if not ui.session().get("usable"):
        pytest.skip("no usable desktop")
    prompt = Prompt("Test client", APPS, 15, "Automated test: this closes by itself")
    user32 = ctypes.WinDLL("user32")
    user32.FindWindowW.restype = user32.FindWindowExW.restype = ctypes.c_void_p
    user32.FindWindowExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p]
    user32.SendMessageW.argtypes = user32.PostMessageW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
    clicked = []

    def attack():
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            window = user32.FindWindowW(None, prompt.title)
            found = [(wait, user32.FindWindowExW(window, None, "Button", with_countdown("Allow viewing", wait))) for wait in range(4)] \
                if window else []
            for wait, button in found:
                if not button:
                    continue
                user32.SendMessageW(button, 0x00F5, 0, 0)  # BM_CLICK
                user32.PostMessageW(button, WM_LBUTTONDOWN, 1, 0x00050005)
                user32.PostMessageW(button, WM_LBUTTONUP, 0, 0x00050005)
                user32.PostMessageW(window, 0x0111, 0, button)  # WM_COMMAND
                clicked.append(wait)
            time.sleep(0.2)

    thread = threading.Thread(target=attack)
    thread.start()
    result = ui.ask(prompt, 5, lambda: False)
    thread.join()
    assert 0 in clicked and any(clicked) and result == TIMEOUT  # tried both during the wait and after it


@pytest.mark.skipif(os.name != "nt", reason="Windows prompt and banner")
def test_real_windows_allow_cannot_be_clicked_before_the_wait_is_over(monkeypatch):
    # Every click here counts as made by hand, so only the wait stands in the way.
    import ctypes

    from contextbridge.computer.consent_windows import WindowsConsentUI, _Api

    ui = WindowsConsentUI()
    if not ui.session().get("usable"):
        pytest.skip("no usable desktop")
    monkeypatch.setattr(_Api, "from_hardware", lambda self: True)
    prompt = Prompt("Test client", APPS, 15, "Automated test: this closes by itself")
    user32 = ctypes.WinDLL("user32")
    user32.FindWindowW.restype = user32.FindWindowExW.restype = ctypes.c_void_p
    user32.FindWindowExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p]
    user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
    user32.IsWindowEnabled.argtypes = [ctypes.c_void_p]
    done, seen = threading.Event(), []

    def click():
        while not done.wait(0.05):
            window = user32.FindWindowW(None, prompt.title)
            for wait in range(4) if window else ():
                button = user32.FindWindowExW(window, None, "Button", with_countdown("Allow viewing", wait))
                if button:
                    seen.append((wait, bool(user32.IsWindowEnabled(button))))
                    user32.PostMessageW(button, WM_LBUTTONDOWN, 1, 0x00050005)
                    user32.PostMessageW(button, WM_LBUTTONUP, 0, 0x00050005)

    thread = threading.Thread(target=click)
    thread.start()
    started = time.monotonic()
    result = ui.ask(prompt, 15, lambda: False)
    took = time.monotonic() - started
    done.set()
    thread.join()
    assert result == ALLOW and took >= 2.9
    assert {(3, False), (2, False), (1, False)} <= set(seen)


@pytest.mark.skipif(os.name != "nt", reason="Windows prompt and banner")
@pytest.mark.parametrize(("label", "answer"), [("Deny", "deny"), ("Don't ask again today", "deny_today")])
def test_real_windows_prompt_can_be_refused_by_software(label, answer):
    import ctypes

    from contextbridge.computer.consent_windows import WindowsConsentUI

    ui = WindowsConsentUI()
    if not ui.session().get("usable"):
        pytest.skip("no usable desktop")
    prompt = Prompt("Test client", APPS, 15, "Automated test: this closes by itself")
    user32 = ctypes.WinDLL("user32")
    user32.FindWindowW.restype = user32.FindWindowExW.restype = ctypes.c_void_p
    user32.FindWindowExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p]
    user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
    done = threading.Event()

    def click():
        while not done.wait(0.2):
            window = user32.FindWindowW(None, prompt.title)
            button = user32.FindWindowExW(window, None, "Button", label) if window else None
            if button:
                user32.PostMessageW(button, WM_LBUTTONDOWN, 1, 0x00050005)
                user32.PostMessageW(button, WM_LBUTTONUP, 0, 0x00050005)

    thread = threading.Thread(target=click)
    thread.start()
    result = ui.ask(prompt, 6, lambda: False)
    done.set()
    thread.join()
    assert result == answer


@pytest.mark.skipif(os.name != "nt", reason="Windows prompt and banner")
def test_real_windows_banner_shows_and_closes():
    from contextbridge.computer.consent_windows import WindowsConsentUI

    ui = WindowsConsentUI()
    if not ui.session().get("usable"):
        pytest.skip("no usable desktop")
    stopped = []
    banner = ui.show_banner(lambda: banner_text("Test client", APPS, 60), stopped.append)
    time.sleep(1.5)
    assert stopped == []
    banner.close()
    banner._thread.join(5)
    assert not banner._thread.is_alive() and stopped == []


@pytest.mark.skipif(os.name != "nt", reason="Windows prompt and banner")
def test_real_windows_session_bar_is_there_for_the_person_only():
    import ctypes
    from ctypes import wintypes

    from contextbridge.computer.consent import SessionStatus
    from contextbridge.computer.consent_windows import WindowsConsentUI
    from contextbridge.computer.desktop import per_monitor_dpi

    ui = WindowsConsentUI()
    if not ui.session().get("usable"):
        pytest.skip("no usable desktop")
    user32, stopped = ctypes.WinDLL("user32"), []
    user32.WindowFromPoint.restype = user32.GetAncestor.restype = ctypes.c_void_p
    user32.WindowFromPoint.argtypes = [wintypes.POINT]
    user32.GetAncestor.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    user32.GetWindowRect.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.RECT)]
    with per_monitor_dpi():
        bar = ui.show_session_bar(lambda: SessionStatus("p70 is watching this screen", (("FPS", "30"),)), stopped.append,
                                  title="ContextBridge: automated test, closes by itself")
        try:
            rect = wintypes.RECT()
            user32.GetWindowRect(bar._hwnd, ctypes.byref(rect))
            on_stop = wintypes.POINT(rect.right - 60, (rect.top + rect.bottom) // 2)

            def takes_clicks():
                return user32.GetAncestor(user32.WindowFromPoint(on_stop), 2) == bar._hwnd

            if not bar._hidden:
                pytest.skip("this Windows can't leave a window out of captures")
            assert [w.uncaptured for w in capture._windows_screen().windows() if w.handle == bar._hwnd] == [True]
            assert takes_clicks()
            bar.let_through()
            assert not takes_clicks()
            bar.solid()
            assert takes_clicks()
            bar.let_through()
            time.sleep(1)
            assert takes_clicks()  # by itself, should the remote input have died
        finally:
            bar.close()
    time.sleep(0.3)
    assert stopped == []


@pytest.mark.skipif(os.name != "nt", reason="Windows prompt and banner")
def test_real_windows_bar_pauses_for_anyone_but_goes_on_only_for_a_physical_click():
    import ctypes
    from ctypes import wintypes

    from contextbridge.computer.consent import PAUSED_HEADLINE, SessionStatus
    from contextbridge.computer.consent_windows import WindowsConsentUI
    from contextbridge.computer.desktop import per_monitor_dpi

    ui = WindowsConsentUI()
    if not ui.session().get("usable"):
        pytest.skip("no usable desktop")
    user32, asked, stopped = ctypes.WinDLL("user32"), [], []
    user32.FindWindowExW.restype = ctypes.c_void_p
    user32.FindWindowExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]

    def status():
        paused = bool(asked and asked[-1])
        return SessionStatus(PAUSED_HEADLINE if paused else "An AI is watching this screen", (("FPS", "5"),), paused)

    with per_monitor_dpi():
        bar = ui.show_session_bar(status, stopped.append, title="ContextBridge: automated test, closes by itself",
                                  on_pause=asked.append)
        try:
            def button(label):
                return user32.FindWindowExW(bar._hwnd, None, "BUTTON", label)

            def press(label):  # as a program would
                user32.PostMessageW(button(label), 0x00F5, 0, 0)  # BM_CLICK
                time.sleep(0.5)

            assert button("Pause") and button("Stop") and not button("Resume")
            press("Pause")
            assert asked == [True] and button("Resume")
            press("Resume")
            assert asked == [True] and button("Resume")  # a program can't show the screen again
            user32.PostMessageW(bar._hwnd, 0x0312, 2, 0)  # the pause keys: they only ever pause
            time.sleep(0.5)
            assert asked == [True] and stopped == []
        finally:
            bar.close()
    time.sleep(0.3)
    assert stopped == []
