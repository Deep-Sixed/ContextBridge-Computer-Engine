"""Gateway profiles: one panel per delegated principal, for display only."""

from __future__ import annotations

import asyncio
import json
import re

from test_dashboard import csrf, sign_in
from test_gateways import ALLOWED, OMNI, approve, dash, direct, hosted, legacy, store  # noqa: F401

from contextbridge.computer.scopes import SCOPE_READ, SCOPE_WRITE
from contextbridge.oauth.gateways import federate, friendly, profile_key
from contextbridge.oauth.store import MAX_PROFILES
from contextbridge.oauth.usage import UsageCounter

OTHER = "https://other.example"


def panel(page: str, key: str) -> str:
    start = page.index(f'id="{key}"')
    end = page.find('<details class="grant"', start)
    return page[start:end if end > 0 else None]


def visit(dash, *posts: tuple[str, dict]) -> list:  # noqa: F811
    """The Endpoints page, then each POST in turn (with the CSRF token), then the page again."""

    async def scenario():
        async with dash.client() as http:
            await sign_in(http, dash.store)
            replies = [await http.get("/devices/endpoints")]
            token = csrf(replies[0].text)
            for path, form in posts:
                replies.append(await http.post(path, data={"csrf": token, **form}))
            return [*replies, await http.get("/devices/endpoints")]

    return asyncio.run(scenario())


def test_a_relinked_principal_is_one_profile_with_the_old_registration_in_its_history(dash):  # noqa: F811
    old, _, _ = approve(dash.store, hosted("chatgpt", client_id="omni-1"))
    new, _, _ = approve(dash.store, hosted("chatgpt", client_id="omni-2"))
    approve(dash.store, hosted("codex-cli", client_id="omni-3"))
    page = visit(dash)[0].text
    assert "Profiles <span" in page and "· 2 active" in page
    assert page.count('id="profile-') == 2 and "Codex CLI" in page
    shown = panel(page, profile_key(OMNI, "chatgpt"))
    assert "Registration history (2)" in shown and "client omni-1" in shown and "Superseded" in shown
    assert f'id="{new}"' in shown and f'id="{old}"' not in page


def test_two_active_grants_of_one_principal_are_never_merged(dash):  # noqa: F811
    first, _, _ = approve(dash.store, hosted("claude", client_id="omni-1"), scopes=(SCOPE_READ, SCOPE_WRITE))
    dash.store.set_label(first, "kept apart")
    second, _, _ = approve(dash.store, hosted("claude", client_id="omni-2"), devices=("raven",))
    page, saved, ask, _ = visit(
        dash,
        ("/devices/grant-access", {"grant": first, "perm": ["hermes|computer:read"]}),
        ("/devices/revoke-grant", {"grant": first, "confirm": "yes"}),
    )
    shown = panel(page.text, profile_key(OMNI, "claude"))
    assert "2 separate authorizations are active" in shown
    assert f'id="{first}"' in shown and f'id="{second}"' in shown and shown.count("/devices/revoke-grant") == 2
    assert saved.status_code == ask.status_code == 200
    grants = {g["grant_id"]: g for c in dash.store.clients() for g in c["grants"]}
    assert grants[second]["device_scopes"] == {"raven": [SCOPE_READ]} and grants[second]["revoked_at"] is None
    assert {g for _, g, _ in dash.store.active_grant_owners()} == {second}


def test_the_same_principal_at_another_origin_or_without_metadata_is_not_in_the_profile(store):  # noqa: F811
    approve(store, hosted("owner", client_id="a"))
    approve(store, hosted("owner", client_id="b", redirect_uris=[OTHER + "/cb"], client_uri=OTHER))
    approve(store, legacy("owner", client_id="c"))
    approve(store, direct("OmniLink for owner", client_id="d"))
    profiles = [p for gw in federate(store.clients(), ALLOWED).gateways for p in gw.profiles]
    assert {(p.origin, tuple(m.client_id for m in p.members)) for p in profiles} == {(OMNI, ("a",)), (OTHER, ("b",))}
    assert len({p.key for p in profiles}) == 2


def test_a_display_name_survives_a_relink_and_changes_no_access(dash):  # noqa: F811
    approve(dash.store, hosted("claude-2", client_id="omni-1"))
    approve(dash.store, hosted("claude", client_id="omni-2"))
    before = dash.store.active_grant_owners()
    form = {"origin": OMNI, "principal": "claude-2"}
    _, named, clash, unknown, _ = visit(
        dash,
        ("/devices/gateways/profile", {**form, "name": "<b>Laptop</b>"}),
        ("/devices/gateways/profile", {**form, "name": "claude"}),
        ("/devices/gateways/profile", {"origin": OMNI, "principal": "nobody", "name": "x"}),
    )
    assert named.status_code == 200 and "&lt;b&gt;Laptop&lt;/b&gt;" in named.text and "<b>Laptop" not in named.text
    assert clash.status_code == 400 and unknown.status_code == 404
    assert dash.store.active_grant_owners() == before
    assert any(e["event"] == "oauth_profile_renamed" and e["principal"] == "claude-2" for e in dash.events())
    approve(dash.store, hosted("claude-2", client_id="omni-3"))
    assert dash.store.profile_names() == {profile_key(OMNI, "claude-2"): "<b>Laptop</b>"}
    dash.store.set_profile_name(profile_key(OMNI, "claude-2"), "")
    assert dash.store.profile_names() == {}


def test_history_is_folded_but_a_legacy_registration_with_access_stays_open(dash):  # noqa: F811
    approve(dash.store, hosted("chatgpt", client_id="omni-1"))
    gone, _, _ = approve(dash.store, hosted("claude", client_id="omni-2"))
    live, _, _ = approve(dash.store, legacy("grok", client_id="old-1"))
    dash.store.revoke_grant(gone, by="owner")

    def legacy_open(page: str) -> bool:
        start = page.rindex("<details", 0, page.index("Possible gateway delegations"))
        return " open>" in page[start:page.index("<summary", start)]

    page = visit(dash)[0].text
    assert "Inactive profiles (1)" in page and "1 still active" in page and legacy_open(page)
    dash.store.revoke_grant(live, by="owner")
    page = visit(dash)[0].text
    assert "Legacy registrations, none active" in page and not legacy_open(page) and "client omni-2" in page


def test_last_activity_comes_from_the_calls_of_each_registration(dash, tmp_path):  # noqa: F811
    approve(dash.store, hosted("chatgpt", client_id="omni-1"))
    with open(dash.audit_path, "a", encoding="utf-8") as fh:
        for ts, client, tool in (("2026-12-01T10:00:00Z", "omni-1", "read_file"), ("2026-12-02T10:00:00Z", "omni-1", "list_disks"),
                                 ("2026-12-03T10:00:00Z", "someone-else", "run_command")):
            fh.write(json.dumps({"ts": ts, "event": "completed", "client": client, "tool": tool, "device": "hermes"}) + "\n")
    shown = panel(visit(dash)[0].text, profile_key(OMNI, "chatgpt"))
    assert "list_disks on hermes, Dec 2 10:00 UTC" in shown and re.search(r"last used \d+ \w+ ago", shown)
    assert UsageCounter(dash.audit_path).last_calls()["someone-else"]["tool"] == "run_command"


def test_friendly_names_and_the_bound_on_stored_names(store):  # noqa: F811
    assert [friendly(p) for p in ("chatgpt", "codex-cli", "claude-2", "gemini-web")] == ["ChatGPT", "Codex CLI", "Claude 2", "Gemini Web"]
    with store.update() as state:
        state["gateway_profiles"] = {f"k{i}": {"name": "n", "at": i} for i in range(MAX_PROFILES)}
    store.set_profile_name("new", "New")
    assert len(store.profile_names()) == MAX_PROFILES and "k0" not in store.profile_names()


def test_names_and_last_activity_survive_the_state_upgrade_and_a_pruned_log(store, tmp_path):  # noqa: F811
    from contextbridge.oauth.migrate import migrate_oauth_state

    approve(store, hosted("claude-2", client_id="omni-1"))
    key = profile_key(OMNI, "claude-2")
    store.set_profile_name(key, "Laptop")
    with store.update() as state:
        state["version"] = 1
        del state["accounts"], state["invites"]
    assert migrate_oauth_state(store) and store.profile_names() == {key: "Laptop"}

    log = tmp_path / "calls.jsonl"

    def line(day: int, client: str) -> str:
        return json.dumps({"ts": f"2026-12-{day:02d}T10:00:00Z", "event": "completed", "client": client, "tool": "read_file"}) + "\n"

    log.write_text(line(1, "gone") + line(20, "omni-1"))
    counter = UsageCounter(log)
    assert set(counter.last_calls()) == {"gone", "omni-1"}
    kept = tmp_path / "kept"
    kept.write_text(line(20, "omni-1"))  # as retention does: the kept entries, renamed over the log
    kept.replace(log)
    assert counter.last_calls() == {"omni-1": {"at": "2026-12-20T10:00:00Z", "tool": "read_file", "device": ""}}
