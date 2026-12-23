"""Unit, security, revocation, cleanup, and live Playwright tests for managed browser tools."""

from __future__ import annotations

import asyncio
import base64
import functools
import http.server
import json
import os
import re
import socket
import sys
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import psutil
import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import browser as browser_mod
from contextbridge.computer import dispatch as dispatch_mod
from contextbridge.computer import proctree as proctree_mod
from contextbridge.computer import server as server_mod
from contextbridge.computer.audit import (
    CallAudit,
    ComputerAuditLog,
    bind_call,
    browser_owner_key,
    summarize_args,
    unbind_call,
)
from contextbridge.computer.authz import resolve_call, tool_scopes
from contextbridge.computer.browser import (
    ALLOWED_KEYS,
    BrowserError,
    BrowserManager,
    validate_key,
    validate_url,
    worker_env,
)
from contextbridge.computer.browser_proxy import BrowserProxy
from contextbridge.computer.dispatch import (
    BROWSER_SCREENSHOT_TOOL,
    BROWSER_TOOLS,
    RESERVED_TOOL_NAMES,
    Engine,
    InvalidArguments,
    available_tools,
)
from contextbridge.computer.policy import (
    BrowserPolicy,
    ComputerPolicy,
    PolicyError,
    PolicyViolation,
    load_policy,
)
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_BROWSER_ACT,
    SCOPE_BROWSER_OBSERVE,
)
from contextbridge.computer.server import (
    AuthorizationError,
    DeviceRouter,
    as_scopes,
    build_router,
    create_computer_server,
)
from contextbridge.oauth.dashboard import SCOPE_LABELS
from contextbridge.oauth.provider import SCOPE_DESCRIPTIONS, RemoteSettings
from contextbridge.oauth.remote import create_remote_server
from contextbridge.oauth.store import GrantWatcher, OAuthStore
from contextbridge.remote.agent import Agent, Identity, enroll, load_agent_config
from contextbridge.remote.hub import AgentHub
from contextbridge.remote.protocol import FEATURE_BROWSER_REVOKE, encode
from contextbridge.remote.registry import DeviceRegistry


# ------------------------------------------------------------------ helpers


FAKE_WORKER_CODE = """\
import base64, json, os, subprocess, sys, time

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
policy = {}
state = {"url": "about:blank", "tabs": [{"tab_id": "tab_1", "active": True, "scheme": "about", "host": "", "title": ""}]}
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    op = req.get("op")
    params = req.get("params") or {}
    if op == "init":
        policy = req.get("policy") or {}
        reply = {"ok": True, "result": {"status": "ready"}}
    elif op == "navigate":
        url = str(params["url"])
        if "hang.example.com" in url:
            time.sleep(60)
        state["url"] = url
        reply = {
            "ok": True,
            "result": {
                "status": "done",
                "scheme": "https",
                "host": "example.com",
                "worker_pid": os.getpid(),
                "child_pid": child.pid,
                "home": os.environ.get("HOME") or os.environ.get("USERPROFILE", ""),
                "env_keys": sorted(os.environ.keys()),
            },
        }
    elif op == "snapshot":
        reply = {
            "ok": True,
            "result": {
                "tab_id": "tab_1",
                "scheme": "https",
                "host": "example.com",
                "title": "Fake",
                "tree": {"role": "document", "children": []},
                "ref_count": 0,
                "untrusted_content": True,
                "worker_pid": os.getpid(),
                "child_pid": child.pid,
                "home": os.environ.get("HOME") or os.environ.get("USERPROFILE", ""),
            },
        }
    elif op == "type":
        reply = {"ok": True, "result": {"status": "done"}}
    elif op == "click":
        reply = {"ok": True, "result": {"status": "done"}}
    elif op == "press_key":
        reply = {"ok": True, "result": {"status": "done"}}
    elif op == "tabs":
        reply = {"ok": True, "result": {"tabs": state["tabs"]}}
    elif op == "screenshot":
        png = b"\\x89PNG\\r\\n\\x1a\\n" + b"\\x00" * 16
        reply = {
            "ok": True,
            "result": {
                "scheme": "https",
                "host": "example.com",
                "bytes": len(png),
                "image": {"data": base64.b64encode(png).decode("ascii"), "mime_type": "image/png"},
            },
        }
    elif op == "close":
        child.terminate()
        sys.stdout.write(json.dumps({"ok": True, "result": {"status": "closed"}}) + "\\n")
        sys.stdout.flush()
        break
    else:
        reply = {"ok": False, "category": "failed", "error": f"unknown op {op}"}
    sys.stdout.write(json.dumps(reply) + "\\n")
    sys.stdout.flush()
"""


@pytest.fixture
def fake_worker(tmp_path: Path) -> tuple[str, ...]:
    script = tmp_path / "fake_browser_worker.py"
    script.write_text(FAKE_WORKER_CODE, encoding="utf-8")
    return (sys.executable, str(script))


def _make_policy(tmp_path: Path, **browser_overrides: Any) -> ComputerPolicy:
    root = tmp_path / "root"
    root.mkdir(exist_ok=True)
    browser_cfg: dict[str, Any] = {
        "enabled": True,
        "allowed_sites": ["example.com", "hang.example.com"],
        "screenshots": False,
        "max_instances": 2,
        "idle_seconds": 60,
        "timeout_seconds": 10,
    }
    allow_loopback = browser_overrides.pop("allow_loopback_for_testing", False)
    browser_cfg.update(browser_overrides)
    policy = load_policy({"filesystem": {"roots": [str(root)]}, "browser": browser_cfg})
    if allow_loopback:
        policy = replace(policy, browser=replace(policy.browser, allow_loopback_for_testing=True))
    return policy


def _allow_scopes(*scopes: str, client_id: str = "test-client"):
    def authorize(tool: str, scope=None) -> str:
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in scopes for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return client_id

    return authorize


def _bind_owner(audit: ComputerAuditLog, owner_key: str, tool: str = "browser_navigate"):
    import uuid

    return bind_call(
        CallAudit(
            audit,
            uuid.uuid4().hex[:16],
            tool,
            "client",
            scopes=(SCOPE_BROWSER_OBSERVE, SCOPE_BROWSER_ACT),
            transfer_owner=owner_key,
            account="admin",
        )
    )


def _pid_alive(pid: int) -> bool:
    try:
        proc = psutil.Process(pid)
        return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
    except psutil.Error:
        return False


async def _wait_for(predicate, timeout: float = 5.0, interval: float = 0.05) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(interval)


# ------------------------------------------------------------------ unit & policy tests


def test_browser_disabled_by_default_and_scopes_not_in_legacy(tmp_path: Path):
    root = tmp_path / "r"
    root.mkdir()
    policy = load_policy({"filesystem": {"roots": [str(root)]}})
    assert policy.browser.enabled is False
    assert policy.browser.screenshots is False
    assert policy.browser.allow_private_networks is False
    assert policy.browser.allow_loopback_for_testing is False
    assert policy.browser.allowed_sites == ()
    assert not (BROWSER_TOOLS & available_tools(policy))
    assert SCOPE_BROWSER_OBSERVE in ALL_SCOPES
    assert SCOPE_BROWSER_ACT in ALL_SCOPES
    assert SCOPE_BROWSER_OBSERVE not in LEGACY_SCOPES
    assert SCOPE_BROWSER_ACT not in LEGACY_SCOPES
    assert SCOPE_BROWSER_OBSERVE in SCOPE_DESCRIPTIONS
    assert SCOPE_BROWSER_ACT in SCOPE_DESCRIPTIONS
    assert SCOPE_BROWSER_OBSERVE in SCOPE_LABELS
    assert SCOPE_BROWSER_ACT in SCOPE_LABELS


def test_yaml_rejects_allow_loopback_for_testing(tmp_path: Path):
    root = tmp_path / "r"
    root.mkdir()
    with pytest.raises(PolicyError, match="allow_loopback_for_testing"):
        load_policy(
            {
                "filesystem": {"roots": [str(root)]},
                "browser": {
                    "enabled": True,
                    "allowed_sites": ["127.0.0.1"],
                    "allow_loopback_for_testing": True,
                },
            }
        )


def test_browser_available_false_offers_zero_browser_tools(tmp_path: Path, monkeypatch):
    policy = _make_policy(tmp_path, screenshots=True)
    monkeypatch.setattr(dispatch_mod, "browser_available", lambda: False)
    assert not (BROWSER_TOOLS & available_tools(policy))


def test_screenshots_disabled_by_default_hides_and_refuses_tool(tmp_path: Path, monkeypatch, fake_worker):
    monkeypatch.setattr(dispatch_mod, "browser_available", lambda: True)
    policy = _make_policy(tmp_path, screenshots=False)
    tools = available_tools(policy)
    assert BROWSER_SCREENSHOT_TOOL not in tools
    assert (BROWSER_TOOLS - {BROWSER_SCREENSHOT_TOOL}) <= tools

    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    engine = Engine(policy, transfer_dir=tmp_path / "state", browser_worker_cmd=fake_worker)
    try:
        tok = _bind_owner(audit, browser_owner_key("remote", "c1", "g1"), BROWSER_SCREENSHOT_TOOL)
        try:
            with pytest.raises(PolicyViolation, match="not enabled"):
                engine.execute(BROWSER_SCREENSHOT_TOOL, {})
        finally:
            unbind_call(tok)
    finally:
        engine.shutdown()


def test_reserved_tool_names_block_federated_browser_shadowing():
    assert BROWSER_TOOLS <= RESERVED_TOOL_NAMES


def test_browser_tabs_argument_rule_and_scopes():
    scopes_list, updates_list = resolve_call("browser_tabs", {"action": "LIST"})
    assert scopes_list == (SCOPE_BROWSER_OBSERVE,)
    assert updates_list == {"action": "list"}

    for act in ("new", "select", "close"):
        scopes, updates = resolve_call("browser_tabs", {"action": act})
        assert set(scopes) == {SCOPE_BROWSER_OBSERVE, SCOPE_BROWSER_ACT}
        assert updates == {"action": act}

    assert resolve_call("browser_tabs", {"action": "destroy"}) == ((), {})


def test_validate_url_fail_closed_and_security_rules():
    empty_sites = BrowserPolicy(enabled=True, allowed_sites=())
    with pytest.raises(PolicyViolation, match="allowed_sites is empty"):
        validate_url(empty_sites, "https://example.com", resolve_dns=False)

    pol = BrowserPolicy(
        enabled=True,
        allowed_sites=("example.com", "*.docs.example.com"),
        blocked_hosts=("bad.docs.example.com",),
        allow_http=False,
    )
    assert validate_url(pol, "https://example.com/path?x=1", resolve_dns=False) == ("https", "example.com", None)
    assert validate_url(pol, "https://api.docs.example.com/v1", resolve_dns=False) == (
        "https",
        "api.docs.example.com",
        None,
    )

    bad_urls = [
        "",
        "http://example.com/insecure",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "blob:https://example.com/123",
        "chrome://settings",
        "view-source:https://example.com",
        "about:blank",
        "https://user:pass@example.com/",
        "https://example.com/\r\ninjected",
        "https://evil-example.com/",
        "https://docs.example.com/",  # *.docs.example.com must not match bare docs.example.com
        "https://bad.docs.example.com/",  # explicitly blocked
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://localhost/",
        "https://sub.localhost/",
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/",
        "https://10.0.0.1/",
        "https://192.168.1.5/",
        "https://example.com/" + "a" * 5000,
    ]
    for url in bad_urls:
        with pytest.raises(PolicyViolation, match="."):
            validate_url(pol, url, resolve_dns=False)


def test_validate_url_dns_rebinding_private_ip_refused(monkeypatch):
    pol = BrowserPolicy(enabled=True, allowed_sites=("rebind.example.com",))

    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(PolicyViolation, match="loopback|private|local"):
        validate_url(pol, "https://rebind.example.com/", resolve_dns=True)


def test_validate_url_dns_answer_change_caught_on_revalidation_and_not_ip_pinned(monkeypatch):
    """Qualify P2: DNS changes are caught when re-validated, but validate_url does not pin IPs for Chromium."""
    pol = BrowserPolicy(enabled=True, allowed_sites=("flapping.example.com",))
    answers = iter(["93.184.216.34", "127.0.0.1", "169.254.169.254"])

    def flapping_getaddrinfo(host, port, type=0):
        ip = next(answers)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr(socket, "getaddrinfo", flapping_getaddrinfo)
    # First lookup resolves to public IP: validate_url returns (scheme, hostname, port) without IP pinning.
    assert validate_url(pol, "https://flapping.example.com/start", resolve_dns=True) == (
        "https",
        "flapping.example.com",
        None,
    )
    # Subsequent lookups that rebind to loopback or cloud metadata are refused on re-validation.
    with pytest.raises(PolicyViolation, match="loopback|private|local"):
        validate_url(pol, "https://flapping.example.com/next", resolve_dns=True)
    with pytest.raises(PolicyViolation, match="metadata|link-local|private|local"):
        validate_url(pol, "https://flapping.example.com/meta", resolve_dns=True)


def test_validate_url_test_only_loopback_exception():
    pol = BrowserPolicy(
        enabled=True,
        allowed_sites=("127.0.0.1",),
        allow_http=True,
        allow_private_networks=False,
        allow_loopback_for_testing=True,
    )
    assert validate_url(pol, "http://127.0.0.1:8080/page", resolve_dns=False) == ("http", "127.0.0.1", 8080)
    # Still refuses metadata and non-allowlisted hosts even with loopback test exception.
    with pytest.raises(PolicyViolation):
        validate_url(pol, "http://169.254.169.254/latest/", resolve_dns=False)
    with pytest.raises(PolicyViolation):
        validate_url(pol, "http://example.com/", resolve_dns=False)


def test_shared_and_mapped_addresses_are_private():
    pol = BrowserPolicy(enabled=True, allowed_sites=("100.64.0.1", "[::ffff:10.0.0.1]", "[::ffff:169.254.169.254]"))
    for url in ("https://100.64.0.1/", "https://[::ffff:10.0.0.1]/", "https://[::ffff:169.254.169.254]/"):
        with pytest.raises(PolicyViolation):
            validate_url(pol, url)
    with pytest.raises(PolicyViolation, match="metadata"):
        validate_url(replace(pol, allow_private_networks=True), "https://[::ffff:169.254.169.254]/")


def test_readme_browser_example_loads(tmp_path: Path):
    readme = (Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8")
    example = re.search(r"### Managed browser.*?```yaml\n(.*?)```", readme, re.S)
    assert example
    cfg = {"filesystem": {"roots": [str(tmp_path)]}, **yaml.safe_load(example.group(1))}
    assert load_policy(cfg).browser.enabled


# ------------------------------------------------------------------ filtering proxy (no Chromium needed)


class _Echo(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = f"{self.command} {self.path} {self.headers.get('Connection')} {self.rfile.read(length).decode()}".encode()
        self.server.seen.append(self.path)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _answer


@pytest.fixture
def echo_site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    srv.seen = []  # type: ignore[attr-defined]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def _through_proxy(policy: BrowserPolicy, request: str) -> str:
    proxy = BrowserProxy(policy)
    try:
        with socket.create_connection(("127.0.0.1", int(proxy.url.rsplit(":", 1)[1])), timeout=10) as sock:
            sock.sendall(request.encode())
            sock.settimeout(10)
            received = b""
            while chunk := sock.recv(65536):
                received += chunk
            return received.decode()
    finally:
        proxy.close()


def test_proxy_forwards_allowed_requests_and_refuses_the_rest(echo_site):
    port = echo_site.server_address[1]
    allowed = BrowserPolicy(
        enabled=True, allowed_sites=(f"127.0.0.1:{port}",), allow_http=True, allow_loopback_for_testing=True
    )
    reply = _through_proxy(
        allowed,
        f"POST http://127.0.0.1:{port}/a?b=1 HTTP/1.1\r\nHost: x\r\nProxy-Connection: keep-alive\r\n"
        "Content-Length: 5\r\n\r\nhello",
    )
    assert reply.startswith("HTTP/1.0 200") and reply.endswith("POST /a?b=1 close hello")
    tunnelled = _through_proxy(allowed, f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\nGET /tunnel HTTP/1.0\r\n\r\n")
    assert tunnelled.startswith("HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.0 200")
    assert "GET /tunnel" in tunnelled
    echo_site.seen.clear()

    elsewhere = replace(allowed, allowed_sites=("example.com",))
    for policy, request in (
        (elsewhere, f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n"),
        (elsewhere, f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n"),  # https and WebSockets
        (replace(allowed, allow_http=False), f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n"),
        (replace(allowed, allow_loopback_for_testing=False), f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n"),
        (allowed, "CONNECT 169.254.169.254:80 HTTP/1.1\r\n\r\n"),
    ):
        assert _through_proxy(policy, request).startswith("HTTP/1.1 403"), request
    assert echo_site.seen == []


def test_proxy_connects_only_to_the_address_it_checked(monkeypatch):
    lookups: list[str] = []
    dialed: list[tuple[str, int]] = []
    answers = iter(["93.184.216.34", "127.0.0.1"])

    def flapping(host, port, *args, **kwargs):
        lookups.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port))]

    real_connect = socket.create_connection

    def dial(address, *args, **kwargs):
        if kwargs.get("timeout") == 7.0:  # the proxy's own connection, not the test client's
            dialed.append(address)
            raise OSError("not reached in tests")
        return real_connect(address, *args, **kwargs)

    policy = BrowserPolicy(enabled=True, allowed_sites=("flap.example.com",), timeout_seconds=7.0)
    monkeypatch.setattr(browser_mod.socket, "getaddrinfo", flapping)
    monkeypatch.setattr(browser_mod.socket, "create_connection", dial)
    request = "CONNECT flap.example.com:443 HTTP/1.1\r\n\r\n"
    # The test client's own connection must not use the fake resolver.
    proxy = BrowserProxy(policy)
    try:
        for expected in ("HTTP/1.1 502", "HTTP/1.1 403"):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(10)
                sock.connect(("127.0.0.1", int(proxy.url.rsplit(":", 1)[1])))
                sock.sendall(request.encode())
                assert sock.recv(4096).decode().startswith(expected)
    finally:
        proxy.close()
    assert lookups == ["flap.example.com"] * 2  # one lookup per connection
    assert dialed == [("93.184.216.34", 443)]


def test_validate_key_allowlist():
    for k in ALLOWED_KEYS:
        assert validate_key(k) == k
    for bad in ("Control+c", "Control+l", "Meta+v", "Alt+F4", "F12", "a", "", "Shift+Enter"):
        with pytest.raises(PolicyViolation):
            validate_key(bad)


def test_worker_env_minimal_and_strips_secrets_proxies_display(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("CONTEXTBRIDGE_COMPUTER_TOKEN", "super-secret-token")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")
    monkeypatch.setenv("ALL_PROXY", "socks5://127.0.0.1:1080")
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setenv("XAUTHORITY", "/home/user/.Xauthority")

    ns = tmp_path / "ns-test"
    env = worker_env(ns)
    for forbidden in (
        "CONTEXTBRIDGE_COMPUTER_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
    ):
        assert forbidden not in env
    if os.name == "nt":
        assert env["USERPROFILE"] == str(ns / "home")
        assert env["TEMP"] == str(ns / "tmp")
    else:
        assert env["HOME"] == str(ns / "home")
        assert env["TMPDIR"] == str(ns / "tmp")


def test_proctree_require_containment_fails_closed_on_windows_job_error(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(proctree_mod, "IS_WINDOWS", True)
    monkeypatch.setattr(proctree_mod, "_CREATE_NEW_PROCESS_GROUP", 0, raising=False)
    monkeypatch.setattr(proctree_mod, "_CREATE_NO_WINDOW", 0, raising=False)

    def fail_job(limits=None):
        raise OSError("CreateJobObject failed: access denied")

    monkeypatch.setattr(proctree_mod, "_create_job", fail_job, raising=False)
    with pytest.raises(OSError, match="could not be contained"):
        proctree_mod.ProcessTree(
            [sys.executable, "-c", "pass"],
            cwd=str(tmp_path),
            env={},
            stdin=None,
            stdout=None,
            stderr=None,
            require_containment=True,
        )


# ------------------------------------------------------------------ audit & redaction


def test_audit_redacts_typed_text_and_url_query_and_validation_errors(tmp_path: Path, fake_worker):
    secret_text = "MyTopSecretPassphrase9876"
    secret_url = "https://example.com/reset?token=SECRET_QUERY_TOKEN_42#frag"

    summarized = summarize_args({"text": secret_text, "url": secret_url, "ref": "e1_1"})
    serialized = json.dumps(summarized)
    assert secret_text not in serialized
    assert "SECRET_QUERY_TOKEN_42" not in serialized
    assert "/reset" not in serialized
    assert summarized["url_scheme"] == "https"
    assert summarized["url_host"] == "example.com"
    assert summarized["text_bytes"] == len(secret_text.encode("utf-8"))
    assert "text_sha256" in summarized

    # Pydantic validation error on browser tools must never echo raw input values.
    policy = _make_policy(tmp_path)
    engine = Engine(policy, transfer_dir=tmp_path / "state", browser_worker_cmd=fake_worker)
    try:
        with pytest.raises(InvalidArguments) as exc_info:
            engine.execute("browser_type", {"ref": "e1_1", "text": 1234567890})
        assert "1234567890" not in str(exc_info.value)
    finally:
        engine.shutdown()


# ------------------------------------------------------------------ static token & lifecycle


def test_static_token_without_grant_hides_and_refuses_browser_tools(tmp_path: Path, monkeypatch, fake_worker):
    policy = _make_policy(tmp_path)
    audit_path = tmp_path / "audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    engine = Engine(policy, transfer_dir=tmp_path / "state", browser_worker_cmd=fake_worker)
    router = DeviceRouter(engine, None)
    server = create_computer_server(None, audit=audit, router=router, listener="local")

    # Simulate a real StaticTokenVerifier token (has scopes, NO "grant" claim).
    static_tok = SimpleNamespace(
        client_id="computer-client",
        scopes=list(ALL_SCOPES),
        claims={},
    )
    monkeypatch.setattr("fastmcp.server.dependencies.get_access_token", lambda: static_tok)

    async def check():
        async with Client(server) as client:
            names = {t.name for t in await client.list_tools()}
            assert not (BROWSER_TOOLS & names)
            with pytest.raises(ToolError, match="OAuth grant"):
                await client.call_tool("browser_navigate", {"url": "https://example.com"})

    try:
        anyio.run(check)
        entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        assert any(e["event"] == "denied" and e["tool"] == "browser_navigate" for e in entries)
    finally:
        engine.shutdown()


def test_mcp_server_oauth_grant_flow_and_tab_scope_enforcement(tmp_path: Path, monkeypatch, fake_worker):
    policy = _make_policy(tmp_path, screenshots=True)
    audit_path = tmp_path / "mcp-audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    engine = Engine(policy, transfer_dir=tmp_path / "state", browser_worker_cmd=fake_worker)
    router = DeviceRouter(engine, None)
    server = create_computer_server(None, audit=audit, router=router, listener="remote")

    current_scopes: list[str] = [SCOPE_BROWSER_OBSERVE]
    monkeypatch.setattr(
        "fastmcp.server.dependencies.get_access_token",
        lambda: SimpleNamespace(
            client_id="oauth-client",
            scopes=list(current_scopes),
            claims={"grant": "grant_mcp_1"},
        ),
    )

    secret_text = "MCPTypedSecret_7731"
    secret_query = "tok_super_secret_9912"

    async def check():
        async with Client(server) as client:
            # With browser:observe only, observe tools + browser_tabs are listed; act tools are hidden.
            names_obs = {t.name for t in await client.list_tools()}
            assert {"browser_snapshot", "browser_tabs", "browser_take_screenshot"} <= names_obs
            assert not ({"browser_navigate", "browser_click", "browser_type", "browser_press_key", "browser_close"} & names_obs)

            # browser_tabs(list) works with browser:observe alone; browser_tabs(new) is denied without browser:act.
            listed = (await client.call_tool("browser_tabs", {"action": "list"})).structured_content
            assert "tabs" in listed
            with pytest.raises(ToolError, match="browser:act"):
                await client.call_tool("browser_tabs", {"action": "new", "url": "https://example.com"})

            # Screenshot returns real MCP ImageContent via capture_result.
            shot = await client.call_tool("browser_take_screenshot", {})
            assert any(getattr(b, "type", None) == "image" and b.mimeType == "image/png" for b in shot.content)

            # Now grant browser:act too and exercise navigate, type, press_key, close.
            current_scopes.append(SCOPE_BROWSER_ACT)
            names_full = {t.name for t in await client.list_tools()}
            assert BROWSER_TOOLS <= names_full
            nav = (
                await client.call_tool("browser_navigate", {"url": f"https://example.com/p?token={secret_query}"})
            ).structured_content
            assert nav["status"] == "done"
            typed = (
                await client.call_tool("browser_type", {"ref": "e1_1", "text": secret_text})
            ).structured_content
            assert typed == {"status": "done"}
            closed = (await client.call_tool("browser_close", {})).structured_content
            assert closed["status"] == "closed"

    try:
        anyio.run(check)
        raw_audit = audit_path.read_text(encoding="utf-8")
        assert secret_text not in raw_audit
        assert secret_query not in raw_audit
    finally:
        engine.shutdown()


def test_per_grant_isolation_and_max_instances_cap(tmp_path: Path, fake_worker):
    policy = _make_policy(tmp_path, max_instances=2)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    mgr = BrowserManager(policy.browser, tmp_path / "browser-state", worker_cmd=fake_worker)
    try:
        owner_a1 = browser_owner_key("remote", "clientA", "grant_1")
        owner_a2 = browser_owner_key("remote", "clientA", "grant_2")
        owner_b1 = browser_owner_key("remote", "clientB", "grant_3")

        tok1 = _bind_owner(audit, owner_a1)
        try:
            r1 = mgr.navigate("https://example.com")
        finally:
            unbind_call(tok1)

        tok2 = _bind_owner(audit, owner_a2)
        try:
            r2 = mgr.navigate("https://example.com")
        finally:
            unbind_call(tok2)

        assert r1["worker_pid"] != r2["worker_pid"]
        assert r1["home"] != r2["home"]
        assert mgr.active_count() == 2

        # Third distinct (principal, grant) hits max_instances=2 cap.
        tok3 = _bind_owner(audit, owner_b1)
        try:
            with pytest.raises(PolicyViolation, match="(?i)maximum"):
                mgr.navigate("https://example.com")
        finally:
            unbind_call(tok3)

        # Closing owner_a1 frees slot and cleans up its process tree + namespace.
        pid1, child1, home1 = r1["worker_pid"], r1["child_pid"], Path(r1["home"]).parent
        tok1 = _bind_owner(audit, owner_a1, "browser_close")
        try:
            closed = mgr.close()
        finally:
            unbind_call(tok1)
        assert closed["status"] == "closed"
        assert not _pid_alive(pid1)
        assert not _pid_alive(child1)
        assert not home1.exists()
        assert mgr.active_count() == 1
    finally:
        mgr.shutdown()
    assert not list((tmp_path / "browser-state").glob("ns-*"))


def test_idle_reaper_terminates_worker_and_deletes_namespace(tmp_path: Path, fake_worker):
    policy = _make_policy(tmp_path, idle_seconds=0.3)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    mgr = BrowserManager(policy.browser, tmp_path / "browser-state", worker_cmd=fake_worker, reaper_interval=0.1)
    try:
        owner = browser_owner_key("remote", "c1", "g1")
        tok = _bind_owner(audit, owner)
        try:
            r = mgr.navigate("https://example.com")
        finally:
            unbind_call(tok)
        pid, child, ns = r["worker_pid"], r["child_pid"], Path(r["home"]).parent
        assert _pid_alive(pid)
        assert ns.is_dir()

        # An instance stops counting as active before its processes and namespace are gone.
        deadline = time.monotonic() + 15.0
        while ns.exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert mgr.active_count() == 0
        assert not _pid_alive(pid)
        assert not _pid_alive(child)
        assert not ns.exists()
    finally:
        mgr.shutdown()


def test_action_timeout_kills_hung_worker_tree_and_deletes_namespace(tmp_path: Path, fake_worker):
    policy = _make_policy(tmp_path, timeout_seconds=1.0)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    mgr = BrowserManager(policy.browser, tmp_path / "browser-state", worker_cmd=fake_worker)
    try:
        owner = browser_owner_key("remote", "c1", "g1")
        tok = _bind_owner(audit, owner)
        try:
            r = mgr.navigate("https://example.com")
            pid, child, ns = r["worker_pid"], r["child_pid"], Path(r["home"]).parent
            with pytest.raises(BrowserError, match="timed out"):
                mgr.navigate("https://hang.example.com")
        finally:
            unbind_call(tok)

        assert mgr.active_count() == 0
        assert not _pid_alive(pid)
        assert not _pid_alive(child)
        assert not ns.exists()
    finally:
        mgr.shutdown()


def test_revoked_owner_cannot_start_replacement_worker(tmp_path: Path, fake_worker):
    """P1: permanent revocation fences the grant so no racing/later call can spawn a replacement worker."""
    policy = _make_policy(tmp_path)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(policy.browser, state_dir, worker_cmd=fake_worker)
    try:
        # 1. Pre-revoked owner cannot spawn at all.
        pre_revoked = browser_owner_key("remote", "c1", "grant_pre")
        mgr.revoke_owner(pre_revoked)
        tok = _bind_owner(audit, pre_revoked)
        try:
            with pytest.raises(PolicyViolation, match="revoked"):
                mgr.navigate("https://example.com")
        finally:
            unbind_call(tok)
        assert mgr.active_count() == 0
        assert not list(state_dir.glob("ns-*"))

        # 2. Active worker revoked -> terminated and fenced against replacement.
        active_owner = browser_owner_key("remote", "c1", "grant_active")
        tok = _bind_owner(audit, active_owner)
        try:
            r = mgr.navigate("https://example.com")
        finally:
            unbind_call(tok)
        pid, child, ns = r["worker_pid"], r["child_pid"], Path(r["home"]).parent
        assert mgr.revoke_owner(active_owner) is True
        assert not _pid_alive(pid)
        assert not _pid_alive(child)
        assert not ns.exists()

        tok = _bind_owner(audit, active_owner)
        try:
            with pytest.raises(PolicyViolation, match="revoked"):
                mgr.navigate("https://example.com")
        finally:
            unbind_call(tok)
        assert mgr.active_count() == 0
        assert not list(state_dir.glob("ns-*"))

        # 3. Voluntary browser_close() evicts without permanently fencing a still-valid grant.
        valid_owner = browser_owner_key("remote", "c1", "grant_valid")
        tok = _bind_owner(audit, valid_owner)
        try:
            r1 = mgr.navigate("https://example.com")
            assert mgr.close()["status"] == "closed"
            r2 = mgr.navigate("https://example.com")
            assert r2["worker_pid"] != r1["worker_pid"]
        finally:
            unbind_call(tok)
    finally:
        mgr.shutdown()


def test_concurrent_revoke_during_worker_spawn_prevents_replacement(tmp_path: Path):
    """P1: an already-authorized call racing with revocation during worker init cannot leave a live worker."""
    pid_file = tmp_path / "spawning_pids.json"
    slow_init_script = tmp_path / "slow_init_worker.py"
    slow_init_script.write_text(
        f"""\
import json, os, subprocess, sys, time
from pathlib import Path

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("op") == "init":
        Path({str(pid_file)!r}).write_text(json.dumps({{"pid": os.getpid(), "child": child.pid}}), encoding="utf-8")
        time.sleep(2.0)
        reply = {{"ok": True, "result": {{"status": "ready"}}}}
    else:
        reply = {{"ok": True, "result": {{"status": "done", "scheme": "https", "host": "example.com"}}}}
    sys.stdout.write(json.dumps(reply) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    policy = _make_policy(tmp_path)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(policy.browser, state_dir, worker_cmd=(sys.executable, str(slow_init_script)))
    owner = browser_owner_key("remote", "racing-client", "grant_race")
    outcomes: list[BaseException | dict[str, Any]] = []

    def in_flight_call() -> None:
        tok = _bind_owner(audit, owner)
        try:
            outcomes.append(mgr.navigate("https://example.com"))
        except BaseException as exc:  # noqa: BLE001
            outcomes.append(exc)
        finally:
            unbind_call(tok)

    try:
        t1 = threading.Thread(target=in_flight_call)
        t2 = threading.Thread(target=in_flight_call)
        t1.start()
        # Wait until the worker process is actively inside init RPC before firing concurrent revoke + second call.
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert pid_file.exists(), "slow worker did not reach init in time"
        pids = json.loads(pid_file.read_text(encoding="utf-8"))
        t2.start()
        time.sleep(0.05)

        mgr.revoke_owner(owner)
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        assert len(outcomes) == 2
        assert all(isinstance(o, PolicyViolation) and "revoked" in str(o).lower() for o in outcomes), outcomes
        assert mgr.active_count() == 0
        assert not _pid_alive(pids["pid"])
        assert not _pid_alive(pids["child"])
        assert not list(state_dir.glob("ns-*"))
    finally:
        mgr.shutdown()


def test_revocation_fence_retention_capacity_exhaustion_and_pruning(tmp_path: Path, fake_worker):
    """P2: retention strictly exceeds max configurable lifetimes + dispatch headroom, capacity exhaustion fails closed without premature eviction, and aged entries + obsolete generation records prune safely."""
    assert browser_mod._MIN_REVOKED_RETENTION_SECONDS > 86_400.0 + 300.0 + browser_mod._STARTUP_TIMEOUT_SECONDS

    now = [100.0]
    policy = _make_policy(tmp_path)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(
        policy.browser,
        state_dir,
        worker_cmd=fake_worker,
        max_revoked_fence=3,
        min_revoked_retention=60.0,
        clock=lambda: now[0],
    )
    try:
        # Start an active worker for a valid grant.
        active = browser_owner_key("remote", "c_active", "grant_active")
        tok = _bind_owner(audit, active)
        try:
            res = mgr.navigate("https://example.com")
        finally:
            unbind_call(tok)
        pid, child, ns = res["worker_pid"], res["child_pid"], Path(res["home"]).parent
        assert _pid_alive(pid)

        # Fill fence to capacity (3) within the retention window.
        r1 = browser_owner_key("remote", "c", "g1")
        r2 = browser_owner_key("remote", "c", "g2")
        r3 = browser_owner_key("remote", "c", "g3")
        r4 = browser_owner_key("remote", "c", "g4")
        mgr.revoke_owner(r1)
        mgr.revoke_owner(r2)
        mgr.revoke_owner(r3)
        assert mgr.active_count() == 1
        assert {r1, r2, r3} <= set(mgr._revoked_owners)

        # 4th revocation while all 3 entries are < 60s old exhausts capacity -> fail closed, ZERO premature eviction!
        now[0] = 110.0
        mgr.revoke_owner(r4)
        assert {r1, r2, r3} <= set(mgr._revoked_owners)
        assert len(mgr._revoked_owners) == 3
        assert mgr.active_count() == 0
        assert not _pid_alive(pid)
        assert not _pid_alive(child)
        assert not ns.exists()

        # Flooding 25 more revocations while saturated must NOT evict r1..r3 or grow _owner_gen unboundedly.
        for i in range(25):
            mgr.revoke_owner(browser_owner_key("remote", f"flood{i}", f"g_flood_{i}"))
        assert {r1, r2, r3} <= set(mgr._revoked_owners)
        assert len(mgr._revoked_owners) == 3
        assert len(mgr._owner_gen) == 0

        # Brand-new unrevoked owner is refused fail-closed while saturated.
        fresh = browser_owner_key("remote", "c_fresh", "grant_fresh")
        tok_f = _bind_owner(audit, fresh)
        try:
            with pytest.raises(PolicyViolation, match="capacity exhausted"):
                mgr.navigate("https://example.com")
        finally:
            unbind_call(tok_f)

        # Even at t=165 (r1..r3 aged past 100+60=160, but saturation lasts until 110+60=170), still fail-closed!
        now[0] = 165.0
        tok_f = _bind_owner(audit, fresh)
        try:
            with pytest.raises(PolicyViolation, match="capacity exhausted"):
                mgr.navigate("https://example.com")
        finally:
            unbind_call(tok_f)

        # Once past saturation window (t=171 >= 170), aged entries and obsolete _owner_gen prune cleanly and new calls succeed.
        now[0] = 171.0
        tok_f = _bind_owner(audit, fresh)
        try:
            ok = mgr.navigate("https://example.com")
            assert ok["status"] == "done"
        finally:
            unbind_call(tok_f)
        assert not mgr._revoked_owners
        assert not mgr._owner_gen

        # Configurable agent call timeout preserves existing valid values (default, 660, 86400) while rejecting >86400 or non-finite values.
        from contextbridge.computer.server import AgentListenerConfig

        base_cfg = {"host": "127.0.0.1", "port": 9443, "registry": str(tmp_path / "devices.yaml")}
        assert AgentListenerConfig(dict(base_cfg), tmp_path, tmp_path / "gateway.yaml").call_timeout_seconds == 660.0
        assert AgentListenerConfig({**base_cfg, "call_timeout_seconds": 660}, tmp_path, tmp_path / "gateway.yaml").call_timeout_seconds == 660.0
        assert AgentListenerConfig({**base_cfg, "call_timeout_seconds": 86400}, tmp_path, tmp_path / "gateway.yaml").call_timeout_seconds == 86400.0
        for bad_timeout in (0, -5, 86401, float("nan"), float("inf")):
            with pytest.raises(SystemExit, match="86400"):
                AgentListenerConfig({**base_cfg, "call_timeout_seconds": bad_timeout}, tmp_path, tmp_path / "gateway.yaml")
    finally:
        mgr.shutdown()


def test_disconnect_during_worker_spawn_cancels_and_cleans_up(tmp_path: Path):
    """Gateway disconnect racing with worker startup cancels the spawn cleanly with zero leftover processes."""
    pid_file = tmp_path / "dc_pids.json"
    slow_script = tmp_path / "slow_dc_worker.py"
    slow_script.write_text(
        f"""\
import json, os, subprocess, sys, time
from pathlib import Path

child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(300)"])
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("op") == "init":
        Path({str(pid_file)!r}).write_text(json.dumps({{"pid": os.getpid(), "child": child.pid}}), encoding="utf-8")
        time.sleep(2.0)
        reply = {{"ok": True, "result": {{"status": "ready"}}}}
    else:
        reply = {{"ok": True, "result": {{"status": "done"}}}}
    sys.stdout.write(json.dumps(reply) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    policy = _make_policy(tmp_path)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(policy.browser, state_dir, worker_cmd=(sys.executable, str(slow_script)))
    owner = browser_owner_key("remote", "dc-client", "grant_dc_race")
    result: list[BaseException | dict[str, Any]] = []

    def start_call() -> None:
        tok = _bind_owner(audit, owner)
        try:
            result.append(mgr.navigate("https://example.com"))
        except BaseException as exc:  # noqa: BLE001
            result.append(exc)
        finally:
            unbind_call(tok)

    try:
        t = threading.Thread(target=start_call)
        t.start()
        deadline = time.monotonic() + 5.0
        while not pid_file.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert pid_file.exists()
        pids = json.loads(pid_file.read_text(encoding="utf-8"))
        mgr.on_gateway_disconnected()
        t.join(timeout=5.0)
        assert len(result) == 1
        assert isinstance(result[0], BrowserError) and "disconnected" in str(result[0]).lower()
        assert mgr.active_count() == 0
        assert not _pid_alive(pids["pid"])
        assert not _pid_alive(pids["child"])
        assert not list(state_dir.glob("ns-*"))
    finally:
        mgr.shutdown()


# ------------------------------------------------------------------ remote gateway + revocation


@asynccontextmanager
async def _remote_env(tmp_path: Path, fake_worker: tuple[str, ...]):
    """Spin up a real AgentHub, enrolled remote Agent with fake browser worker, and OAuthStore."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    registry = DeviceRegistry(tmp_path / "state" / "devices.json")
    gw_audit = ComputerAuditLog(tmp_path / "gateway-audit.jsonl", echo=False)
    hub = AgentHub(registry, gw_audit, heartbeat_seconds=15.0, call_timeout_seconds=15.0)
    port = await hub.start("127.0.0.1", 0, None)
    url = f"ws://127.0.0.1:{port}"

    agent_cfg_path = tmp_path / "agent.yaml"
    agent_cfg = {
        "name": "worker-box",
        "gateway": {"url": url},
        "identity": str(tmp_path / "agent-state" / "identity.json"),
        "audit_log": str(tmp_path / "agent-audit.jsonl"),
        "scopes": list(ALL_SCOPES),
        "filesystem": {"roots": [str(workspace)]},
        "browser": {
            "enabled": True,
            "allowed_sites": ["example.com"],
            "screenshots": False,
        },
    }
    agent_cfg_path.write_text(yaml.safe_dump(agent_cfg), encoding="utf-8")
    loaded = load_agent_config(agent_cfg_path)
    code, _ = registry.create_enrollment("worker-box", list(ALL_SCOPES))
    identity = await enroll(loaded, code)
    agent = Agent(loaded, identity, audit=ComputerAuditLog(loaded.audit_path, route="agent", echo=False))
    # Swap agent's engine to use the fast fake worker script.
    agent.engine.shutdown()
    agent.engine = Engine(
        loaded.policy,
        transfer_dir=tmp_path / "agent-transfer",
        browser_worker_cmd=fake_worker,
    )
    agent_task = asyncio.create_task(agent.run())
    await asyncio.wait_for(agent.connected.wait(), 5)
    await _wait_for(lambda: hub.connection("worker-box") is not None)

    router = DeviceRouter(None, hub)
    store = OAuthStore(tmp_path / "state" / "oauth.json")

    def on_revoked(triples: list[tuple[str, str, int]]) -> None:
        for cid, gid, rev in triples:
            router.revoke_owner(browser_owner_key("remote", cid, gid, rev))

    store.add_revoke_listener(on_revoked)
    hub.watch_oauth_store(store, on_revoked)

    try:
        yield SimpleNamespace(hub=hub, router=router, store=store, agent=agent, gw_audit=gw_audit)
    finally:
        agent.stop()
        try:
            await asyncio.wait_for(agent_task, 5)
        except Exception:
            agent_task.cancel()
        agent.engine.shutdown()
        await hub.close()


def test_remote_older_agent_without_browser_revoke_fails_closed(tmp_path: Path, fake_worker):
    async def run():
        async with _remote_env(tmp_path, fake_worker) as env:
            # Strip FEATURE_BROWSER_REVOKE from connected peer to simulate older agent.
            conn = env.hub.connection("worker-box")
            assert conn is not None
            conn.features = conn.features - {FEATURE_BROWSER_REVOKE}
            tok = _bind_owner(env.gw_audit, browser_owner_key("remote", "c1", "g1"))
            try:
                with pytest.raises(Exception, match="grant-revocation"):
                    await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok)

    asyncio.run(run())


def test_remote_in_process_oauth_revocation_tears_down_worker_and_namespace(tmp_path: Path, fake_worker):
    async def run():
        async with _remote_env(tmp_path, fake_worker) as env:
            # Create a real OAuth grant in the store.
            env.store.save_client({"client_id": "cli_1", "client_name": "Agent", "redirect_uris": []})
            env.store.save_code("code1", {"client_id": "cli_1", "expires_at": time.time() + 60})
            grant_id, _, _ = env.store.create_grant(
                client_id="cli_1",
                scopes=[SCOPE_BROWSER_OBSERVE, SCOPE_BROWSER_ACT],
                devices=["worker-box"],
                resource=None,
                code="code1",
                access_seconds=3600,
                refresh_seconds=86400,
            )
            owner = browser_owner_key("remote", "cli_1", grant_id)
            tok = _bind_owner(env.gw_audit, owner)
            try:
                res = await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok)
            pid, child, ns = res["worker_pid"], res["child_pid"], Path(res["home"]).parent
            assert _pid_alive(pid)
            assert ns.is_dir()

            # Revoke grant -> listener pushes revoke_owner over WebSocket -> remote worker dies + namespace deleted!
            env.store.revoke_grant(grant_id, by="test")
            await _wait_for(lambda: not _pid_alive(pid) and not ns.exists(), timeout=5.0)
            assert not _pid_alive(child)
            assert env.agent.engine.browser.active_count() == 0

            # Even a late/already-authorized call arriving for the revoked grant is refused by the agent fence!
            tok_late = _bind_owner(env.gw_audit, owner)
            try:
                with pytest.raises(Exception, match="revoked"):
                    await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok_late)
            assert env.agent.engine.browser.active_count() == 0

            # Scope narrowing via set_device_scopes bumps grant revision and permanently fences superseded rev=0!
            # Also verify compatibility with legacy grants on disk that lack a "revision" field.
            env.store.save_code("code2", {"client_id": "cli_1", "expires_at": time.time() + 60})
            grant2, access2, _ = env.store.create_grant(
                client_id="cli_1",
                scopes=[SCOPE_BROWSER_OBSERVE, SCOPE_BROWSER_ACT],
                devices=["worker-box"],
                resource=None,
                code="code2",
                access_seconds=3600,
                refresh_seconds=86400,
            )
            with env.store.update() as st:
                st["grants"][grant2].pop("revision", None)  # simulate pre-existing legacy grant
            assert env.store.grant_revision(env.store.state["grants"][grant2]) == 0
            assert browser_owner_key("remote", "cli_1", grant2, 0) == browser_owner_key("remote", "cli_1", grant2)

            owner2_r0 = browser_owner_key("remote", "cli_1", grant2, 0)
            tok2 = _bind_owner(env.gw_audit, owner2_r0)
            try:
                res2 = await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok2)
            pid2, ns2 = res2["worker_pid"], Path(res2["home"]).parent
            assert _pid_alive(pid2)

            # Narrow away browser:act while keeping browser:observe -> revision bumps 0 -> 1 and r0 is permanently fenced!
            env.store.set_device_scopes(
                grant2, {"worker-box": [SCOPE_BROWSER_OBSERVE]}, changes=["removed browser:act"]
            )
            assert env.store.grant_revision(env.store.state["grants"][grant2]) == 1
            await _wait_for(lambda: not _pid_alive(pid2) and not ns2.exists(), timeout=5.0)

            # A late, previously-authorized call carrying superseded rev=0 CANNOT execute after narrowing!
            tok2_stale = _bind_owner(env.gw_audit, owner2_r0)
            try:
                with pytest.raises(Exception, match="revoked"):
                    await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok2_stale)
            assert env.agent.engine.browser.active_count() == 0

            # Newly authorized call on rev=1 for the still-permitted browser:observe scope succeeds cleanly!
            owner2_r1 = browser_owner_key("remote", "cli_1", grant2, 1)
            assert owner2_r1 != owner2_r0
            tok2_r1 = _bind_owner(env.gw_audit, owner2_r1, "browser_snapshot")
            try:
                snap = await env.router.call("worker-box", "browser_snapshot", {})
                assert snap["tab_id"] == "tab_1"
            finally:
                unbind_call(tok2_r1)
            assert env.agent.engine.browser.active_count() == 1

            # Verify OAuth provider exposes the live updated grant_rev=1 in AccessToken.claims.
            from contextbridge.oauth.provider import ContextBridgeOAuthProvider

            provider = ContextBridgeOAuthProvider(
                RemoteSettings(
                    public_url="https://gw.example.com",
                    allow_scopes=(SCOPE_BROWSER_OBSERVE, SCOPE_BROWSER_ACT),
                    allow_devices=("worker-box",),
                    allowed_redirect_hosts=("example.com",),
                    access_seconds=3600,
                    refresh_seconds=86400,
                ),
                env.store,
                env.gw_audit,
                offered_devices=lambda: ["worker-box"],
            )
            loaded_tok = await provider.load_access_token(access2)
            assert loaded_tok is not None
            assert loaded_tok.claims["grant"] == grant2
            assert loaded_tok.claims["grant_rev"] == 1

    asyncio.run(run())


def test_remote_out_of_process_cli_revocation_tears_down_worker_and_namespace(tmp_path: Path, fake_worker):
    async def run():
        async with _remote_env(tmp_path, fake_worker) as env:
            env.store.save_client({"client_id": "cli_ext", "client_name": "CLI Test", "redirect_uris": []})
            env.store.save_code("code_cli", {"client_id": "cli_ext", "expires_at": time.time() + 60})
            grant_id, _, _ = env.store.create_grant(
                client_id="cli_ext",
                scopes=[SCOPE_BROWSER_OBSERVE, SCOPE_BROWSER_ACT],
                devices=["worker-box"],
                resource=None,
                code="code_cli",
                access_seconds=3600,
                refresh_seconds=86400,
            )
            # Let monitor observe active grant before external CLI revokes it.
            await asyncio.sleep(0.7)
            owner = browser_owner_key("remote", "cli_ext", grant_id)
            tok = _bind_owner(env.gw_audit, owner)
            try:
                res = await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok)
            pid, child, ns = res["worker_pid"], res["child_pid"], Path(res["home"]).parent
            assert _pid_alive(pid)
            assert ns.is_dir()

            # Simulate out-of-process contextbridge-admin CLI revoking directly on the state file!
            external_store = OAuthStore(env.store.path)
            external_store.revoke_grant(grant_id, by="cli")

            await _wait_for(lambda: not _pid_alive(pid) and not ns.exists(), timeout=5.0)
            assert not _pid_alive(child)
            assert env.agent.engine.browser.active_count() == 0

    asyncio.run(run())


def test_remote_gateway_disconnect_tears_down_browser_worker(tmp_path: Path, fake_worker):
    async def run():
        async with _remote_env(tmp_path, fake_worker) as env:
            owner = browser_owner_key("remote", "cli_dc", "grant_dc")
            tok = _bind_owner(env.gw_audit, owner)
            try:
                res = await env.router.call("worker-box", "browser_navigate", {"url": "https://example.com"})
            finally:
                unbind_call(tok)
            pid, child, ns = res["worker_pid"], res["child_pid"], Path(res["home"]).parent
            assert _pid_alive(pid)
            assert ns.is_dir()

            # Close gateway hub -> agent disconnects -> on_gateway_disconnected tears down worker!
            await env.hub.close()
            await _wait_for(lambda: not _pid_alive(pid) and not ns.exists(), timeout=5.0)
            assert not _pid_alive(child)

    asyncio.run(run())


def test_cli_revocation_closes_a_local_browser_without_a_device_hub(tmp_path: Path, fake_worker):
    policy = _make_policy(tmp_path)
    engine = Engine(policy, transfer_dir=tmp_path / "state", browser_worker_cmd=fake_worker)
    engine.browser.shutdown()
    engine.browser = BrowserManager(policy.browser, tmp_path / "local", worker_cmd=fake_worker, reaper_interval=0.1)
    audit = ComputerAuditLog(tmp_path / "audit.jsonl", echo=False)
    store = OAuthStore(tmp_path / "oauth.json")
    try:
        store.save_client({"client_id": "c", "client_name": "Local", "redirect_uris": []})
        store.save_code("code", {"client_id": "c", "expires_at": time.time() + 60})
        grant_id, _, _ = store.create_grant(
            client_id="c", scopes=[SCOPE_BROWSER_ACT], devices=["local"], resource=None, code="code",
            access_seconds=3600, refresh_seconds=86400,
        )
        create_remote_server(
            DeviceRouter(engine, None),
            audit=audit,
            settings=RemoteSettings(
                public_url="https://gw.example.com", allow_scopes=(SCOPE_BROWSER_ACT,), allow_devices=("local",),
                allowed_redirect_hosts=("example.com",), access_seconds=3600, refresh_seconds=86400,
            ),
            store=store,
        )
        owner = browser_owner_key("remote", "c", grant_id)
        ns = Path(engine.browser.navigate("https://example.com", owner=owner)["home"]).parent
        OAuthStore(store.path).revoke_grant(grant_id, by="cli")
        deadline = time.monotonic() + 15
        while ns.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not ns.exists()
        with pytest.raises(PolicyViolation, match="revoked"):
            engine.browser.navigate("https://example.com", owner=owner)
    finally:
        engine.shutdown()


def test_grant_watcher_retries_after_a_failed_read(tmp_path: Path, monkeypatch):
    store = OAuthStore(tmp_path / "oauth.json")
    ended: list[Any] = []
    watcher = GrantWatcher(store, ended.extend)
    watcher._active = {("c", "g", 0)}
    store.save_client({"client_id": "c", "client_name": "x", "redirect_uris": []})
    with monkeypatch.context() as broken:
        broken.setattr(store, "active_grant_owners", lambda: (_ for _ in ()).throw(OSError("busy")))
        with pytest.raises(OSError):
            watcher.poll()
    watcher.poll()
    assert ended == [("c", "g", 0)]


# ------------------------------------------------------------------ live Playwright + Chromium integration tests


SYNTHETIC_INDEX_HTML = """\
<!DOCTYPE html>
<html>
<head><title>Synthetic Test App</title></head>
<body>
  <h1 id="heading">Synthetic Home</h1>
  <p id="webdriver-status"></p>
  <p id="sw-status">sw-pending</p>
  <p id="cookie-val"></p>
  <p id="ls-val"></p>
  <p id="click-count">clicks:0</p>
  <p id="enter-status">enter:no</p>
  <form onsubmit="event.preventDefault(); document.getElementById('enter-status').textContent='enter:yes';">
    <label for="note">Note</label>
    <input id="note" type="text" aria-label="Note" />
    <label for="secret">Password</label>
    <input id="secret" type="password" aria-label="Password" />
    <button id="count-btn" type="button" onclick="window.__c=(window.__c||0)+1; document.getElementById('click-count').textContent='clicks:'+window.__c;">Increment</button>
    <button id="cookie-btn" type="button" onclick="document.cookie='session=ownerA; path=/'; localStorage.setItem('who','ownerA'); document.getElementById('cookie-val').textContent='cookie:'+document.cookie; document.getElementById('ls-val').textContent='ls:'+localStorage.getItem('who');">Set Session</button>
    <button id="submit-btn" type="submit">Submit</button>
  </form>
  <a id="dl-link" href="/download" download="secret.txt">Download File</a>
  <a id="p2-link" href="/page2">Go Page 2</a>
  <script>
    document.getElementById('webdriver-status').textContent = 'webdriver:' + String(navigator.webdriver);
    document.getElementById('cookie-val').textContent = 'cookie:' + document.cookie;
    document.getElementById('ls-val').textContent = 'ls:' + (localStorage.getItem('who') || '');
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js')
        .then(() => navigator.serviceWorker.getRegistrations())
        .then((regs) => { document.getElementById('sw-status').textContent = 'sw-regs:' + regs.length; })
        .catch(() => { document.getElementById('sw-status').textContent = 'sw-regs:0'; });
    } else {
      document.getElementById('sw-status').textContent = 'sw-regs:0';
    }
  </script>
</body>
</html>
"""

SYNTHETIC_PAGE2_HTML = """\
<!DOCTYPE html>
<html>
<head><title>Synthetic Page 2</title></head>
<body><h1>Page Two</h1></body>
</html>
"""


class _SyntheticHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        if self.path == "/":
            body = SYNTHETIC_INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/page2":
            body = SYNTHETIC_PAGE2_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/download":
            body = b"downloaded-content"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", 'attachment; filename="secret.txt"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/sw.js":
            body = b"self.addEventListener('fetch', () => {});"
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/slow":
            time.sleep(8)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"late")
        elif self.path == "/redirect-blocked":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture
def synthetic_site():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SyntheticHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


def _find_ref(node: dict[str, Any] | None, *, name: str | None = None, role: str | None = None) -> str | None:
    if not isinstance(node, dict):
        return None
    n_name = (node.get("name") or "").strip()
    n_role = (node.get("role") or "").strip()
    if node.get("ref") and (name is None or name in n_name) and (role is None or n_role == role):
        return node["ref"]
    for child in node.get("children") or ():
        found = _find_ref(child, name=name, role=role)
        if found:
            return found
    return None


def _tree_text(node: dict[str, Any] | None) -> str:
    return json.dumps(node or {})


def _playwright_ready() -> bool:
    if not dispatch_mod.browser_available():
        return False
    try:
        from playwright.sync_api import sync_playwright

        env_path = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        if not env_path and Path("/opt/ms-playwright").is_dir():
            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = "/opt/ms-playwright"
        pw = sync_playwright().start()
        try:
            return Path(pw.chromium.executable_path).is_file()
        finally:
            pw.stop()
    except Exception:
        return False


def _descendant_pids(root_pid: int) -> list[int]:
    try:
        return [c.pid for c in psutil.Process(root_pid).children(recursive=True)]
    except psutil.Error:
        return []


@pytest.mark.browser
@pytest.mark.skipif(not _playwright_ready(), reason="Playwright + Chromium not installed")
def test_live_playwright_full_8_tool_flow_and_security_controls(tmp_path: Path, synthetic_site: str):
    policy = _make_policy(
        tmp_path,
        allowed_sites=["127.0.0.1"],
        allow_http=True,
        screenshots=True,
        timeout_seconds=15,
        allow_loopback_for_testing=True,
    )
    audit_path = tmp_path / "live-audit.jsonl"
    audit = ComputerAuditLog(audit_path, echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(policy.browser, state_dir)
    owner = browser_owner_key("remote", "live-client", "grant_live_1")
    tok = _bind_owner(audit, owner)
    try:
        nav = mgr.navigate(f"{synthetic_site}/")
        assert nav == {
            "status": "done", "tab_id": "tab_1", "scheme": "http", "host": "127.0.0.1",
            "title": "Synthetic Test App", "http_status": 200,
        }

        # Verify worker tree has NO --no-sandbox flag on any Chromium process.
        inst = mgr._instances[owner]
        worker_pid = inst.tree.pid
        assert worker_pid is not None
        desc_pids = [worker_pid, *_descendant_pids(worker_pid)]
        for pid in desc_pids:
            try:
                cmdline = psutil.Process(pid).cmdline()
            except psutil.Error:
                continue
            assert "--no-sandbox" not in cmdline

        # Snapshot: check untrusted_content, webdriver transparency, service worker blocked.
        snap = mgr.snapshot()
        assert snap["untrusted_content"] is True
        assert snap["title"] == "Synthetic Test App"
        snap_blob = _tree_text(snap["tree"])
        assert "webdriver:true" in snap_blob
        assert "sw-regs:0" in snap_blob

        note_ref = _find_ref(snap["tree"], name="Note")
        pw_ref = _find_ref(snap["tree"], name="Password")
        inc_ref = _find_ref(snap["tree"], name="Increment", role="button")
        dl_ref = _find_ref(snap["tree"], name="Download File", role="link")
        assert note_ref and pw_ref and inc_ref and dl_ref

        # Type into text input: value must NOT be echoed and must NOT appear in subsequent snapshot!
        secret_note = "SensitiveDraftText_88421"
        typed = mgr.type_text(note_ref, secret_note, clear=True)
        assert typed == {"status": "done"}
        assert secret_note not in json.dumps(typed)

        snap_after_type = mgr.snapshot()
        assert secret_note not in _tree_text(snap_after_type["tree"])

        # Press allowed key Enter -> submits form!
        pressed = mgr.press_key("Enter")
        assert pressed == {"status": "done"}
        snap_after_enter = mgr.snapshot()
        assert "enter:yes" in _tree_text(snap_after_enter["tree"])

        # Excluded keys refused!
        with pytest.raises(PolicyViolation):
            mgr.press_key("Control+c")
        with pytest.raises(PolicyViolation):
            mgr.press_key("F12")

        # Password field refused for both type and press_key!
        pw_ref2 = _find_ref(snap_after_enter["tree"], name="Password")
        assert pw_ref2
        with pytest.raises(PolicyViolation, match="password"):
            mgr.type_text(pw_ref2, "hunter2")
        mgr.click(pw_ref2)
        with pytest.raises(PolicyViolation, match="password"):
            mgr.press_key("Enter")

        # Click Increment button via ref.
        inc_ref2 = _find_ref(snap_after_enter["tree"], name="Increment", role="button")
        assert inc_ref2
        assert mgr.click(inc_ref2) == {"status": "done"}
        snap_after_click = mgr.snapshot()
        assert "clicks:1" in _tree_text(snap_after_click["tree"])

        # Clicking download link writes NO secret.txt anywhere in state_dir (accept_downloads=False).
        dl_ref2 = _find_ref(snap_after_click["tree"], name="Download File", role="link")
        assert dl_ref2
        with pytest.raises((BrowserError, PolicyViolation)):
            # Playwright fails or ignores download when accept_downloads=False; either way no file is saved.
            mgr.click(dl_ref2)
            raise BrowserError("noop")
        assert not list(state_dir.rglob("secret.txt"))

        # Tabs: list, new, select, close.
        listed = mgr.tabs("list")
        assert len(listed["tabs"]) == 1
        t1 = listed["tabs"][0]["tab_id"]
        created = mgr.tabs("new", url=f"{synthetic_site}/page2")
        t2 = created["tab_id"]
        assert t2 != t1
        assert len(mgr.tabs("list")["tabs"]) == 2
        snap_p2 = mgr.snapshot()
        assert snap_p2["title"] == "Synthetic Page 2"
        # Stale ref from tab 1 / old epoch must fail!
        with pytest.raises(PolicyViolation, match="stale|invalid"):
            mgr.click(inc_ref2)
        assert mgr.tabs("select", tab_id=t1)["tab_id"] == t1
        assert mgr.tabs("close", tab_id=t2)["tab_id"] == t2
        assert len(mgr.tabs("list")["tabs"]) == 1

        # Screenshot returns valid PNG bytes!
        shot = mgr.take_screenshot(full_page=False)
        raw_png = base64.b64decode(shot["image"]["data"])
        assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")
        assert shot["bytes"] == len(raw_png)

        # Server-side redirect to cloud metadata IP is refused.
        with pytest.raises((BrowserError, PolicyViolation)):
            mgr.navigate(f"{synthetic_site}/redirect-blocked")

        # Close terminates entire process tree and removes namespace!
        ns_path = inst.namespace
        tracked_pids = [worker_pid, *_descendant_pids(worker_pid)]
        assert mgr.close()["status"] == "closed"
        assert mgr.active_count() == 0
        for pid in tracked_pids:
            assert not _pid_alive(pid), f"orphaned browser PID {pid} survived browser_close"
        assert not ns_path.exists()
        assert not list(state_dir.glob("ns-*"))
    finally:
        unbind_call(tok)
        mgr.shutdown()


@pytest.mark.browser
@pytest.mark.skipif(not _playwright_ready(), reason="Playwright + Chromium not installed")
def test_live_redirects_and_websockets_never_reach_a_site_that_is_not_allowed(tmp_path: Path, echo_site):
    blocked = f"127.0.0.1:{echo_site.server_address[1]}"
    states = "['geolocation','notifications','camera','microphone','clipboard-read','local-fonts']"
    pages = {
        "/": "<h1>Home</h1><a href='/redirect'>Go</a>",
        "/image": "<h1>Image</h1><img src='/redirect'>",
        "/socket": f"<h1 id=o>waiting</h1><script>const w = new WebSocket('ws://{blocked}/ws');"
        "w.onerror = () => { o.textContent = 'socket failed'; };</script>",
        "/permissions": f"<h1 id=o>x</h1><script>Promise.all({states}.map(name => navigator.permissions.query({{name}})))"
        ".then(all => { o.textContent = all.map(s => s.state).join(' '); });</script>",
        "/deep": "<div>" * 60 + "<p>Deep text</p>" + "</div>" * 60,
        "/long": "<p>line</p>" * 3000,
    }

    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def do_GET(self):
            body = pages.get(self.path, "").encode()
            self.send_response(302 if self.path == "/redirect" else 200)
            if self.path == "/redirect":
                self.send_header("Location", f"http://{blocked}/secret")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    site = f"localhost:{srv.server_address[1]}"
    policy = _make_policy(tmp_path, allowed_sites=[site], allow_http=True, timeout_seconds=15, allow_loopback_for_testing=True)
    mgr = BrowserManager(policy.browser, tmp_path / "browser-state")
    call = functools.partial

    def snapshot_until(text: str) -> dict[str, Any]:
        deadline = time.monotonic() + 10
        while text not in _tree_text((snap := mgr.snapshot(owner="o"))["tree"]):
            assert time.monotonic() < deadline, snap
            time.sleep(0.1)
        return snap

    try:
        # A redirect by navigation, by a new tab and by a click: the page it led to can never be read.
        for go in (call(mgr.navigate, f"http://{site}/redirect"), call(mgr.tabs, "new", url=f"http://{site}/redirect")):
            with pytest.raises(PolicyViolation, match="allowed_sites"):
                go(owner="o")
            assert mgr.snapshot(owner="o")["scheme"] == "about"
        mgr.navigate(f"http://{site}/", owner="o")
        link = _find_ref(mgr.snapshot(owner="o")["tree"], name="Go", role="link")
        assert link
        mgr.click(link, owner="o")
        with pytest.raises(PolicyViolation, match="allowed_sites"):
            for _ in range(50):
                mgr.snapshot(owner="o")
                time.sleep(0.1)

        mgr.navigate(f"http://{site}/image", owner="o")
        mgr.navigate(f"http://{site}/socket", owner="o")
        snapshot_until("socket failed")
        assert echo_site.seen == []  # no request of any kind arrived

        mgr.navigate(f"http://{site}/permissions", owner="o")
        snapshot_until(" ".join(["denied"] * 6))

        mgr.navigate(f"http://{site}/deep", owner="o")
        assert snapshot_until("Deep text")["truncated"] is False
        mgr.navigate(f"http://{site}/long", owner="o")
        assert mgr.snapshot(owner="o")["truncated"] is True

        assert len(mgr.tabs("list", owner="o")["tabs"]) == 2
        mgr.tabs("close", owner="o")  # the active tab
        assert len(mgr.tabs("list", owner="o")["tabs"]) == 1
    finally:
        mgr.shutdown()
        srv.shutdown()
        srv.server_close()


@pytest.mark.browser
@pytest.mark.skipif(not _playwright_ready(), reason="Playwright + Chromium not installed")
def test_live_playwright_two_principal_cookie_and_tab_isolation(tmp_path: Path, synthetic_site: str):
    policy = _make_policy(
        tmp_path,
        allowed_sites=["127.0.0.1"],
        allow_http=True,
        max_instances=2,
        timeout_seconds=15,
        allow_loopback_for_testing=True,
    )
    audit = ComputerAuditLog(tmp_path / "iso-audit.jsonl", echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(policy.browser, state_dir)
    owner_a = browser_owner_key("remote", "alice", "grant_a")
    owner_b = browser_owner_key("remote", "bob", "grant_b")
    try:
        # Alice navigates, sets cookie + localStorage, opens a second tab.
        tok_a = _bind_owner(audit, owner_a)
        try:
            mgr.navigate(f"{synthetic_site}/")
            snap_a = mgr.snapshot()
            set_btn = _find_ref(snap_a["tree"], name="Set Session", role="button")
            assert set_btn
            mgr.click(set_btn)
            snap_a2 = mgr.snapshot()
            assert "session=ownerA" in _tree_text(snap_a2["tree"])
            assert "ls:ownerA" in _tree_text(snap_a2["tree"])
            mgr.tabs("new", url=f"{synthetic_site}/page2")
            assert len(mgr.tabs("list")["tabs"]) == 2
        finally:
            unbind_call(tok_a)

        # Bob navigates to the exact same origin -> must see ZERO cookies, ZERO localStorage, only 1 tab!
        tok_b = _bind_owner(audit, owner_b)
        try:
            mgr.navigate(f"{synthetic_site}/")
            snap_b = mgr.snapshot()
            blob_b = _tree_text(snap_b["tree"])
            assert "ownerA" not in blob_b
            assert len(mgr.tabs("list")["tabs"]) == 1
        finally:
            unbind_call(tok_b)

        # Revoking Alice kills ONLY Alice's Chromium tree & namespace; Bob keeps working.
        inst_a = mgr._instances[owner_a]
        pids_a = [inst_a.tree.pid, *_descendant_pids(inst_a.tree.pid)]
        ns_a = inst_a.namespace
        assert mgr.revoke_owner(owner_a) is True
        for pid in pids_a:
            assert not _pid_alive(pid)
        assert not ns_a.exists()

        tok_b = _bind_owner(audit, owner_b)
        try:
            assert mgr.snapshot()["title"] == "Synthetic Test App"
            inst_b = mgr._instances[owner_b]
            pids_b = [inst_b.tree.pid, *_descendant_pids(inst_b.tree.pid)]
            ns_b = inst_b.namespace
            assert mgr.close()["status"] == "closed"
        finally:
            unbind_call(tok_b)

        for pid in pids_b:
            assert not _pid_alive(pid)
        assert not ns_b.exists()
        assert not list(state_dir.glob("ns-*"))
    finally:
        mgr.shutdown()


@pytest.mark.browser
@pytest.mark.skipif(not _playwright_ready(), reason="Playwright + Chromium not installed")
def test_live_playwright_timeout_kills_worker_and_cleans_up(tmp_path: Path, synthetic_site: str):
    policy = _make_policy(
        tmp_path,
        allowed_sites=["127.0.0.1"],
        allow_http=True,
        timeout_seconds=2.0,
        allow_loopback_for_testing=True,
    )
    audit = ComputerAuditLog(tmp_path / "timeout-audit.jsonl", echo=False)
    state_dir = tmp_path / "browser-state"
    mgr = BrowserManager(policy.browser, state_dir)
    owner = browser_owner_key("remote", "slow-client", "grant_slow")
    tok = _bind_owner(audit, owner)
    try:
        mgr.navigate(f"{synthetic_site}/")
        inst = mgr._instances[owner]
        tracked_pids = [inst.tree.pid, *_descendant_pids(inst.tree.pid)]
        ns = inst.namespace
        with pytest.raises(BrowserError, match="timed out"):
            mgr.navigate(f"{synthetic_site}/slow")
    finally:
        unbind_call(tok)
        mgr.shutdown()

    for pid in tracked_pids:
        assert not _pid_alive(pid), f"orphaned PID {pid} after timeout + shutdown"
    assert not ns.exists()
    assert not list(state_dir.glob("ns-*"))
