"""Two agents on one machine: each keeps its own state, and the shipped desktop config offers only the desktop."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contextbridge.computer import capture, consent_windows, transfer
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.policy import PolicyError, PolicyViolation, load_policy
from contextbridge.computer.scopes import (
    SCOPE_DESKTOP_APP_CAPTURE,
    SCOPE_DESKTOP_CONSENT_REQUEST,
    SCOPE_DESKTOP_OBSERVE,
)
from contextbridge.remote import agent as A

REPO = Path(__file__).resolve().parents[1]
SHIPPED = REPO / "configs" / "agent.desktop.windows.yaml"


def write_config(folder: Path, name: str = "box", **overrides) -> Path:
    (folder / "files").mkdir(parents=True, exist_ok=True)
    (folder / "configs").mkdir(exist_ok=True)
    cfg = {
        "name": name, "gateway": {"url": "wss://agents.example.test"},
        "identity": f"../state/{name}-identity.json", "audit_log": f"../audit/{name}.jsonl",
        "filesystem": {"roots": [str(folder / "files")], "writable_roots": [str(folder / "files")]},
        **overrides,
    }
    path = folder / "configs" / f"{name}.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return path


def start(path: Path) -> A.Agent:
    config = A.load_agent_config(path)
    identity = A.Identity("dev_1", config.name, "gw_1", Ed25519PrivateKey.generate())
    return A.Agent(config, identity, audit=ComputerAuditLog(config.audit_path, echo=False))


def test_state_dir_is_relative_to_the_config_and_separates_two_agents(tmp_path, monkeypatch):
    shared = tmp_path / "shared"
    monkeypatch.setattr(transfer, "default_state_dir", lambda: shared)
    first, second = start(write_config(tmp_path, "one")), start(write_config(tmp_path, "two", state_dir="../state/two"))
    try:
        assert first.engine.uploads.state_dir == shared.resolve()  # unchanged for an agent that sets nothing
        assert second.engine.uploads.state_dir == (tmp_path / "state" / "two").resolve()
    finally:
        first.engine.shutdown()
        second.engine.shutdown()


def test_state_dir_is_hidden_from_the_file_tools(tmp_path):
    agent = start(write_config(tmp_path, state_dir="../files/state"))
    try:
        (tmp_path / "files" / "state").mkdir()
        (tmp_path / "files" / "state" / "x.json").write_text("{}", encoding="utf-8")
        with pytest.raises(PolicyViolation):
            agent.engine.execute("read_file", {"path": str(tmp_path / "files" / "state" / "x.json")})
    finally:
        agent.engine.shutdown()


@pytest.mark.parametrize("state_dir", ["..", "../files", "../configs", "../state", "../audit"])
def test_state_dir_must_be_a_folder_of_its_own(tmp_path, state_dir):
    with pytest.raises(PolicyError, match="folder of its own"):
        A.load_agent_config(write_config(tmp_path, state_dir=state_dir))


@pytest.mark.parametrize("state_dir", ["", 5, ["x"]])
def test_a_malformed_state_dir_is_refused(tmp_path, state_dir):
    with pytest.raises(PolicyError, match="state_dir"):
        A.load_agent_config(write_config(tmp_path, state_dir=state_dir))


def test_state_dir_cannot_be_a_file(tmp_path):
    path = write_config(tmp_path, state_dir="../taken")
    (tmp_path / "taken").write_text("x", encoding="utf-8")
    with pytest.raises(PolicyError, match="not a directory"):
        A.load_agent_config(path)


def test_the_shipped_desktop_config_offers_only_the_desktop(tmp_path, monkeypatch):
    # As it would load on Windows: the real writability check and prompt need a Windows desktop.
    monkeypatch.setattr(capture, "writable_location", lambda path: None)
    monkeypatch.setattr(capture, "capture_supported", lambda: True)
    monkeypatch.setattr(consent_windows, "WindowsConsentUI", lambda: object())
    monkeypatch.setattr(A, "load_policy", lambda cfg, **kw: load_policy(cfg, **kw, windows=True))
    cfg = yaml.safe_load(SHIPPED.read_text(encoding="utf-8"))
    cfg["gateway"] = {"url": "wss://agents.example.test"}
    (tmp_path / "empty").mkdir()
    cfg["filesystem"]["roots"] = [str(tmp_path / "empty")]
    (tmp_path / "configs").mkdir()
    path = tmp_path / "configs" / "agent.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    agent = start(path)
    try:
        assert agent.config.scopes == {SCOPE_DESKTOP_OBSERVE, SCOPE_DESKTOP_APP_CAPTURE, SCOPE_DESKTOP_CONSENT_REQUEST}
        assert agent.config.state_dir == (tmp_path / "state" / "desktop-agent").resolve()
        offered = [t for t in agent.engine.tools if A.host_allows(A.tool_scopes(t), agent.config.scopes)]
        assert sorted(offered) == ["capture_screen", "end_desktop_access", "request_desktop_access"]
    finally:
        agent.engine.shutdown()
