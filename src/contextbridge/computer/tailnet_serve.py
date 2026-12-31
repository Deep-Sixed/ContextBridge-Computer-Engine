"""What this computer's own Tailscale says: who it is, how it reaches a viewer, and whether Serve is set up.

Read-only. ContextBridge never changes Tailscale's configuration; the owner sets Serve up once
(docs/remote-desktop-design.md, "How the browser reaches the device").
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

WINDOWS_PATH = r"C:\Program Files\Tailscale\tailscale.exe"
TIMEOUT_SECONDS = 5.0


class TailscaleUnavailable(RuntimeError):
    """Tailscale can't carry a session now; the message says why and is shown to the owner."""


@dataclass(frozen=True)
class Served:
    """This device's address on the tailnet, as Serve publishes it."""

    host: str  # thanatos.example.ts.net:8443, exactly as a browser sends it
    login: str  # the Tailscale user this device is signed in as

    @property
    def origin(self) -> str:
        return f"https://{self.host}"


@dataclass(frozen=True)
class Viewer:
    name: str
    route: str  # direct | peer_relay | derp | unknown
    region: str = ""
    machine: str = ""  # Tailscale's own lasting ID of the machine; its name can be changed


def _run(*args: str) -> dict[str, Any]:
    program = WINDOWS_PATH if os.name == "nt" else shutil.which("tailscale", path="/usr/bin:/usr/local/bin:/bin:/usr/sbin")
    if not program or not os.path.isfile(program):
        raise TailscaleUnavailable("Tailscale is not installed on the device")
    flags = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    try:
        done = subprocess.run([program, *args], capture_output=True, text=True, encoding="utf-8",
                              timeout=TIMEOUT_SECONDS, check=True, stdin=subprocess.DEVNULL, **flags)
        found = json.loads(done.stdout or "{}")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise TailscaleUnavailable(f"Tailscale did not answer on the device ({type(exc).__name__})") from None
    if not isinstance(found, dict):
        raise TailscaleUnavailable("Tailscale gave an answer that was not understood")
    return found


def status() -> dict[str, Any]:
    return _run("status", "--json")


def serve_config() -> dict[str, Any]:
    return _run("serve", "status", "--json")


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def own_login(state: dict[str, Any]) -> str:
    me = _mapping(state.get("Self"))
    if state.get("BackendState") != "Running" or not me:
        raise TailscaleUnavailable("Tailscale is not connected on the device")
    if me.get("Tags"):
        raise TailscaleUnavailable("the device is a tagged Tailscale machine, which belongs to no user, so a viewer "
                                   "can't be matched to its owner")
    login = _mapping(_mapping(state.get("User")).get(str(me.get("UserID")))).get("LoginName")
    if not isinstance(login, str) or not login:
        raise TailscaleUnavailable("Tailscale did not say which user the device is signed in as")
    return login


def serve_command(port: int) -> str:
    return f"tailscale serve --bg --https=8443 http://127.0.0.1:{port}"


def find_served(state: dict[str, Any], config: dict[str, Any], port: int) -> Served:
    """The HTTPS address that Serve passes to our local ``port``; refused if Funnel makes it public."""
    login = own_login(state)
    own = str(_mapping(state.get("Self")).get("DNSName") or "").rstrip(".").lower()
    listeners, public = _mapping(config.get("TCP")), _mapping(config.get("AllowFunnel"))
    for address, site in _mapping(config.get("Web")).items():
        name, _, served_port = str(address).rpartition(":")
        root = _mapping(_mapping(_mapping(site).get("Handlers")).get("/")).get("Proxy")
        if name.lower() != own or not isinstance(root, str) or not _is_ours(root, port):
            continue
        if public.get(address):
            raise TailscaleUnavailable(f"Tailscale Funnel publishes {address} to the internet; turn it off with "
                                       f"`tailscale funnel --https={served_port} off`")
        if _mapping(listeners.get(served_port)).get("HTTPS") is not True:
            raise TailscaleUnavailable(f"Tailscale Serve offers {address} without HTTPS, which browsers need")
        return Served(name.lower() if served_port == "443" else f"{name.lower()}:{served_port}", login)
    raise TailscaleUnavailable(f"Tailscale Serve is not set up on the device; run there once: {serve_command(port)}")


def _is_ours(target: str, port: int) -> bool:
    try:
        parts = urlsplit(target if "//" in target else f"http://{target}")
        return (parts.scheme == "http" and parts.hostname in ("127.0.0.1", "localhost") and parts.port == port
                and parts.path in ("", "/"))
    except ValueError:
        return False


def served(port: int) -> Served:
    return find_served(status(), serve_config(), port)


def own_machine(state: dict[str, Any]) -> str:
    """This device's own Tailscale machine ID, as other devices see it in :func:`find_viewer`; empty if unknown."""
    return str(_mapping(state.get("Self")).get("ID") or "")[:64]


def is_this_device(state: dict[str, Any], address: str) -> bool:
    own = _mapping(state.get("Self")).get("TailscaleIPs")
    return isinstance(own, list) and address in own


def find_viewer(state: dict[str, Any], address: str) -> Viewer | None:
    """The one online machine of this device's own user with tailnet ``address``, and how traffic reaches it."""
    me = _mapping(state.get("Self"))
    matches = [p for p in _mapping(state.get("Peer")).values()
               if isinstance(p, dict) and isinstance(p.get("TailscaleIPs"), list) and address in p["TailscaleIPs"]]
    if state.get("BackendState") != "Running" or len(matches) != 1:
        return None
    peer = matches[0]
    if peer.get("Tags") or peer.get("UserID") is None or peer.get("UserID") != me.get("UserID"):
        return None
    machine = str(peer.get("ID") or "")[:64]
    name = str(peer.get("DNSName") or peer.get("HostName") or "").split(".")[0][:63]
    if peer.get("CurAddr"):
        return Viewer(name, "direct", machine=machine)
    if peer.get("PeerRelay"):
        return Viewer(name, "peer_relay", machine=machine)
    if peer.get("Relay"):
        return Viewer(name, "derp", str(peer["Relay"])[:16], machine)
    return Viewer(name, "unknown", machine=machine)
