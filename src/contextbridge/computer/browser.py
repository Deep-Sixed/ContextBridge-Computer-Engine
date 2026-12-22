"""Native Python Playwright browser automation for ContextBridge.

Each authenticated caller ``(principal, grant)`` gets its own isolated worker
subprocess (:mod:`.browser_worker`) launched through :class:`~.proctree.ProcessTree`
with a minimal allowlisted environment and an owner-only ephemeral namespace
inside the engine's private state tree.

Security boundaries (explicitly stated for v1):
- **State and process isolation only** under a shared OS account: separate
  worker subprocesses and ephemeral namespaces keep callers' cookies, storage,
  and tabs apart, but do NOT form an OS security boundary against a compromised
  renderer or a caller holding ``computer:execute`` on the same device.
- **Application-layer URL/host governance only (NOT SSRF-proof):**
  ``validate_url`` and the worker's in-browser ``context.route`` enforce
  ``http(s)`` schemes, ``allowed_sites`` (fail closed when empty), and
  private/loopback/metadata refusal at validation time. Chromium resolves DNS
  independently when opening sockets, so DNS answers may change between
  validation and connection (DNS rebinding). This is NOT an OS-level network
  containment boundary (N2) and ``allowed_sites`` must NOT be treated as
  SSRF-proof enforcement against untrusted or attacker-controlled domains.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psutil

from .audit import current_call, mark_started
from .policy import BrowserPolicy, PolicyViolation
from .proctree import IS_WINDOWS, ProcessTree

ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "Enter",
        "Tab",
        "Shift+Tab",
        "Escape",
        "Backspace",
        "Delete",
        "Space",
        "ArrowUp",
        "ArrowDown",
        "ArrowLeft",
        "ArrowRight",
        "Home",
        "End",
        "PageUp",
        "PageDown",
    }
)
BROWSER_TAB_ACTIONS: tuple[str, ...] = ("list", "new", "select", "close")
MAX_URL_CHARS = 4096
MAX_SCREENSHOT_BYTES = 4 * 1024 * 1024
_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
    }
)
_REAPER_INTERVAL_SECONDS = 15.0
_STARTUP_TIMEOUT_SECONDS = 30.0
_MAX_REVOKED_FENCE = 10_000


class BrowserError(RuntimeError):
    """Raised when a managed browser worker fails or times out."""


def normalize_tab_action(value: Any) -> str:
    """Canonical ``browser_tabs`` action for :class:`~.authz.ArgumentRule`."""
    if not isinstance(value, str):
        raise ValueError("action must be a string")
    cleaned = value.strip().lower()
    if cleaned not in BROWSER_TAB_ACTIONS:
        raise ValueError(f"action must be one of {', '.join(BROWSER_TAB_ACTIONS)}")
    return cleaned


def _normalize_host(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host


def _host_matches(host: str, port: int | None, pattern: str) -> bool:
    pat = pattern.strip().lower()
    if not pat:
        return False
    pat_port: int | None = None
    if pat.startswith("["):
        end = pat.find("]")
        if end == -1:
            return False
        pat_host = pat[1:end]
        rest = pat[end + 1 :]
        if rest.startswith(":"):
            try:
                pat_port = int(rest[1:])
            except ValueError:
                return False
        elif rest:
            return False
    elif pat.count(":") == 1:
        pat_host, raw_port = pat.rsplit(":", 1)
        try:
            pat_port = int(raw_port)
        except ValueError:
            return False
    else:
        pat_host = pat
    pat_host = pat_host.rstrip(".")
    if pat_port is not None and port != pat_port:
        return False
    if pat_host.startswith("*."):
        suffix = pat_host[1:]  # includes leading "."
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pat_host


def _check_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, policy: BrowserPolicy) -> None:
    text = str(ip).lower()
    if text in _METADATA_HOSTS:
        raise PolicyViolation("Navigation to cloud metadata addresses is always refused.")
    if ip.is_loopback:
        if policy.allow_loopback_for_testing or policy.allow_private_networks:
            return
        raise PolicyViolation("Navigation to loopback addresses is refused by browser policy.")
    if ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
        if policy.allow_private_networks:
            return
        raise PolicyViolation("Navigation to private or special-purpose addresses is refused by browser policy.")


def validate_url(
    policy: BrowserPolicy,
    url: str,
    *,
    allow_blank: bool = False,
    resolve_dns: bool = True,
) -> tuple[str, str, int | None]:
    """Validate and parse ``url`` against ``policy``; returns ``(scheme, host, port)``.

    Fail-closed rules:
    - Only ``https:`` (plus ``http:`` when ``policy.allow_http`` is True); ``about:blank``
      only when ``allow_blank`` is True.
    - Embedded control characters, whitespace padding, and ``user:pass@`` userinfo are refused.
    - Cloud metadata and ``policy.blocked_hosts`` are unconditionally refused.
    - Loopback and private addresses are refused unless explicitly permitted (``allow_private_networks``
      or test-only ``allow_loopback_for_testing``).
    - ``policy.allowed_sites`` must be non-empty and match the target host (fail closed).
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_CHARS:
        raise PolicyViolation("URL must be a non-empty string within the length limit.")
    if url != url.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise PolicyViolation("URL contains forbidden whitespace or control characters.")
    if allow_blank and url.lower() == "about:blank":
        return "about", "blank", None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise PolicyViolation("URL is malformed.") from None
    scheme = parts.scheme.lower()
    allowed_schemes = ("https", "http") if policy.allow_http else ("https",)
    if scheme not in allowed_schemes:
        raise PolicyViolation(f"URL scheme '{scheme or '<none>'}' is not allowed by browser policy.")
    if parts.username is not None or parts.password is not None:
        raise PolicyViolation("URLs with embedded credentials are refused.")
    host = _normalize_host(parts.hostname or "")
    if not host:
        raise PolicyViolation("URL must include a hostname.")
    if host in _METADATA_HOSTS:
        raise PolicyViolation("Navigation to cloud metadata addresses is always refused.")
    if any(_host_matches(host, port, blocked) for blocked in policy.blocked_hosts):
        raise PolicyViolation("Navigation to this host is unconditionally refused.")
    if not policy.allowed_sites:
        raise PolicyViolation("browser.allowed_sites is empty; no site is approved.")
    if not any(_host_matches(host, port, allowed) for allowed in policy.allowed_sites):
        raise PolicyViolation(f"Host '{host}' is not in browser.allowed_sites.")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        _check_ip(ip, policy)
    else:
        if host == "localhost" or host.endswith(".localhost"):
            if not (policy.allow_loopback_for_testing or policy.allow_private_networks):
                raise PolicyViolation("Navigation to localhost is refused by browser policy.")
        elif resolve_dns:
            try:
                infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
            except OSError:
                infos = []
            for _, _, _, _, sockaddr in infos:
                try:
                    resolved = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
                except ValueError:
                    continue
                _check_ip(resolved, policy)
    return scheme, host, port


def validate_key(key: str) -> str:
    """Validate ``key`` against :data:`ALLOWED_KEYS` (no modifiers except Shift+Tab, no F-keys)."""
    if not isinstance(key, str) or key not in ALLOWED_KEYS:
        raise PolicyViolation(f"Key '{key}' is not in the allowed browser key set.")
    return key


def worker_env(namespace: Path) -> dict[str, str]:
    """Minimal allowlisted environment for a browser worker subprocess (C2).

    Passes zero inherited secrets, zero proxy environment variables, and zero
    display variables (``DISPLAY``, ``WAYLAND_DISPLAY``, ``XAUTHORITY``).
    """
    home = str(namespace / "home")
    tmp = str(namespace / "tmp")
    if IS_WINDOWS:
        env: dict[str, str] = {
            "TEMP": tmp,
            "TMP": tmp,
            "USERPROFILE": home,
            "LOCALAPPDATA": str(namespace / "localappdata"),
            "APPDATA": str(namespace / "appdata"),
        }
        for var in ("PATH", "SystemRoot", "windir", "PATHEXT", "ComSpec"):
            val = os.environ.get(var)
            if val:
                env[var] = val
    else:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": home,
            "TMPDIR": tmp,
            "XDG_CONFIG_HOME": str(namespace / "config"),
            "XDG_CACHE_HOME": str(namespace / "cache"),
            "XDG_DATA_HOME": str(namespace / "data"),
            "LANG": "C.UTF-8",
        }
    browsers = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
    if not browsers:
        if IS_WINDOWS:
            local_app = os.environ.get("LOCALAPPDATA")
            candidate = Path(local_app) / "ms-playwright" if local_app else None
            if candidate is not None and candidate.is_dir():
                browsers = str(candidate)
        else:
            xdg_cache = os.environ.get("XDG_CACHE_HOME")
            user_cache = (Path(xdg_cache) if xdg_cache else Path.home() / ".cache") / "ms-playwright"
            for candidate in (user_cache, Path("/opt/ms-playwright")):
                if candidate.is_dir():
                    browsers = str(candidate)
                    break
    if browsers:
        env["PLAYWRIGHT_BROWSERS_PATH"] = browsers
    return env


def _create_namespace(root: Path, owner_key: str) -> Path:
    digest = hashlib.sha256(owner_key.encode("utf-8")).hexdigest()[:24]
    stamp = f"{int(time.time() * 1000)}-{os.getpid()}"
    ns = root / f"ns-{digest}-{stamp}"
    ns.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        os.chmod(root, 0o700)
        os.chmod(ns, 0o700)
    subdirs = ("home", "tmp", "localappdata", "appdata") if IS_WINDOWS else ("home", "tmp", "config", "cache", "data")
    for sub in subdirs:
        p = ns / sub
        p.mkdir(exist_ok=True)
        if not IS_WINDOWS:
            os.chmod(p, 0o700)
    return ns


@dataclass
class _WorkerInstance:
    owner: str
    namespace: Path
    tree: ProcessTree
    call_lock: threading.Lock = field(default_factory=threading.Lock)
    term_lock: threading.Lock = field(default_factory=threading.Lock)
    last_used: float = field(default_factory=time.monotonic)
    closed: bool = False
    terminated: bool = False


class BrowserManager:
    """Owns per-``(principal, grant)`` browser worker subprocesses on one device."""

    def __init__(
        self,
        policy: BrowserPolicy,
        state_dir: Path,
        *,
        worker_cmd: Sequence[str] | None = None,
        reaper_interval: float = _REAPER_INTERVAL_SECONDS,
    ) -> None:
        self.policy = policy
        self.state_dir = state_dir.resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if not IS_WINDOWS:
            with contextlib.suppress(OSError):
                os.chmod(self.state_dir, 0o700)
        self._cleanup_stale_namespaces()
        self._worker_cmd = tuple(worker_cmd) if worker_cmd is not None else (
            sys.executable, "-m", "contextbridge.computer.browser_worker",
        )
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._instances: dict[str, _WorkerInstance] = {}
        self._starting: set[str] = set()
        self._spawning_instances: dict[str, _WorkerInstance] = {}
        self._owner_gen: dict[str, int] = {}
        self._revoked_owners: OrderedDict[str, float] = OrderedDict()
        self._disconnect_gen = 0
        self._stop_reaper = threading.Event()
        self._reaper = threading.Thread(
            target=self._reap_loop, args=(reaper_interval,), name="contextbridge-browser-reaper", daemon=True
        )
        self._reaper.start()

    # ------------------------------------------------------------ lifecycle

    def _cleanup_stale_namespaces(self) -> None:
        for entry in list(self.state_dir.iterdir()):
            if entry.is_dir() and entry.name.startswith("ns-"):
                shutil.rmtree(entry, ignore_errors=True)

    def _reap_loop(self, interval: float) -> None:
        while not self._stop_reaper.wait(interval):
            self.reap_idle()

    def reap_idle(self) -> int:
        """Stop and clean up instances idle longer than ``policy.idle_seconds``."""
        now = time.monotonic()
        expired: list[_WorkerInstance] = []
        with self._cond:
            for owner, inst in list(self._instances.items()):
                if now - inst.last_used >= self.policy.idle_seconds and not inst.call_lock.locked():
                    inst.closed = True
                    expired.append(self._instances.pop(owner))
            if expired:
                self._cond.notify_all()
        for inst in expired:
            self._terminate(inst)
        return len(expired)

    def _fence_owner_locked(self, owner_key: str, *, permanent: bool) -> None:
        self._owner_gen[owner_key] = self._owner_gen.get(owner_key, 0) + 1
        if permanent:
            self._revoked_owners[owner_key] = time.monotonic()
            self._revoked_owners.move_to_end(owner_key)
            while len(self._revoked_owners) > _MAX_REVOKED_FENCE:
                self._revoked_owners.popitem(last=False)

    def fence_owner(self, owner_key: str, *, permanent: bool = True) -> None:
        """Non-blocking revocation fence: immediately blocks new or in-flight spawns for ``owner_key``."""
        with self._cond:
            self._fence_owner_locked(owner_key, permanent=permanent)
            inst = self._instances.get(owner_key)
            if inst is not None:
                inst.closed = True
            spawning = self._spawning_instances.get(owner_key)
            if spawning is not None:
                spawning.closed = True
            self._cond.notify_all()

    def is_revoked(self, owner_key: str) -> bool:
        with self._cond:
            return owner_key in self._revoked_owners

    def revoke_owner(self, owner_key: str, *, permanent: bool = True) -> bool:
        """Fence ``owner_key`` and immediately terminate any active or spawning browser worker tree."""
        to_kill: list[_WorkerInstance] = []
        with self._cond:
            self._fence_owner_locked(owner_key, permanent=permanent)
            inst = self._instances.pop(owner_key, None)
            if inst is not None:
                inst.closed = True
                to_kill.append(inst)
            spawning = self._spawning_instances.get(owner_key)
            if spawning is not None:
                spawning.closed = True
                to_kill.append(spawning)
            self._cond.notify_all()
        for inst in to_kill:
            self._terminate(inst)
        return bool(to_kill)

    def _evict_owner(self, owner_key: str, expected: _WorkerInstance | None = None) -> bool:
        """Stop and remove ``owner_key``'s current instance without permanently fencing the grant."""
        with self._cond:
            inst = self._instances.get(owner_key)
            if inst is None or (expected is not None and inst is not expected):
                return False
            self._instances.pop(owner_key, None)
            inst.closed = True
            self._cond.notify_all()
        self._terminate(inst)
        return True

    def on_gateway_disconnected(self) -> int:
        """Stop all active/idle/spawning workers when the gateway disconnects (cancels in-flight work)."""
        with self._cond:
            self._disconnect_gen += 1
            items = list(self._instances.values())
            self._instances.clear()
            for inst in items:
                inst.closed = True
            for sp in self._spawning_instances.values():
                sp.closed = True
                items.append(sp)
            self._cond.notify_all()
        for inst in items:
            self._terminate(inst)
        return len(items)

    def shutdown(self) -> None:
        self._stop_reaper.set()
        self.on_gateway_disconnected()
        self._reaper.join(timeout=2)

    def active_count(self) -> int:
        with self._cond:
            return len(self._instances)

    def _terminate(self, inst: _WorkerInstance) -> None:
        with inst.term_lock:
            if inst.terminated:
                return
            inst.closed = True
            descendants: list[psutil.Process] = []
            with contextlib.suppress(Exception):
                descendants = psutil.Process(inst.tree.pid).children(recursive=True)
            with contextlib.suppress(Exception):
                if inst.tree.proc.stdin is not None:
                    inst.tree.proc.stdin.close()
            with contextlib.suppress(Exception):
                inst.tree.kill()
            with contextlib.suppress(Exception):
                inst.tree.proc.wait(timeout=5)
            if descendants:
                with contextlib.suppress(Exception):
                    _, alive = psutil.wait_procs(descendants, timeout=5)
                    for proc in alive:
                        with contextlib.suppress(psutil.Error):
                            proc.kill()
                    if alive:
                        psutil.wait_procs(alive, timeout=2)
            with contextlib.suppress(Exception):
                inst.tree.release()
            with contextlib.suppress(Exception):
                if inst.tree.proc.stdout is not None:
                    inst.tree.proc.stdout.close()
                if inst.tree.proc.stderr is not None:
                    inst.tree.proc.stderr.close()
            shutil.rmtree(inst.namespace, ignore_errors=True)
            inst.terminated = True

    # -------------------------------------------------------------- workers

    def _owner(self, owner: str | None = None) -> str:
        if owner:
            return owner
        call = current_call()
        if call is not None and call.transfer_owner:
            return call.transfer_owner
        raise PolicyViolation("Browser tools require an authenticated caller ownership key.")

    def _get_or_start(self, owner: str) -> _WorkerInstance:
        if not self.policy.enabled:
            raise PolicyViolation("Managed browser is disabled on this device.")
        stale: _WorkerInstance | None = None
        while True:
            reap_needed = False
            with self._cond:
                if owner in self._revoked_owners:
                    raise PolicyViolation("Browser access for this grant has been revoked.")
                if owner in self._starting:
                    self._cond.wait(timeout=0.5)
                    continue
                existing = self._instances.get(owner)
                if existing is not None and not existing.closed and existing.tree.proc.poll() is None:
                    existing.last_used = time.monotonic()
                    return existing
                if existing is not None:
                    self._instances.pop(owner, None)
                    existing.closed = True
                    stale = existing
                if len(self._instances) + len(self._starting) >= self.policy.max_instances:
                    reap_needed = True
                else:
                    self._starting.add(owner)
                    start_gen = self._owner_gen.get(owner, 0)
                    start_dc = self._disconnect_gen
                    break
            if stale is not None:
                self._terminate(stale)
                stale = None
            if reap_needed:
                if self.reap_idle() == 0:
                    with self._cond:
                        if owner in self._revoked_owners:
                            raise PolicyViolation("Browser access for this grant has been revoked.")
                        if len(self._instances) + len(self._starting) >= self.policy.max_instances:
                            raise PolicyViolation(
                                f"Maximum managed browser instances ({self.policy.max_instances}) reached on this device."
                            )
        if stale is not None:
            self._terminate(stale)

        inst: _WorkerInstance | None = None
        try:
            inst = self._spawn(owner, start_gen=start_gen, start_dc=start_dc)
            with self._cond:
                self._starting.discard(owner)
                self._spawning_instances.pop(owner, None)
                fenced = (
                    owner in self._revoked_owners
                    or self._owner_gen.get(owner, 0) != start_gen
                    or self._disconnect_gen != start_dc
                    or inst.closed
                )
                if not fenced:
                    self._instances[owner] = inst
                    self._cond.notify_all()
                    return inst
                inst.closed = True
                self._cond.notify_all()
            self._terminate(inst)
            raise PolicyViolation("Browser access for this grant has been revoked.")
        except Exception:
            with self._cond:
                self._starting.discard(owner)
                self._spawning_instances.pop(owner, None)
                self._cond.notify_all()
            if inst is not None:
                self._terminate(inst)
            raise

    def _spawn(self, owner: str, *, start_gen: int, start_dc: int) -> _WorkerInstance:
        ns = _create_namespace(self.state_dir, owner)
        env = worker_env(ns)
        try:
            tree = ProcessTree(
                list(self._worker_cmd),
                cwd=str(ns),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                require_containment=True,
            )
        except OSError as exc:
            shutil.rmtree(ns, ignore_errors=True)
            raise BrowserError(f"Could not start contained browser worker: {exc}") from None
        inst = _WorkerInstance(owner=owner, namespace=ns, tree=tree)
        with self._cond:
            if (
                owner in self._revoked_owners
                or self._owner_gen.get(owner, 0) != start_gen
                or self._disconnect_gen != start_dc
            ):
                inst.closed = True
            else:
                self._spawning_instances[owner] = inst
        if inst.closed:
            self._terminate(inst)
            raise PolicyViolation("Browser access for this grant has been revoked.")
        try:
            reply = self._rpc(
                inst,
                {"op": "init", "policy": asdict(self.policy), "namespace": str(ns)},
                timeout=_STARTUP_TIMEOUT_SECONDS,
            )
            if not reply.get("ok"):
                raise BrowserError(str(reply.get("error") or "browser worker failed to initialize"))
        except Exception:
            self._terminate(inst)
            with self._cond:
                if (
                    owner in self._revoked_owners
                    or self._owner_gen.get(owner, 0) != start_gen
                    or self._disconnect_gen != start_dc
                ):
                    raise PolicyViolation("Browser access for this grant has been revoked.") from None
            raise
        return inst

    def _rpc(self, inst: _WorkerInstance, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        proc = inst.tree.proc
        assert proc.stdin is not None and proc.stdout is not None
        line = json.dumps(payload, separators=(",", ":")) + "\n"
        result: list[str] = []
        err: list[BaseException] = []

        def read_one() -> None:
            try:
                result.append(proc.stdout.readline())
            except BaseException as exc:  # noqa: BLE001
                err.append(exc)

        try:
            proc.stdin.write(line.encode("utf-8"))
            proc.stdin.flush()
        except OSError:
            raise BrowserError("Browser worker connection closed.") from None

        reader = threading.Thread(target=read_one, daemon=True)
        reader.start()
        reader.join(timeout=timeout)
        if reader.is_alive():
            raise TimeoutError("browser worker timed out")
        if err or not result or not result[0]:
            raise BrowserError("Browser worker terminated unexpectedly.")
        try:
            raw = result[0].decode("utf-8") if isinstance(result[0], bytes) else result[0]
            parsed = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise BrowserError("Browser worker returned a malformed reply.") from None
        if not isinstance(parsed, dict):
            raise BrowserError("Browser worker returned a malformed reply.")
        return parsed

    def _invoke(self, owner: str, op: str, params: dict[str, Any]) -> dict[str, Any]:
        inst = self._get_or_start(owner)
        timeout = self.policy.timeout_seconds + 5.0
        with inst.call_lock:
            if inst.closed or self.is_revoked(owner):
                raise PolicyViolation("Browser access for this grant has been revoked.")
            try:
                reply = self._rpc(inst, {"op": op, "params": params}, timeout=timeout)
            except TimeoutError:
                self._evict_owner(owner, expected=inst)
                if self.is_revoked(owner):
                    raise PolicyViolation("Browser access for this grant has been revoked.") from None
                raise BrowserError(f"Browser operation '{op}' timed out; instance terminated.") from None
            except BrowserError:
                self._evict_owner(owner, expected=inst)
                if self.is_revoked(owner):
                    raise PolicyViolation("Browser access for this grant has been revoked.") from None
                raise
            inst.last_used = time.monotonic()
        if not reply.get("ok"):
            category = reply.get("category") or "failed"
            msg = str(reply.get("error") or f"browser operation '{op}' failed")[:300]
            if category == "refused":
                raise PolicyViolation(msg)
            raise BrowserError(msg)
        data = reply.get("result")
        return data if isinstance(data, dict) else {"status": "ok"}

    # -------------------------------------------------------------- tools

    def navigate(self, url: str, *, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        scheme, host, _ = validate_url(self.policy, url)
        mark_started(url_scheme=scheme, url_host=host)
        return self._invoke(who, "navigate", {"url": url})

    def snapshot(self, max_depth: int | None = None, *, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        if max_depth is not None and (isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1 or max_depth > 20):
            raise ValueError("max_depth must be an integer between 1 and 20")
        mark_started(max_depth=max_depth)
        return self._invoke(who, "snapshot", {"max_depth": max_depth})

    def click(self, ref: str, *, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        if not isinstance(ref, str) or not ref or len(ref) > 64:
            raise ValueError("ref must be a non-empty element reference")
        mark_started(ref=ref)
        return self._invoke(who, "click", {"ref": ref})

    def type_text(self, ref: str, text: str, *, clear: bool = False, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        if not isinstance(ref, str) or not ref or len(ref) > 64:
            raise ValueError("ref must be a non-empty element reference")
        if not isinstance(text, str) or len(text) > 10_000:
            raise ValueError("text must be a string of at most 10000 characters")
        raw = text.encode("utf-8")
        mark_started(ref=ref, text_bytes=len(raw), text_sha256=hashlib.sha256(raw).hexdigest()[:16])
        return self._invoke(who, "type", {"ref": ref, "text": text, "clear": bool(clear)})

    def press_key(self, key: str, *, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        checked = validate_key(key)
        mark_started(key=checked)
        return self._invoke(who, "press_key", {"key": checked})

    def tabs(
        self, action: str = "list", *, url: str | None = None, tab_id: str | None = None, owner: str | None = None
    ) -> dict[str, Any]:
        who = self._owner(owner)
        act = normalize_tab_action(action)
        if act == "new":
            target = url or "about:blank"
            scheme, host, _ = validate_url(self.policy, target, allow_blank=True)
            mark_started(action=act, url_scheme=scheme, url_host=host)
            return self._invoke(who, "tabs", {"action": act, "url": target})
        if act in ("select", "close") and (not isinstance(tab_id, str) or not tab_id):
            raise ValueError(f"tab_id is required for browser_tabs action '{act}'")
        mark_started(action=act, tab_id=tab_id)
        return self._invoke(who, "tabs", {"action": act, "tab_id": tab_id})

    def take_screenshot(self, *, full_page: bool = False, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        if not self.policy.screenshots:
            raise PolicyViolation("browser_take_screenshot is disabled by browser.screenshots: false.")
        mark_started(full_page=bool(full_page))
        return self._invoke(who, "screenshot", {"full_page": bool(full_page)})

    def close(self, *, owner: str | None = None) -> dict[str, Any]:
        who = self._owner(owner)
        mark_started()
        closed = self._evict_owner(who)
        return {"status": "closed" if closed else "not_running"}
