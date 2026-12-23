"""Isolated per-instance Python Playwright worker subprocess.

Launched by :class:`~contextbridge.computer.browser.BrowserManager` via
:class:`~contextbridge.computer.proctree.ProcessTree` with a minimal allowlisted
environment so Playwright's Node driver creates all temporary profiles and
artifacts inside the instance's owner-only namespace.

Protocol: line-delimited JSON on stdin/stdout (one request, one response).
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .browser import MAX_SCREENSHOT_BYTES, validate_key, validate_url
from .browser_proxy import BrowserProxy
from .policy import BrowserPolicy, PolicyViolation

# Permissions denied for the browser context. A build that no longer knows a required name must not be served.
_REQUIRED_DENIALS = (
    "geolocation", "notifications", "camera", "microphone", "clipboard-read", "clipboard-write",
    "display-capture", "local-fonts", "idle-detection", "window-management",
)
_OPTIONAL_DENIALS = (
    "midi", "persistent-storage", "storage-access", "background-sync", "background-fetch", "periodic-background-sync",
    "payment-handler", "screen-wake-lock", "accelerometer", "gyroscope", "magnetometer", "ambient-light-sensor",
    "keyboard-lock", "pointer-lock", "captured-surface-control", "speaker-selection", "system-wake-lock", "nfc",
    "local-network-access", "web-app-installation",
)

# Collects compact DOM structure + element refs WITHOUT reading any form-field values.
_SNAPSHOT_JS = """(args) => {
  const maxDepth = args.maxDepth || 12;
  const epoch = args.epoch;
  const maxNodes = 2000;
  let truncated = false;
  let count = 0;
  let refSeq = 0;
  const INTERACTIVE = new Set(['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
  const SKIP = new Set(['SCRIPT','STYLE','NOSCRIPT','TEMPLATE','META','LINK','SVG','PATH']);

  function isPassword(el) {
    if (el.tagName === 'INPUT') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (t === 'password') return true;
    }
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase().split(/\\s+/);
    return ac.includes('current-password') || ac.includes('new-password');
  }

  function roleOf(el) {
    const explicit = el.getAttribute('role');
    if (explicit) return explicit;
    const tag = el.tagName;
    if (tag === 'A' && el.hasAttribute('href')) return 'link';
    if (tag === 'BUTTON') return 'button';
    if (tag === 'SELECT') return 'combobox';
    if (tag === 'TEXTAREA') return 'textbox';
    if (tag === 'INPUT') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      if (t === 'password') return 'password';
      if (t === 'checkbox') return 'checkbox';
      if (t === 'radio') return 'radio';
      if (t === 'submit' || t === 'button' || t === 'reset') return 'button';
      if (t === 'hidden') return 'hidden';
      return 'textbox';
    }
    if (/^H[1-6]$/.test(tag)) return 'heading';
    if (tag === 'FORM') return 'form';
    if (tag === 'MAIN') return 'main';
    if (tag === 'NAV') return 'navigation';
    return tag.toLowerCase();
  }

  function labelOf(el) {
    const aria = el.getAttribute('aria-label');
    if (aria) return aria.trim().slice(0, 120);
    if (el.id) {
      const lbl = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (lbl && lbl.innerText) return lbl.innerText.trim().slice(0, 120);
    }
    const ph = el.getAttribute('placeholder');
    if (ph) return ph.trim().slice(0, 120);
    const name = el.getAttribute('name');
    if (name && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT')) {
      return name.trim().slice(0, 120);
    }
    if (el.tagName === 'INPUT') {
      const t = (el.getAttribute('type') || '').toLowerCase();
      if (t === 'submit' || t === 'button' || t === 'reset') return (el.getAttribute('value') || '').slice(0, 80);
      return '';
    }
    if (el.tagName === 'TEXTAREA' || el.isContentEditable) return '';
    let direct = '';
    for (const child of el.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) direct += child.textContent || '';
    }
    return direct.replace(/\\s+/g, ' ').trim().slice(0, 160);
  }

  // Returns the nodes for el: one, or its children's when el is only an unnamed layout wrapper. Wrappers use
  // neither depth nor node budget; anything left out because a limit was reached sets truncated.
  function walk(el, depth) {
    if (SKIP.has(el.tagName)) return [];
    if (el.tagName === 'INPUT' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return [];
    const interactive = INTERACTIVE.has(el.tagName) || el.hasAttribute('role') || el.tabIndex >= 0;
    const name = labelOf(el);
    const hasRef = interactive && el.tagName !== 'BODY' && el.tagName !== 'HTML';
    const wrapper = !name && !hasRef && el !== root;
    if (!wrapper && (count >= maxNodes || depth > maxDepth)) { truncated = true; return []; }
    const node = {role: roleOf(el)};
    if (!wrapper) count++;
    if (name) node.name = name;
    if (isPassword(el)) node.sensitive = 'password';
    if (el.disabled) node.disabled = true;
    if (el.tagName === 'INPUT' && ((el.type === 'checkbox') || (el.type === 'radio'))) {
      node.checked = Boolean(el.checked);
    }
    if (hasRef) {
      const ref = `e${epoch}_${++refSeq}`;
      el.setAttribute('data-cb-ref', ref);
      node.ref = ref;
    }
    const kids = [];
    if (!el.isContentEditable && el.tagName !== 'TEXTAREA' && el.tagName !== 'SELECT') {
      for (const child of el.children) kids.push(...walk(child, wrapper ? depth : depth + 1));
    }
    if (wrapper) return kids;
    if (kids.length) node.children = kids;
    return [node];
  }

  const root = document.body || document.documentElement;
  const tree = walk(root, 1)[0] || null;
  return {title: (document.title || '').slice(0, 200), tree, ref_count: refSeq, truncated};
}"""

_CHECK_PASSWORD_JS = """(el) => {
  if (!el) return false;
  if (el.tagName === 'INPUT') {
    const t = (el.getAttribute('type') || 'text').toLowerCase();
    if (t === 'password') return true;
  }
  const ac = (el.getAttribute('autocomplete') || '').toLowerCase().split(/\\s+/);
  return ac.includes('current-password') || ac.includes('new-password');
}"""

_ACTIVE_IS_PASSWORD_JS = """() => {
  const el = document.activeElement;
  if (!el) return false;
  if (el.tagName === 'INPUT') {
    const t = (el.getAttribute('type') || 'text').toLowerCase();
    if (t === 'password') return true;
  }
  const ac = (el.getAttribute('autocomplete') || '').toLowerCase().split(/\\s+/);
  return ac.includes('current-password') || ac.includes('new-password');
}"""


def _descendant_cmdlines(pid: int) -> list[list[str]]:
    """Best-effort Linux /proc scan of descendant command lines to verify sandbox flags."""
    if os.name == "nt" or not Path("/proc").is_dir():
        return []
    kids: dict[int, list[int]] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            stat = Path(f"/proc/{entry}/stat").read_text(encoding="utf-8", errors="replace")
            ppid = int(stat.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        kids.setdefault(ppid, []).append(int(entry))
    found: list[list[str]] = []
    stack = [pid]
    while stack:
        for child in kids.get(stack.pop(), []):
            stack.append(child)
            try:
                raw = Path(f"/proc/{child}/cmdline").read_bytes()
                argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
                if argv:
                    found.append(argv)
            except OSError:
                continue
    return found


def _scheme_host(url: str) -> tuple[str, str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "", ""
    return parts.scheme.lower(), (parts.hostname or "").lower()


class _Worker:
    def __init__(self) -> None:
        self.policy: BrowserPolicy | None = None
        self._pw_cm: Any = None
        self._pw: Any = None
        self._proxy: BrowserProxy | None = None
        self._browser: Any = None
        self._cdp: Any = None
        self._context: Any = None
        self._pages: dict[str, Any] = {}
        self._tab_seq = 0
        self._active_tab: str | None = None
        self._epoch = 0
        self._ref_epoch_by_tab: dict[str, int] = {}

    def _timeout_ms(self) -> int:
        assert self.policy is not None
        return int(self.policy.timeout_seconds * 1000)

    def _attach_page(self, page: Any) -> str:
        for existing_tid, existing_page in self._pages.items():
            if existing_page is page:
                return existing_tid
        self._tab_seq += 1
        tid = f"tab_{self._tab_seq}"
        self._pages[tid] = page
        page.on("dialog", lambda d: self._dismiss_dialog(d))
        page.on("close", lambda _p=None, tab_id=tid: self._on_page_closed(tab_id))
        page.on("framenavigated", lambda frame, tab_id=tid: self._on_nav(frame, tab_id))
        return tid

    @staticmethod
    def _dismiss_dialog(dialog: Any) -> None:
        with contextlib.suppress(Exception):
            dialog.dismiss()

    def _on_page_closed(self, tid: str) -> None:
        self._pages.pop(tid, None)
        self._ref_epoch_by_tab.pop(tid, None)
        if self._active_tab == tid:
            self._active_tab = next(iter(self._pages), None)

    def _on_nav(self, frame: Any, tid: str) -> None:
        page = self._pages.get(tid)
        if page is not None and frame == page.main_frame:
            self._ref_epoch_by_tab.pop(tid, None)

    def _check_page(self, page: Any) -> None:
        """Refuse to act on a page that a redirect, link or script moved off the allowed sites."""
        assert self.policy is not None
        if page.url.startswith("chrome-error:"):  # the browser's own page for a connection that failed
            return
        try:
            validate_url(self.policy, page.url, allow_blank=True, resolve_dns=False)
        except PolicyViolation:
            page.goto("about:blank", timeout=self._timeout_ms())
            raise

    def _current_page(self) -> tuple[str, Any]:
        if self._active_tab is None or self._active_tab not in self._pages:
            page = self._context.new_page()
            tid = self._attach_page(page)
            self._active_tab = tid
        return self._active_tab, self._pages[self._active_tab]

    def _new_context(self) -> Any:
        """A browser context with every permission denied; fails if a required one cannot be."""
        # Kept open for the browser's lifetime: Chromium drops the overrides when their session ends.
        self._cdp = cdp = self._browser.new_browser_cdp_session()
        before = set(cdp.send("Target.getBrowserContexts")["browserContextIds"])
        context = self._browser.new_context(accept_downloads=False, service_workers="block")
        (context_id,) = set(cdp.send("Target.getBrowserContexts")["browserContextIds"]) - before
        for name in _REQUIRED_DENIALS + _OPTIONAL_DENIALS:
            params = {"permission": {"name": name}, "setting": "denied", "browserContextId": context_id}
            try:
                cdp.send("Browser.setPermission", params)
            except Exception as exc:
                if name in _REQUIRED_DENIALS:
                    raise RuntimeError(f"Could not deny the '{name}' permission; refusing to serve.") from exc
        return context

    def handle_init(self, policy_dict: dict[str, Any]) -> dict[str, Any]:
        from playwright.sync_api import sync_playwright

        self.policy = BrowserPolicy(
            enabled=bool(policy_dict.get("enabled", False)),
            allowed_sites=tuple(policy_dict.get("allowed_sites") or ()),
            allow_http=bool(policy_dict.get("allow_http", False)),
            allow_private_networks=bool(policy_dict.get("allow_private_networks", False)),
            screenshots=bool(policy_dict.get("screenshots", False)),
            max_instances=int(policy_dict.get("max_instances", 4)),
            idle_seconds=float(policy_dict.get("idle_seconds", 900.0)),
            timeout_seconds=float(policy_dict.get("timeout_seconds", 30.0)),
            max_snapshot_bytes=int(policy_dict.get("max_snapshot_bytes", 512 * 1024)),
            blocked_hosts=tuple(policy_dict.get("blocked_hosts") or ()),
            allow_loopback_for_testing=bool(policy_dict.get("allow_loopback_for_testing", False)),
        )
        self._pw_cm = sync_playwright()
        self._pw = self._pw_cm.start()
        self._proxy = BrowserProxy(self.policy)
        self._browser = self._pw.chromium.launch(
            # "<-loopback>" sends loopback addresses through the proxy too; Chromium skips it for them by default.
            proxy={"server": self._proxy.url, "bypass": "<-loopback>"},
            headless=True,
            chromium_sandbox=True,
            ignore_default_args=["--disable-popup-blocking"],
        )
        for argv in _descendant_cmdlines(os.getpid()):
            if "--no-sandbox" in argv:
                self.close()
                raise RuntimeError("Chromium launched with --no-sandbox; refusing to serve.")
        self._context = self._new_context()
        self._context.on("page", lambda p: self._attach_page(p))
        page = self._context.new_page()
        tid = self._attach_page(page)
        self._active_tab = tid
        page.goto("about:blank", timeout=self._timeout_ms())
        if page.evaluate("navigator.webdriver") is not True:
            self.close()
            raise RuntimeError("Automation transparency check failed: navigator.webdriver is not true.")
        return {"status": "ready"}

    def _validate_ref(self, tid: str, ref: str) -> str:
        expected_epoch = self._ref_epoch_by_tab.get(tid)
        if expected_epoch is None or not ref.startswith(f"e{expected_epoch}_"):
            raise PolicyViolation("Element reference is stale or invalid; take a fresh browser_snapshot.")
        suffix = ref[len(f"e{expected_epoch}_") :]
        if not suffix.isdigit():
            raise PolicyViolation("Element reference is invalid.")
        return f'[data-cb-ref="{ref}"]'

    def _handle_timeout(self, page: Any) -> dict[str, Any]:
        with contextlib.suppress(Exception):
            page.close(run_before_unload=False)
        return {"ok": False, "category": "timed_out", "error": "Browser operation timed out; page closed."}

    def dispatch(self, op: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self.policy is not None
        from playwright.sync_api import TimeoutError as PWTimeoutError

        tid, page = self._current_page()
        timeout_ms = self._timeout_ms()
        try:
            if op not in ("navigate", "tabs"):
                self._check_page(page)
            if op == "navigate":
                url = str(params["url"])
                validate_url(self.policy, url)
                response = page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                self._ref_epoch_by_tab.pop(tid, None)
                self._check_page(page)  # the committed URL, after any redirect
                scheme, host = _scheme_host(page.url)
                return {
                    "ok": True,
                    "result": {
                        "status": "done",
                        "tab_id": tid,
                        "scheme": scheme,
                        "host": host,
                        "title": (page.title() or "")[:200],
                        "http_status": response.status if response is not None else None,
                    },
                }

            if op == "snapshot":
                self._epoch += 1
                epoch = self._epoch
                snap = page.evaluate(_SNAPSHOT_JS, {"maxDepth": params.get("max_depth"), "epoch": epoch})
                self._ref_epoch_by_tab[tid] = epoch
                scheme, host = _scheme_host(page.url)
                payload = {
                    "tab_id": tid,
                    "scheme": scheme,
                    "host": host,
                    "title": snap.get("title", ""),
                    "tree": snap.get("tree"),
                    "ref_count": snap.get("ref_count", 0),
                    "truncated": bool(snap.get("truncated")),
                    "untrusted_content": True,
                }
                encoded_len = len(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
                if encoded_len > self.policy.max_snapshot_bytes:
                    return {
                        "ok": False,
                        "category": "result_too_large",
                        "error": f"Snapshot exceeds browser.max_snapshot_bytes ({self.policy.max_snapshot_bytes}).",
                    }
                return {"ok": True, "result": payload}

            if op == "click":
                selector = self._validate_ref(tid, str(params["ref"]))
                loc = page.locator(selector).first
                loc.click(timeout=timeout_ms)
                return {"ok": True, "result": {"status": "done"}}

            if op == "type":
                selector = self._validate_ref(tid, str(params["ref"]))
                loc = page.locator(selector).first
                if loc.evaluate(_CHECK_PASSWORD_JS):
                    raise PolicyViolation("Typing into password fields is refused by browser policy.")
                if params.get("clear"):
                    loc.fill("", timeout=timeout_ms)
                loc.fill(str(params["text"]), timeout=timeout_ms)
                return {"ok": True, "result": {"status": "done"}}

            if op == "press_key":
                key = validate_key(str(params["key"]))
                if page.evaluate(_ACTIVE_IS_PASSWORD_JS):
                    raise PolicyViolation("Key input on a focused password field is refused by browser policy.")
                page.keyboard.press(key)
                return {"ok": True, "result": {"status": "done"}}

            if op == "tabs":
                action = str(params["action"])
                if action == "list":
                    rows = []
                    for tab_id, p in self._pages.items():
                        sc, ho = _scheme_host(p.url)
                        title = ""
                        with contextlib.suppress(Exception):
                            title = (p.title() or "")[:200]
                        rows.append({"tab_id": tab_id, "active": tab_id == self._active_tab, "scheme": sc, "host": ho, "title": title})
                    return {"ok": True, "result": {"tabs": rows}}
                if action == "new":
                    target = str(params.get("url") or "about:blank")
                    validate_url(self.policy, target, allow_blank=True)
                    new_page = self._context.new_page()
                    new_tid = self._attach_page(new_page)
                    self._active_tab = new_tid
                    if target != "about:blank":
                        new_page.goto(target, timeout=timeout_ms, wait_until="domcontentloaded")
                        self._check_page(new_page)
                    sc, ho = _scheme_host(new_page.url)
                    return {"ok": True, "result": {"status": "done", "tab_id": new_tid, "scheme": sc, "host": ho}}
                if action == "select":
                    want = str(params.get("tab_id") or "")
                    if want not in self._pages:
                        return {"ok": False, "category": "not_found", "error": f"Unknown tab '{want}'."}
                    self._active_tab = want
                    return {"ok": True, "result": {"status": "done", "tab_id": want}}
                if action == "close":
                    want = str(params.get("tab_id") or self._active_tab or "")
                    target_page = self._pages.get(want)
                    if target_page is None:
                        return {"ok": False, "category": "not_found", "error": f"Unknown tab '{want}'."}
                    target_page.close(run_before_unload=False)
                    return {"ok": True, "result": {"status": "done", "tab_id": want}}
                raise PolicyViolation(f"Unsupported tabs action '{action}'.")

            if op == "screenshot":
                if not self.policy.screenshots:
                    raise PolicyViolation("Screenshots are disabled by browser policy.")
                raw = page.screenshot(type="png", full_page=bool(params.get("full_page")), timeout=timeout_ms)
                if len(raw) > MAX_SCREENSHOT_BYTES:
                    return {
                        "ok": False,
                        "category": "result_too_large",
                        "error": f"Screenshot exceeds {MAX_SCREENSHOT_BYTES} bytes.",
                    }
                sc, ho = _scheme_host(page.url)
                return {
                    "ok": True,
                    "result": {
                        "scheme": sc,
                        "host": ho,
                        "bytes": len(raw),
                        "image": {"data": base64.b64encode(raw).decode("ascii"), "mime_type": "image/png"},
                    },
                }

            return {"ok": False, "category": "failed", "error": f"Unknown operation '{op}'."}
        except PWTimeoutError:
            return self._handle_timeout(page)
        except PolicyViolation as exc:
            return {"ok": False, "category": "refused", "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 -- return category without raw page text
            return {"ok": False, "category": "failed", "error": f"Browser operation '{op}' failed ({type(exc).__name__})."}

    def close(self) -> None:
        with contextlib.suppress(Exception):
            if self._context is not None:
                self._context.close()
        with contextlib.suppress(Exception):
            if self._browser is not None:
                self._browser.close()
        with contextlib.suppress(Exception):
            if self._pw is not None:
                self._pw.stop()
        with contextlib.suppress(Exception):
            if self._proxy is not None:
                self._proxy.close()
        self._context = self._browser = self._pw = self._pw_cm = self._proxy = None


def main() -> None:
    worker = _Worker()
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                op = req.get("op")
                if op == "init":
                    res = worker.handle_init(req.get("policy") or {})
                    reply: dict[str, Any] = {"ok": True, "result": res}
                elif op == "close":
                    worker.close()
                    sys.stdout.write(json.dumps({"ok": True, "result": {"status": "closed"}}) + "\n")
                    sys.stdout.flush()
                    return
                else:
                    reply = worker.dispatch(str(op), req.get("params") or {})
            except Exception as exc:  # noqa: BLE001
                reply = {"ok": False, "category": "failed", "error": f"{type(exc).__name__}: {exc}"[:240]}
            sys.stdout.write(json.dumps(reply, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    finally:
        worker.close()


if __name__ == "__main__":
    main()
