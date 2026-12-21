"""Native B1 qualification items. Run as the non-root qualification account with a minimal
environment, one item per invocation:  python items.py <item>.  Results go to results/<item>.json.
Synthetic local pages only; no external site is contacted."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright, Error as PWError

import nb1lib as L


def _launch(p, ns, **kw):
    return p.chromium.launch(env=ns.env(), **kw)


def _snapshot_tree():
    seen = set()
    for root in ("/tmp", "/var/tmp", "/dev/shm", os.path.expanduser("~")):
        for dirpath, dirnames, filenames in os.walk(root):
            for n in dirnames + filenames:
                seen.add(os.path.join(dirpath, n))
    return seen


# 2 + 3: process tree, control channel, sandbox, files inside/outside the namespace, cleanup
def item_process_files():
    out = {}
    before = _snapshot_tree()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns)
        me = os.getpid()
        tree = L.children(me)
        cmds = {pid: L.cmdline(pid) for pid in tree}
        browser_pids = [pid for pid, c in cmds.items() if c and ("chrome" in c[0] or "headless_shell" in c[0])]
        out["process_count"] = len(tree)
        out["node_driver"] = [c[0] for c in cmds.values() if c and c[0].endswith("/node")]
        flags = sorted({a for c in cmds.values() for a in c if a.startswith("--")})
        out["remote_debugging_pipe"] = "--remote-debugging-pipe" in flags
        out["remote_debugging_port"] = any(a.startswith("--remote-debugging-port") for a in flags)
        out["no_sandbox_flag"] = "--no-sandbox" in flags
        out["browser_flags"] = flags
        ss = subprocess.run(["ss", "-ltnpH"], capture_output=True, text=True).stdout
        out["listening_by_tree"] = [ln for ln in ss.splitlines() if any(f"pid={pid}," in ln for pid in tree)]
        pg = b.new_page()
        pg.goto("about:blank")
        sandbox = {}
        for pid in browser_pids:
            try:
                st = Path(f"/proc/{pid}/status").read_text()
                sandbox[pid] = [ln for ln in st.splitlines() if ln.startswith(("Seccomp:", "NoNewPrivs:"))]
            except OSError:
                pass
        out["browser_seccomp"] = sorted({" ".join(v) for v in sandbox.values()})
        b.close()
        # the same launch with Chromium's own sandbox requested
        try:
            b = _launch(p, ns, chromium_sandbox=True)
            pg = b.new_page()
            pg.goto("about:blank")
            st = {}
            for pid in L.children(me):
                c = " ".join(L.cmdline(pid))
                if "--type=renderer" in c:
                    st["renderer"] = [ln for ln in Path(f"/proc/{pid}/status").read_text().splitlines()
                                      if ln.startswith(("Seccomp:", "NoNewPrivs:"))]
                    st["renderer_no_sandbox_flag"] = "--no-sandbox" in c
            out["chromium_sandbox_true"] = st or "launched; no renderer found"
            b.close()
        except PWError as e:
            out["chromium_sandbox_true"] = "launch failed: " + str(e).splitlines()[0][:160]
    time.sleep(1)
    after = _snapshot_tree()
    new = sorted(x for x in after - before if not x.startswith(str(ns.root)))
    out["writes_outside_namespace_after_close"] = new[:50]
    out["namespace_files"] = sum(len(f) for _, _, f in os.walk(ns.root))
    ns.remove()

    # kill the whole driver tree with SIGKILL and look for survivors and leftovers
    before = _snapshot_tree()
    ns = L.Namespace()
    def code_for(root, driver_tmp=False):
        return (
            "import sys,time;sys.path.insert(0,%r);import nb1lib as L;"
            "from playwright.sync_api import sync_playwright\n"
            "ns=L.Namespace(__import__('pathlib').Path(%r))\n"
            + ("import os;os.environ.update(ns.env())\n" if driver_tmp else "") +
            "with sync_playwright() as p:\n b=p.chromium.launch(env=ns.env()); pg=b.new_page(); pg.goto('about:blank');"
            " print('ready',flush=True); time.sleep(60)\n"
        ) % (str(Path(__file__).parent), str(root))
    code = code_for(ns.root)
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                             start_new_session=True, env=os.environ.copy())
    child.stdout.readline()
    tree = [child.pid] + L.children(child.pid)
    os.killpg(child.pid, signal.SIGKILL)
    time.sleep(2)
    out["survivors_after_group_kill"] = [p for p in tree if os.path.exists(f"/proc/{p}") and
                                         L.cmdline(p)]
    after = _snapshot_tree()
    out["writes_outside_namespace_after_kill"] = sorted(x for x in after - before if not x.startswith(str(ns.root)))[:50]
    ns.remove()
    # the same kill with the driver itself given the namespace environment (TMPDIR etc.)
    before = _snapshot_tree()
    ns = L.Namespace()
    child = subprocess.Popen([sys.executable, "-c", code_for(ns.root, driver_tmp=True)], stdout=subprocess.PIPE,
                             text=True, start_new_session=True, env=os.environ.copy())
    child.stdout.readline()
    os.killpg(child.pid, signal.SIGKILL)
    time.sleep(2)
    after = _snapshot_tree()
    out["writes_outside_namespace_after_kill_driver_in_namespace"] = sorted(
        x for x in after - before if not x.startswith(str(ns.root)))[:50]
    out["namespace_files_left_after_kill_driver_in_namespace"] = sum(len(f) for _, _, f in os.walk(ns.root))
    ns.remove()
    # kill only the Python parent: do the driver and browser follow it?
    ns = L.Namespace()
    child = subprocess.Popen([sys.executable, "-c", code_for(ns.root)], stdout=subprocess.PIPE,
                             text=True, start_new_session=True, env=os.environ.copy())
    child.stdout.readline()
    tree = [child.pid] + L.children(child.pid)
    os.kill(child.pid, signal.SIGKILL)
    time.sleep(3)
    out["survivors_after_parent_only_kill"] = [p for p in tree if os.path.exists(f"/proc/{p}") and L.cmdline(p)]
    for p in out["survivors_after_parent_only_kill"]:
        try:
            os.kill(p, signal.SIGKILL)
        except OSError:
            pass
    ns.remove()
    L.save("item2_3_process_files", out)


# 4 (part): egress under an owner-match firewall rule (installed by egress.sh as root around this run)
def item_egress():
    import socket
    out = {}
    proxy = L.LoggingProxy()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns)  # no proxy: direct egress attempt
        pg = b.new_page()
        try:
            pg.goto("http://192.0.2.1/", timeout=6000)
            out["direct_http_without_proxy"] = "navigated"
        except PWError as e:
            out["direct_http_without_proxy"] = "error:" + str(e).splitlines()[0][:70]
        b.close()
        b = _launch(p, ns, proxy={"server": f"http://127.0.0.1:{proxy.port}"})
        pg = b.new_page()
        try:
            pg.goto("http://nb1-egress.invalid/", timeout=6000)
        except PWError as e:
            out["via_loopback_proxy_error"] = str(e).splitlines()[0][:70]
        out["loopback_proxy_saw_request"] = any("nb1-egress.invalid" in x for x in proxy.log)
        b.close()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"x" * 32, ("192.0.2.1", 443))
        out["udp_443_send"] = "sent"
    except OSError as e:
        out["udp_443_send"] = "error:" + e.strerror
    ns.remove()
    L.save("item4_egress_" + os.environ.get("NB1_PHASE", "unset"), out)


# 4 (part): does the browser send QUIC (UDP) datagrams, with and without the proxy setting?
# No HTTP/3 server: a UDP listener on loopback counts the datagrams a forced-QUIC origin produces.
def item_quic():
    import socket
    import threading
    out = {}
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    port = u.getsockname()[1]
    got = []
    def rx():
        u.settimeout(0.5)
        while not stop:
            try:
                got.append(len(u.recvfrom(65535)[0]))
            except OSError:
                pass
    stop = False
    th = threading.Thread(target=rx, daemon=True)
    th.start()
    ns = L.Namespace()
    origin = f"127.0.0.1:{port}"
    with sync_playwright() as p:
        for label, extra in (("no_proxy", {}),
                             ("launch_proxy", {"proxy": {"server": "http://127.0.0.1:%d" % L.LoggingProxy().port,
                                                         "bypass": "<-loopback>"}})):
            n0 = len(got)
            b = _launch(p, ns, args=[f"--origin-to-force-quic-on={origin}", "--enable-quic"], **extra)
            pg = b.new_page()
            try:
                pg.goto(f"https://{origin}/", timeout=5000)
            except PWError as e:
                out[label + "_error"] = str(e).splitlines()[0][:70]
            time.sleep(1)
            out[label + "_udp_datagrams"] = len(got) - n0
            b.close()
    stop = True
    ns.remove()
    L.save("item4_quic", out)


# 4 (part): proxy routing incl. loopback, env proxy variables, service workers, WebSockets
def item_network():
    out = {}
    site, log, srv = L.start_site()
    proxy = L.LoggingProxy()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns, proxy={"server": f"http://127.0.0.1:{proxy.port}", "bypass": "<-loopback>"})
        ctx = b.new_context(service_workers="block")
        pg = ctx.new_page()
        pg.goto(site + "/")
        out["proxy_saw_loopback_with_launch_proxy"] = any(site.split("//")[1] in x for x in proxy.log)
        pg.goto(site + "/sw")
        time.sleep(1)
        out["service_worker_title_when_blocked"] = pg.title()
        out["service_workers_in_context"] = len(ctx.service_workers)
        pg.reload()
        out["service_worker_controller_after_reload_when_blocked"] = pg.evaluate("!!navigator.serviceWorker.controller")
        out["sw_js_fetched_when_blocked"] = "/sw.js" in log
        pg.goto(site + "/ws")
        time.sleep(1)
        out["websocket_title"] = pg.title()
        out["proxy_log_sample"] = proxy.log[:10]
        routed = []
        ctx.route("**/*", lambda r: (routed.append(r.request.url), r.continue_()))
        pg.goto(site + "/")
        out["route_saw_navigation"] = any(u.startswith(site) for u in routed)
        b.close()
    # proxy via environment variables only, loopback target
    proxy2 = L.LoggingProxy()
    ns2 = L.Namespace()
    env = ns2.env() | {"HTTP_PROXY": f"http://127.0.0.1:{proxy2.port}", "HTTPS_PROXY": f"http://127.0.0.1:{proxy2.port}"}
    with sync_playwright() as p:
        b = p.chromium.launch(env=env)
        pg = b.new_page()
        pg.goto(site + "/")
        out["env_proxy_saw_loopback"] = any(site.split("//")[1] in x for x in proxy2.log)
        try:
            pg.goto("http://nb1-env-proxy.invalid/", timeout=5000)
        except PWError as e:
            out["env_proxy_nonloopback_error"] = str(e).splitlines()[0][:80]
        out["env_proxy_saw_nonloopback"] = any("nb1-env-proxy.invalid" in x for x in proxy2.log)
        b.close()
    ns.remove()
    ns2.remove()
    L.save("item4_network", out)


# 5: field metadata, snapshot content, navigation schemes, downloads
def item_content():
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns)
        ctx = b.new_context(accept_downloads=False)
        pg = ctx.new_page()
        pg.goto(site + "/form")
        out["field_metadata"] = pg.eval_on_selector_all(
            "input", "els=>els.map(e=>({id:e.id,type:e.type,autocomplete:e.autocomplete}))")
        snap = pg.locator("body").aria_snapshot()
        out["aria_snapshot_contains_password_value"] = "s3cret-pw" in snap
        out["aria_snapshot_contains_card_value"] = "4111111111111111" in snap
        out["aria_snapshot_marks_password"] = "password" in snap.lower()
        schemes = {}
        for url in ("javascript:document.title='js'", "data:text/html,<title>d</title>", "file:///etc/hostname",
                    "chrome://version", "view-source:" + site + "/", "about:blank"):
            pg = ctx.new_page()
            try:
                pg.goto(url, timeout=5000)
                body = pg.evaluate("document.body ? document.body.innerText.slice(0,40) : ''")
                schemes[url.split(":")[0]] = "navigated:" + pg.url[:40] + " body=" + repr(body)
            except PWError as e:
                schemes[url.split(":")[0]] = "error:" + str(e).splitlines()[0][:80]
        out["engine_goto_by_scheme"] = schemes
        pg = ctx.new_page()
        pg.goto(site + "/download")
        before = sum(len(f) for _, _, f in os.walk(ns.root))
        try:
            with pg.expect_download(timeout=3000) as d:
                pg.click("#d")
            out["download_event"] = "fired"
            out["download_path_error"] = None
            try:
                d.value.path()
            except PWError as e:
                out["download_path_error"] = str(e).splitlines()[0][:100]
        except PWError as e:
            out["download_event"] = "none:" + str(e).splitlines()[0][:60]
        time.sleep(1)
        after = sum(len(f) for _, _, f in os.walk(ns.root))
        out["namespace_files_before_after_download"] = [before, after]
        out["file_bin_requested"] = "/file.bin" in log
        b.close()
    ns.remove()
    L.save("item5_content", out)


# 6: automation transparency
def item_transparency():
    ns = L.Namespace()
    site, log, srv = L.start_site()
    with sync_playwright() as p:
        b = _launch(p, ns)
        pg = b.new_page()
        pg.goto(site + "/probe")
        out = {"navigator_webdriver": pg.evaluate("navigator.webdriver"),
               "user_agent_headless": "Headless" in pg.evaluate("navigator.userAgent")}
        b.close()
    ns.remove()
    L.save("item6_transparency", out)


# 7: cancellation of a busy page
def item_cancellation():
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns)
        pg = b.new_page()
        pg.goto(site + "/busy")
        t = time.monotonic()
        try:
            pg.locator("body").inner_text(timeout=2000)
            out["busy_page_call"] = "returned"
        except Exception as e:  # noqa: BLE001
            out["busy_page_call"] = type(e).__name__
        me = os.getpid()
        renderers = [pid for pid in L.children(me) if "--type=renderer" in " ".join(L.cmdline(pid))]
        pg.close(run_before_unload=False)
        time.sleep(1)
        out["renderers_before_close"] = len(renderers)
        out["renderers_alive_after_page_close"] = sum(os.path.exists(f"/proc/{r}") for r in renderers)
        out["close_seconds"] = round(time.monotonic() - t, 2)
        b.close()
    ns.remove()
    L.save("item7_cancellation", out)


# 8: resources with 1, 2 and 4 instances
def item_resources():
    out = {}
    site, log, srv = L.start_site()
    for n in (1, 2, 4):
        procs = []
        code = (
            "import sys,time;sys.path.insert(0,%r);import nb1lib as L;"
            "from playwright.sync_api import sync_playwright\n"
            "ns=L.Namespace()\n"
            "with sync_playwright() as p:\n b=p.chromium.launch(env=ns.env()); pg=b.new_page(); pg.goto(%r);"
            " print('ready',flush=True); time.sleep(30)\n"
        ) % (str(Path(__file__).parent), site + "/form")
        t = time.monotonic()
        for _ in range(n):
            procs.append(subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                                          start_new_session=True, env=os.environ.copy()))
        for pr in procs:
            pr.stdout.readline()
        start = round(time.monotonic() - t, 2)
        trees = [[pr.pid] + L.children(pr.pid) for pr in procs]
        out[str(n)] = {"start_seconds_all": start,
                       "processes_per_instance": [len(tr) for tr in trees],
                       "rss_mib_per_instance": [round(sum(L.rss_kib(x) for x in tr) / 1024) for tr in trees],
                       "pss_mib_per_instance": [round(sum(L.pss_kib(x) for x in tr) / 1024) for tr in trees],
                       "pss_mib_browser_only": [round(sum(L.pss_kib(x) for x in tr if "headless" in
                                                          " ".join(L.cmdline(x))) / 1024) for tr in trees]}
        for pr in procs:
            os.killpg(pr.pid, signal.SIGKILL)
        time.sleep(2)
    L.save("item8_resources", out)


# 9: G1 baseline: one shared context shares state
def item_g1():
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns)
        ctx = b.new_context()
        a, c = ctx.new_page(), ctx.new_page()
        a.goto(site + "/")
        a.evaluate("document.cookie='who=alice; path=/'")
        c.goto(site + "/")
        shared = c.evaluate("document.cookie")
        ctx2 = b.new_context()
        d = ctx2.new_page()
        d.goto(site + "/")
        separate = d.evaluate("document.cookie")
        b.close()
    ns.remove()
    L.save("item9_g1", {"shared_context_cookie_seen_by_other_page": shared,
                        "separate_context_cookie": separate})


# 12: keys, prompts and every permission-gated capability, probed in the page with and without activation
PROBES = {
    "geolocation": "new Promise((ok,no)=>navigator.geolocation.getCurrentPosition(()=>ok('granted'),e=>no({name:'GeolocationPositionError',message:String(e.code)})))",
    "notifications": "Notification.requestPermission()",
    "camera_microphone": "navigator.mediaDevices.getUserMedia({audio:true,video:true}).then(()=>'stream')",
    "display_capture": "navigator.mediaDevices.getDisplayMedia({video:true}).then(()=>'stream')",
    "clipboard_read": "navigator.clipboard.readText().then(t=>'read:'+t.length)",
    "clipboard_write": "navigator.clipboard.writeText('nb1').then(()=>'written')",
    "midi_sysex": "navigator.requestMIDIAccess({sysex:true}).then(()=>'access')",
    "persistent_storage": "navigator.storage.persist().then(String)",
    "storage_access": "document.requestStorageAccess().then(()=>'granted')",
    "fullscreen": "document.documentElement.requestFullscreen().then(()=>'fullscreen')",
    "pointer_lock": "Promise.resolve(document.body.requestPointerLock()).then(()=>'locked')",
    "keyboard_lock": "navigator.keyboard.lock().then(()=>'locked')",
    "screen_wake_lock": "navigator.wakeLock.request('screen').then(()=>'locked')",
    "idle_detection": "IdleDetector.requestPermission()",
    "local_fonts": "window.queryLocalFonts().then(f=>'fonts:'+f.length)",
    "window_management": "window.getScreenDetails().then(()=>'details')",
    "open_file_picker": "window.showOpenFilePicker().then(()=>'picked')",
    "save_file_picker": "window.showSaveFilePicker().then(()=>'picked')",
    "directory_picker": "window.showDirectoryPicker().then(()=>'picked')",
    "eyedropper": "new EyeDropper().open().then(()=>'colour')",
    "bluetooth": "navigator.bluetooth.requestDevice({acceptAllDevices:true}).then(()=>'device')",
    "usb": "navigator.usb.requestDevice({filters:[]}).then(()=>'device')",
    "hid": "navigator.hid.requestDevice({filters:[]}).then(d=>'devices:'+d.length)",
    "serial": "navigator.serial.requestPort().then(()=>'port')",
    "webauthn_create": "navigator.credentials.create({publicKey:{challenge:new Uint8Array(16),rp:{name:'nb1'},user:{id:new Uint8Array(8),name:'u',displayName:'u'},pubKeyCredParams:[{type:'public-key',alg:-7}],timeout:2000}}).then(()=>'credential')",
    "webauthn_get": "navigator.credentials.get({publicKey:{challenge:new Uint8Array(16),timeout:2000}}).then(()=>'assertion')",
    "password_credential_store": "navigator.credentials.store(new PasswordCredential({id:'u',password:'synthetic-pw'})).then(()=>'stored')",
    "fedcm": "navigator.credentials.get({identity:{providers:[{configURL:location.origin+'/fedcm.json',clientId:'x'}]}}).then(()=>'token')",
    "payment_request": "new PaymentRequest([{supportedMethods:'https://nb1.invalid/pay'}],{total:{label:'t',amount:{currency:'USD',value:'1'}}}).show().then(()=>'paid')",
    "protocol_handler": "Promise.resolve(navigator.registerProtocolHandler('web+nb1', location.origin+'/?%s')).then(()=>'registered')",
    "popup": "Promise.resolve(window.open(location.origin+'/probe')).then(w=>w?'opened':'blocked')",
    "print": "Promise.resolve(window.print()).then(()=>'returned')",
    "web_share": "navigator.share({text:'nb1'}).then(()=>'shared')",
    "contacts": "navigator.contacts.select(['name']).then(()=>'contacts')",
    "nfc": "new NDEFReader().scan().then(()=>'scanning')",
    "sensors": "new Promise((ok,no)=>{const s=new Accelerometer();s.onerror=e=>no(e.error);s.onreading=()=>ok('reading');s.start();})",
    "speech_recognition": "new Promise((ok,no)=>{const r=new (window.SpeechRecognition||webkitSpeechRecognition)();r.onerror=e=>no({name:e.error});r.onstart=()=>ok('started');r.start();})",
    "local_network_access": "fetch('http://192.168.0.1/',{targetAddressSpace:'local'}).then(()=>'fetched')",
}
PERMISSION_NAMES = ["geolocation", "notifications", "camera", "microphone", "clipboard-read", "clipboard-write",
                    "midi", "persistent-storage", "storage-access", "top-level-storage-access", "background-sync",
                    "background-fetch", "periodic-background-sync", "payment-handler", "idle-detection",
                    "local-fonts", "window-management", "screen-wake-lock", "accelerometer", "gyroscope",
                    "magnetometer", "ambient-light-sensor", "nfc", "push", "display-capture", "keyboard-lock",
                    "pointer-lock", "captured-surface-control", "speaker-selection", "local-network-access",
                    "web-app-installation", "fullscreen", "system-wake-lock"]
RUNNER = """async (args) => {
  const [code, ms] = args;
  const t = new Promise(r => setTimeout(() => r({timeout: true}), ms));
  try {
    const v = await Promise.race([ (0, eval)(code), t ]);
    return (v && v.timeout) ? 'timeout' : 'resolved:' + String(v).slice(0, 40);
  } catch (e) { return 'rejected:' + (e && (e.name || e)) + ':' + String(e && e.message || '').slice(0, 60); }
}"""


def _probe_all(pg, site, activated):
    res = {}
    for name, code in PROBES.items():
        print(name, activated, file=sys.stderr, flush=True)
        pg.goto(site + "/probe")
        if activated:  # a real input event first, so the call carries transient user activation
            pg.set_content("<button id=b style='width:200px;height:50px'>go</button>")
            pg.click("#b")
        try:
            res[name] = pg.evaluate(RUNNER, [code, 3000])
        except PWError as e:
            res[name] = "evaluate-error:" + str(e).splitlines()[0][:60]
    return res


def item_prompts():
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        for engine, kw in (("headless_shell", {}), ("chromium_new_headless", {"channel": "chromium"})):
            b = _launch(p, ns, **kw)
            ctx = b.new_context()
            pg = ctx.new_page()
            dialogs, choosers, popups = [], [], []
            pg.on("dialog", lambda d: (dialogs.append(d.type), d.dismiss()))  # a listener must dismiss explicitly
            pg.on("filechooser", lambda fc: choosers.append(fc.is_multiple()))
            ctx.on("page", lambda np: popups.append(np.url))
            r = {"version": b.version}
            pg.goto(site + "/probe")
            r["permission_query"] = pg.evaluate("""async (names) => { const o = {};
                for (const n of names) { try { o[n] = (await navigator.permissions.query({name: n})).state; }
                catch (e) { o[n] = 'unsupported:' + e.name; } } return o; }""", PERMISSION_NAMES)
            r["probe_no_activation"] = _probe_all(pg, site, False)
            r["probe_with_activation"] = _probe_all(pg, site, True)
            # JavaScript dialogs and beforeunload with no handler other than an observer
            pg.goto(site + "/probe")
            r["alert_confirm_prompt"] = pg.evaluate("[alert('a'), confirm('c'), prompt('p','x')].map(String)")
            pg.set_content("<script>onbeforeunload=e=>{e.preventDefault();e.returnValue='x'}</script><button id=b>b</button>")
            pg.click("#b")
            try:
                pg.goto(site + "/")
                r["navigation_after_beforeunload_dismissed"] = "navigated"
            except PWError as e:
                r["navigation_after_beforeunload_dismissed"] = "error:" + str(e).splitlines()[0][:50]
            pg.close(run_before_unload=False)
            pg = ctx.new_page()
            pg.on("dialog", lambda d: (dialogs.append(d.type), d.dismiss()))
            pg.on("filechooser", lambda fc: choosers.append(fc.is_multiple()))
            # file chooser: event only, nothing selected
            pg.goto(site + "/form")
            pg.click("#f")
            r["file_input_files_after_click"] = pg.evaluate("document.getElementById('f').files.length")
            # HTTP authentication with no credentials configured
            try:
                resp = pg.goto(site + "/auth")
                r["http_auth_result"] = "status:" + str(resp.status if resp else None)
            except PWError as e:
                r["http_auth_result"] = "error:" + str(e).splitlines()[0][:70]
            r["dialogs_seen"], r["file_choosers_seen"], r["popups_seen"] = dialogs, choosers, popups
            out[engine] = r
            b.close()
    ns.remove()
    L.save("item12_prompts", out)


# 12 (part): does an explicit CDP deny hold for the permission names the build knows?
def item_deny():
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        for engine, kw in (("headless_shell", {}), ("chromium_new_headless", {"channel": "chromium"})):
            ctx = p.chromium.launch_persistent_context(str(ns.root / "profile" / engine), env=ns.env(), **kw)
            cdp = ctx.browser.new_browser_cdp_session() if ctx.browser else None
            setp = {}
            for n in PERMISSION_NAMES:
                desc = {"name": n}
                if n == "midi":
                    desc["sysex"] = True
                try:
                    (cdp or ctx.new_cdp_session(ctx.pages[0])).send(
                        "Browser.setPermission", {"permission": desc, "setting": "denied"})
                    setp[n] = "set"
                except PWError as e:
                    setp[n] = "error:" + str(e).splitlines()[0][-60:]
            pg = ctx.pages[0] if ctx.pages else ctx.new_page()
            pg.on("dialog", lambda d: d.dismiss())
            pg.goto(site + "/probe")
            r = {"set_permission": setp}
            r["permission_query"] = pg.evaluate("""async (names) => { const o = {};
                for (const n of names) { try { o[n] = (await navigator.permissions.query({name: n})).state; }
                catch (e) { o[n] = 'unsupported:' + e.name; } } return o; }""", PERMISSION_NAMES)
            r["probe_with_activation"] = _probe_all(pg, site, True)
            out[engine] = r
            ctx.close()
    ns.remove()
    L.save("item12_deny", out)


# 3 + 5 (part): cookie and password storage in a persistent profile; snapshot size by depth
def item_storage():
    import sqlite3
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        for engine, kw in (("headless_shell", {}), ("chromium_new_headless", {"channel": "chromium"})):
            prof = ns.root / "profile" / engine
            ctx = p.chromium.launch_persistent_context(str(prof), env=ns.env(), **kw)
            pg = ctx.pages[0] if ctx.pages else ctx.new_page()
            pg.goto(site + "/probe")
            pg.evaluate("document.cookie='nb1cookie=synthetic-cookie-value; max-age=3600; path=/'")
            pg.set_content("<button id=b>b</button>")
            pg.click("#b")
            stored = pg.evaluate(RUNNER, ["navigator.credentials.store(new PasswordCredential({id:'u',"
                                          "password:'synthetic-pw'})).then(()=>'stored')", 3000])
            if engine == "headless_shell":
                pg.goto(site + "/form")
                out["snapshot_ai_mode_contains_password_value"] = "s3cret-pw" in pg.locator("body").aria_snapshot(mode="ai")
                pg.goto(site + "/probe")
                nested = "".join("<ul><li>item %d" % i for i in range(8)) + "</li></ul>" * 8
                pg.set_content("<main>" + nested * 20 + "</main>")
                full = pg.locator("body").aria_snapshot()
                out["snapshot_bytes_by_depth"] = {str(d): len(pg.locator("body").aria_snapshot(depth=d).encode())
                                                  for d in (1, 2, 4)} | {"full": len(full.encode())}
            ctx.close()
            r = {"credential_store": stored, "files": {}}
            for name in ("Cookies", "Login Data"):
                f = prof / "Default" / name
                if not f.exists():
                    r["files"][name] = "absent"
                    continue
                raw = f.read_bytes()
                con = sqlite3.connect(f"file:{f}?mode=ro", uri=True)
                if name == "Cookies":
                    rows = con.execute("select name, length(value), length(encrypted_value), "
                                       "substr(encrypted_value,1,3) in (x'763130', x'763131') from cookies").fetchall()
                    r["files"][name] = {"rows": [{"name": a, "plain_len": b, "encrypted_len": c,
                                                  "v10_or_v11_prefix": bool(d)} for a, b, c, d in rows],
                                        "plaintext_value_in_file": b"synthetic-cookie-value" in raw}
                else:
                    # only a count and whether stored values carry an encryption prefix; never any value bytes
                    count, prefixed = con.execute("select count(*), sum(substr(password_value,1,3) in "
                                                  "(x'763130', x'763131')) from logins").fetchone()
                    r["files"][name] = {"row_count": count, "rows_with_v10_or_v11_prefix": prefixed or 0,
                                        "plaintext_password_in_file": b"synthetic-pw" in raw}
                con.close()
            out[engine] = r
    ns.remove()
    L.save("item3_storage", out)


# 12 (part): the same probes with Chromium switches that may suppress what CDP cannot deny
DENY_SWITCHES = ["--deny-permission-prompts", "--block-new-web-contents", "--disable-features=FedCm,WebAuthentication"]


def item_switches():
    out = {"switches": DENY_SWITCHES}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        for engine, kw in (("headless_shell", {}), ("chromium_new_headless", {"channel": "chromium"})):
            b = _launch(p, ns, args=DENY_SWITCHES, **kw)
            ctx = b.new_context()
            pg = ctx.new_page()
            pg.on("dialog", lambda d: d.dismiss())
            out[engine] = _probe_all(pg, site, True)
            b.close()
    ns.remove()
    L.save("item12_switches", out)


# 5 (part): does a refused download write anywhere? Driver with the default environment, then with the
# namespace environment; every writable root and the namespace are scanned for new paths and for the body.
def _scan(roots):
    found = {}
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            for n in dirnames + filenames:
                pth = os.path.join(dirpath, n)
                try:
                    found[pth] = os.path.getsize(pth) if os.path.isfile(pth) else -1
                except OSError:
                    pass
    return found


def _download_case(driver_in_namespace):
    site, log, srv = L.start_site()
    ns = L.Namespace()
    roots = ["/tmp", "/var/tmp", "/dev/shm", os.path.expanduser("~")]
    saved_env = dict(os.environ)
    if driver_in_namespace:
        os.environ.update(ns.env())
    before = _scan(roots)
    r = {}
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(env=ns.env())
            ctx = b.new_context(accept_downloads=False)
            pg = ctx.new_page()
            pg.goto(site + "/download")
            with pg.expect_download(timeout=3000):
                pg.click("#d")
            time.sleep(1)
            during = _scan(roots + [str(ns.root)])
            r["new_paths_during_outside_namespace"] = sorted(x for x in set(during) - set(before)
                                                             if not x.startswith(str(ns.root)))[:40]
            body_files = []
            for pth, size in during.items():
                if size == 1024:
                    try:
                        with open(pth, "rb") as f:
                            if f.read() == b"x" * 1024:
                                body_files.append(pth)
                    except OSError:
                        pass
            r["files_with_download_body_during"] = body_files
            r["request_sent"] = "/file.bin" in log
            b.close()
        after = _scan(roots)
        r["new_paths_after_close_outside_namespace"] = sorted(x for x in set(after) - set(before)
                                                              if not x.startswith(str(ns.root)))[:40]
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        srv.shutdown()
        ns.remove()
    return r


def item_download():
    L.save("item5_download", {"driver_default_env": _download_case(False),
                              "driver_in_namespace": _download_case(True),
                              "scanned_roots": ["/tmp", "/var/tmp", "/dev/shm", "HOME", "namespace"]})


# 12 (part): a second --disable-features switch: does Playwright's own list still apply?
def _default_disable_features(p, ns):
    b = _launch(p, ns)
    b.new_page().goto("about:blank")
    val = None
    for x in L.children(os.getpid()):
        c = L.cmdline(x)
        if c and c[0].endswith("chrome-headless-shell"):
            vals = [a.split("=", 1)[1] for a in c if a.startswith("--disable-features=")]
            val = vals[-1] if vals else None
            break
    b.close()
    return val


def item_features():
    out = {}
    site, log, srv = L.start_site()
    port = site.rsplit(":", 1)[1]
    ns = L.Namespace()
    with sync_playwright() as p:
        default = _default_disable_features(p, ns)
        out["playwright_default_disables_ThirdPartyStoragePartitioning"] = "ThirdPartyStoragePartitioning" in (default or "")
        for label, args in (("default", []), ("extra_switch_FedCm", ["--disable-features=FedCm"]),
                            ("merged_list_plus_FedCm", ["--disable-features=" + default + ",FedCm"])):
            b = _launch(p, ns, args=args)
            ctx = b.new_context()
            pg = ctx.new_page()
            pg.goto(f"http://127.0.0.1:{port}/tp-top")
            pg.wait_for_function("document.title==='tp-loaded'", timeout=5000)
            pg.goto(f"http://localhost:{port}/tp-read")
            out[label] = {"top_level_localhost_sees_frame_storage": pg.title() == "tp:set-in-frame",
                          "fedcm_api_present": pg.evaluate("'IdentityCredential' in window")}
            b.close()
    ns.remove()
    L.save("item12_features", out)


# 12 (part): CDP deny scoped to one new browser context, and isolation from a second context
def item_deny_context():
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        for engine, kw in (("headless_shell", {}), ("chromium_new_headless", {"channel": "chromium"})):
            b = _launch(p, ns, **kw)
            cdp = b.new_browser_cdp_session()
            ids0 = set(cdp.send("Target.getBrowserContexts")["browserContextIds"])
            ctx = b.new_context()
            ids1 = set(cdp.send("Target.getBrowserContexts")["browserContextIds"])
            new_ids = sorted(ids1 - ids0)
            other = b.new_context()
            setp = {}
            for n in PERMISSION_NAMES:
                desc = {"name": n, "sysex": True} if n == "midi" else {"name": n}
                try:
                    cdp.send("Browser.setPermission", {"permission": desc, "setting": "denied",
                                                       "browserContextId": new_ids[0]})
                    setp[n] = "set"
                except PWError as e:
                    setp[n] = "error:" + str(e).splitlines()[0][-60:]
            q = """async (names) => { const o = {};
                for (const n of names) { try { o[n] = (await navigator.permissions.query({name: n})).state; }
                catch (e) { o[n] = 'unsupported:' + e.name; } } return o; }"""
            pg = ctx.new_page()
            pg.on("dialog", lambda d: d.dismiss())
            pg.goto(site + "/probe")
            po = other.new_page()
            po.goto(site + "/probe")
            r = {"context_ids_found": len(new_ids), "set_permission": setp,
                 "denied_context_query": pg.evaluate(q, PERMISSION_NAMES),
                 "other_context_query": po.evaluate(q, PERMISSION_NAMES),
                 "denied_context_probe_with_activation": _probe_all(pg, site, True)}
            out[engine] = r
            b.close()
    ns.remove()
    L.save("item12_deny_context", out)


KEYS = ["Enter", "Tab", "Shift+Tab", "Escape", "Backspace", "Delete", "Space", "ArrowUp", "ArrowDown",
        "ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown"]
EXCLUDED = ["F5", "Control+r", "Control+l", "Control+t", "Control+w", "Alt+ArrowLeft", "Control+a", "Control+c",
            "Control+v", "Meta+v", "F12", "Control+Shift+i", "Control+p", "Control+s", "F11"]


def item_keys():
    out = {}
    site, log, srv = L.start_site()
    ns = L.Namespace()
    with sync_playwright() as p:
        b = _launch(p, ns)
        ctx = b.new_context()
        pg = ctx.new_page()
        allowed = {}
        for k in KEYS:
            pg.goto(site + "/probe")
            pg.set_content("<textarea id=t>ab\ncd</textarea><input id=i>"
                           "<script>window.ev=[];addEventListener('keydown',e=>ev.push(e.key),true)</script>")
            pg.focus("#t")
            pg.keyboard.press(k)
            allowed[k] = {"events": pg.evaluate("ev"), "active": pg.evaluate("document.activeElement.id")}
        out["allowlisted"] = allowed
        excluded = {}
        for k in EXCLUDED:
            pg.goto(site + "/")
            pg.goto(site + "/probe")
            pg.set_content("<input id=i value=synthetic><script>window.ev=[];addEventListener('keydown',"
                           "e=>ev.push(e.key),true);window.marker=1</script>")
            pg.focus("#i")
            pages_before = len(ctx.pages)
            try:
                pg.keyboard.press(k)
                time.sleep(0.5)
                excluded[k] = {"events": pg.evaluate("ev"),
                               "page_reloaded_or_navigated": pg.evaluate("typeof window.marker") != "number",
                               "url": pg.url[len(site):], "new_pages": len(ctx.pages) - pages_before,
                               "input_value": pg.evaluate("document.getElementById('i').value")}
            except PWError as e:
                excluded[k] = "error:" + str(e).splitlines()[0][:60]
        out["excluded_combinations"] = excluded
        b.close()
    ns.remove()
    L.save("item12_keys", out)


# 1: provenance of the pinned build actually used
def item_provenance():
    import hashlib
    import importlib.metadata as md
    out = {}
    with sync_playwright() as p:
        b = p.chromium.launch()
        out["browser_version"] = b.version
        out["executable_path_property"] = p.chromium.executable_path
        out["binary_launched_by_default"] = sorted({L.cmdline(x)[0] for x in L.children(os.getpid())
                                                     if L.cmdline(x) and "chrom" in L.cmdline(x)[0]})
        b.close()
    def h(path):
        d = hashlib.sha256()
        with open(path, "rb") as f:
            for blk in iter(lambda: f.read(1 << 20), b""):
                d.update(blk)
        return d.hexdigest()
    import playwright
    drv = Path(playwright.__file__).parent / "driver"
    out["packages"] = {n: md.version(n) for n in ("playwright", "greenlet", "pyee")}
    out["sha256"] = {
        "driver/node": h(drv / "node"),
        "driver/package/package.json": h(drv / "package" / "package.json"),
    }
    bp = Path(os.environ["PLAYWRIGHT_BROWSERS_PATH"])
    for rel in ("chromium_headless_shell-1260/chrome-headless-shell-linux64/chrome-headless-shell",
                "chromium-1260/chrome-linux64/chrome", "ffmpeg-1013/ffmpeg-linux"):
        if (bp / rel).exists():
            out["sha256"][rel] = h(bp / rel)
    out["browsers_dir"] = sorted(os.listdir(os.environ["PLAYWRIGHT_BROWSERS_PATH"]))
    out["driver_package_version"] = __import__("json").loads((drv / "package" / "package.json").read_text())["version"]
    L.save("item1_provenance", out)


if __name__ == "__main__":
    {"process_files": item_process_files, "network": item_network, "content": item_content,
     "transparency": item_transparency, "cancellation": item_cancellation,
     "resources": item_resources, "egress": item_egress, "quic": item_quic, "prompts": item_prompts,
     "keys": item_keys, "download": item_download, "features": item_features,
     "deny_context": item_deny_context, "switches": item_switches, "storage": item_storage, "deny": item_deny, "provenance": item_provenance, "g1": item_g1}[sys.argv[1]]()
