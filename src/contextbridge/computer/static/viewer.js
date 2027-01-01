// The remote desktop viewer (docs/remote-desktop-design.md). Served by the device itself over Tailscale.
'use strict';
(() => {
  const $ = id => document.getElementById(id);
  // The ticket arrives after the '#', which browsers don't send anywhere. Take it out of the address at once.
  let secret = location.hash.slice(1), kind = 'ticket';
  history.replaceState(null, '', location.pathname);

  const canvas = $('screen'), context = canvas.getContext('2d', {alpha: false, desynchronized: true});
  const ROUTES = {direct: 'Direct', peer_relay: 'Peer relay', derp: 'DERP', unknown: 'Finding a route'};
  const ENDED = {
    other_machine: 'This computer isn’t trusted under the Tailscale name it is using now. Sign in to the ContextBridge dashboard again and connect from there; it will be trusted under this name too.',
    same_computer: 'This is the computer you are using now. Connect to it from another one.',
    stop_button: 'Someone at the device stopped the session.', hotkey: 'Someone at the device stopped the session.',
    locked: 'The device was locked.', session_changed: 'Someone else signed in at the device.', expired: 'The time is up.',
    disconnected: 'Disconnected.', signed_out: 'You signed out of ContextBridge.', viewer_left: 'The connection was lost.',
    gateway_lost: 'The device lost its ContextBridge gateway, so the session ended.', agent_stopped: 'ContextBridge stopped on the device.',
    capture_stopped: 'The device could not go on capturing its screen.', banner_closed: 'The notice on the device was closed.',
  };
  const RETURNING = ' Going back to your computers…', READ_SECONDS = 6;
  let socket = null, decoder = null, codec = '', bytes = 0, drawn = 0, over = false, retryUntil = 0, left = 0, live = false;
  let control = false, aim = null, by = null, aimed = false, hover = false;
  // Locking the mouse: asked for; whether the program on the device shows a pointer; whether it has hidden it since.
  let locking = false, asking = false, shown = true, hidden = false;

  const note = text => { $('note').textContent = text || ''; $('note').hidden = !text; };
  const say = message => { if (socket && socket.readyState === 1) socket.send(JSON.stringify(message)); };

  // The codec string comes from the stream's own sequence header, so any resolution works.
  const codecOf = data => {
    for (let i = 0; i + 7 < data.length; i++) {
      if (data[i] === 0 && data[i + 1] === 0 && data[i + 2] === 1 && (data[i + 3] & 31) === 7) {
        return 'avc1.' + [data[i + 4], data[i + 5], data[i + 6]].map(b => b.toString(16).padStart(2, '0')).join('');
      }
    }
    return '';
  };

  const draw = frame => {
    if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
      canvas.width = frame.displayWidth;
      canvas.height = frame.displayHeight;
    }
    context.drawImage(frame, 0, 0);
    const taken = frame.timestamp;
    frame.close();
    drawn++;
    if (!live) { live = true; note(''); }
    say({type: 'shown', t: taken});
  };

  const decode = message => {
    const view = new DataView(message), key = view.getUint8(0) === 1, data = new Uint8Array(message, 9);
    bytes += message.byteLength;
    if (key) {
      const found = codecOf(data);
      if (!decoder || decoder.state !== 'configured' || (found && found !== codec)) {
        if (decoder && decoder.state !== 'closed') decoder.close();
        codec = found;
        decoder = new VideoDecoder({output: draw, error: () => say({type: 'keyframe'})});
        decoder.configure({codec, optimizeForLatency: true});
      }
    } else if (!decoder || decoder.state !== 'configured') {
      return;
    }
    decoder.decode(new EncodedVideoChunk({type: key ? 'key' : 'delta', timestamp: Number(view.getBigUint64(1)), data}));
  };

  // ---- mouse and keyboard, when the device allows them. The device checks every message again itself.
  const PAUSED = {
    person: 'Paused: someone is using the device', prompt: 'Paused: the device is asking about an AI request',
    administrator: 'This window runs as administrator, so it can’t be controlled',
  };
  const mode = state => {
    const paused = PAUSED[state];
    $('mode').textContent = control ? paused || 'You have control' : 'View only';
    $('mode').classList.toggle('control', control && !paused);
    $('mode').classList.toggle('paused', control && !!paused);
  };
  const take = on => {
    control = on;
    mode('ok');
    if (!on) unlock();
    $('win').hidden = $('type').hidden = $('lock').hidden = !on;
    canvas.classList.toggle('control', on);
    canvas.tabIndex = on ? 0 : -1;
    if (on) canvas.focus({preventScroll: true}); else { canvas.style.cursor = ''; $('ghost').hidden = true; $('typing').hidden = true; }
  };
  // The picture may be letterboxed inside the canvas element; positions are fractions of the picture.
  const picture = () => {
    const box = canvas.getBoundingClientRect(), scale = Math.min(box.width / canvas.width, box.height / canvas.height);
    const width = canvas.width * scale, height = canvas.height * scale;
    return {left: box.left + (box.width - width) / 2, top: box.top + (box.height - height) / 2, width, height};
  };
  const place = event => {
    const p = picture();
    return {x: (event.clientX - p.left) / p.width, y: (event.clientY - p.top) / p.height};
  };
  const clamp = value => Math.min(1, Math.max(0, value));
  const inside = at => at.x >= 0 && at.x <= 1 && at.y >= 0 && at.y <= 1;
  const dragging = event => canvas.hasPointerCapture(event.pointerId);
  const locked = () => document.pointerLockElement === canvas;
  const flush = () => {
    if (aim) say({type: 'move', ...aim});
    if (by && (by.x || by.y)) say({type: 'by', ...by});
    aim = by = null;
  };
  const soon = () => { if (!aimed) { aimed = true; requestAnimationFrame(() => { aimed = false; flush(); }); } };
  // The mouse's own steps where the browser offers them, else as this computer speeds them up.
  const lock = async () => {
    if (asking || locked()) return;
    asking = true;
    try { await canvas.requestPointerLock({unadjustedMovement: true}); }
    catch { await Promise.resolve(canvas.requestPointerLock()).catch(() => {}); }  // refused: the next click or key asks again
    asking = false;
    if (!locking && locked()) document.exitPointerLock();  // given up while it was being granted
  };
  const unlock = () => { locking = false; if (locked()) document.exitPointerLock(); };
  const point = message => {
    if (!control) return;
    canvas.style.cursor = message.shape;
    const before = shown;
    shown = message.shape !== 'none';
    // While locked, follow the program: when it takes its pointer back for a menu, so do you, until it hides it again.
    if (locking && !shown) { hidden = true; lock(); }
    else if (locking && !before && hidden && locked()) document.exitPointerLock();
    // Your own pointer already shows where you are; mark the device's only when someone there moves it.
    const p = picture(), stage = $('stage').getBoundingClientRect(), ghost = $('ghost');
    ghost.hidden = !shown || (hover && !locked()) || !inside(message);
    ghost.style.left = `${p.left - stage.left + message.x * p.width}px`;
    ghost.style.top = `${p.top - stage.top + message.y * p.height}px`;
  };
  const monitors = (shown, count) => {
    const list = $('monitor');
    $('which').hidden = count < 2;
    if (list.options.length !== count) list.replaceChildren(...Array.from({length: count}, (_, i) => new Option(String(i + 1), i)));
    list.value = shown;
  };

  canvas.addEventListener('pointermove', event => {
    if (!control) return;
    if (locked()) {
      by = {x: (by ? by.x : 0) + event.movementX, y: (by ? by.y : 0) + event.movementY};
      return soon();
    }
    const at = place(event);
    hover = inside(at);
    if (hover) $('ghost').hidden = true;
    if (!hover && !dragging(event)) return;
    aim = {x: clamp(at.x), y: clamp(at.y)};
    soon();
  });
  canvas.addEventListener('pointerleave', () => { hover = false; });
  canvas.addEventListener('pointerdown', event => {
    if (locking && !shown) lock();
    if (!control || locked() || !inside(place(event))) return;
    canvas.focus({preventScroll: true});
    canvas.setPointerCapture(event.pointerId);  // no preventDefault here: it would stop the mouse events below
  });
  // Mouse events rather than pointer events for buttons: a second button pressed during a drag gets its own.
  canvas.addEventListener('mousedown', event => {
    const at = place(event);
    if (!control || !(locked() || inside(at))) return;
    event.preventDefault();
    if (locked()) {
      flush();
      return say({type: 'button', button: event.button, down: true, here: true});
    }
    aim = null;
    say({type: 'button', button: event.button, down: true, ...at});
  });
  window.addEventListener('mouseup', event => {
    if (!control) return;
    if (event.target === canvas) event.preventDefault();
    flush();
    say({type: 'button', button: event.button, down: false});
  });
  canvas.addEventListener('contextmenu', event => { if (control) event.preventDefault(); });
  canvas.addEventListener('wheel', event => {
    if (!control) return;
    event.preventDefault();
    flush();
    // wheelDelta is in Windows' own units, 120 a notch, whatever the zoom; Firefox-style line steps are the fallback.
    if (event.wheelDeltaY !== undefined) say({type: 'wheel', x: -event.wheelDeltaX, y: event.wheelDeltaY});
    else say({type: 'wheel', x: event.deltaX * 40, y: -event.deltaY * 40});
  }, {passive: false});
  canvas.addEventListener('keydown', event => {
    if (!control || event.isComposing) return;
    event.preventDefault();
    if (locking && !shown) lock();
    if (event.code) say({type: 'key', code: event.code, down: true});
    else if (event.key.length === 1) say({type: 'text', text: event.key});
  });
  canvas.addEventListener('keyup', event => {
    if (!control || !event.code) return;
    event.preventDefault();
    say({type: 'key', code: event.code, down: false});
  });
  const letGo = () => { if (control) { aim = by = null; say({type: 'release'}); } };
  canvas.addEventListener('blur', letGo);
  window.addEventListener('blur', letGo);
  document.addEventListener('visibilitychange', () => { if (document.hidden) letGo(); });
  $('win').onclick = () => { for (const down of [true, false]) say({type: 'key', code: 'MetaLeft', down}); canvas.focus({preventScroll: true}); };
  $('type').onclick = () => { $('typing').hidden = !$('typing').hidden; if (!$('typing').hidden) $('text').focus(); };
  $('typing').onsubmit = event => { event.preventDefault(); say({type: 'text', text: $('text').value}); $('text').value = ''; };
  $('monitor').onchange = () => { say({type: 'monitor', t: Number($('monitor').value)}); if (control) canvas.focus({preventScroll: true}); };

  const slow = (id, on) => $(id).classList.toggle('slow', on);
  const hear = message => {
    if (message.type === 'welcome') {
      secret = message.resume; kind = 'resume'; left = message.seconds;
      $('device').textContent = message.device;
      document.title = `${message.device} · ContextBridge`;
      note(live ? '' : 'Connected. Waiting for the first picture…');
      take(message.control === true);
    } else if (message.type === 'stats') {
      left = message.seconds;
      $('route').textContent = ROUTES[message.route] + (message.region ? ` (${message.region.toUpperCase()})` : '');
      slow('route', message.route === 'derp');
      if (message.latency_ms !== null) {
        $('latency').textContent = `${Math.round(message.latency_ms)} ms`;
        slow('latency', message.latency_ms > 150);
      }
      if (control) mode(message.input);
    } else if (message.type === 'pointer') {
      point(message);
    } else if (message.type === 'capture') {
      if (message.ok) monitors(message.monitor, message.monitors);
      note(message.ok ? '' : 'Windows is asking for administrator approval, or the screen is changing. It can’t be shown until that ends.');
    } else if (message.type === 'pong') {
      say({type: 'rtt', t: performance.now() - message.t});
    }
  };

  const finish = text => { take(false); over = true; note(text); $('bye').disabled = true; for (const id of ['route', 'latency', 'bitrate', 'fps', 'left']) $(id).textContent = '–'; };

  // To the page this one was opened from: "My computers", or "Devices" when signed in. Not a link there: the visit would
  // start on this site, and browsers then leave out the dashboard's cookie. In a tab without that page nothing happens.
  let leaving = false;
  const goBack = (seconds = 0) => {
    if (leaving) return;
    leaving = true;
    setTimeout(() => history.back(), seconds * 1000);
  };

  const connect = () => {
    const mine = socket = new WebSocket(`wss://${location.host}/stream`);
    mine.binaryType = 'arraybuffer';
    mine.onopen = () => mine.send(JSON.stringify({type: kind, secret}));
    mine.onmessage = event => {
      if (mine !== socket) return;
      retryUntil = 0;
      if (typeof event.data === 'string') hear(JSON.parse(event.data)); else decode(event.data);
    };
    mine.onclose = event => {
      if (mine !== socket || over) return;
      if (event.code === 4000) {
        const asked = event.reason === 'disconnected';
        finish((ENDED[event.reason] || `The session ended: ${event.reason}.`) + (asked || history.length < 2 ? '' : RETURNING));
        return goBack(asked ? 0 : READ_SECONDS);
      }
      if (event.code === 4001) return finish('This link was already used or has expired. Connect again from the ContextBridge dashboard.');
      if (event.code === 4002) return finish('This session continues in another window.');
      if (kind !== 'resume') return finish('Could not connect to the device over Tailscale. Connect again from the ContextBridge dashboard.');
      retryUntil = retryUntil || performance.now() + 9000;
      if (performance.now() > retryUntil) {
        finish(ENDED.viewer_left + (history.length < 2 ? '' : RETURNING));
        return goBack(READ_SECONDS);
      }
      note('Connection lost. Reconnecting…');
      live = false;
      setTimeout(connect, 500);
    };
  };

  setInterval(() => {
    if (over) return;
    $('bitrate').textContent = `${(bytes * 8 / 1e6).toFixed(1)} Mbit/s`;
    $('fps').textContent = String(drawn);
    left = Math.max(0, left - 1);
    $('left').textContent = left >= 60 ? `${Math.round(left / 60)} min` : `${left} s`;
    bytes = drawn = 0;
    say({type: 'ping', t: performance.now()});
  }, 1000);

  $('bye').onclick = () => {
    say({type: 'bye'});
    finish(ENDED.disconnected);
    // Once the device has closed it, so that the message arrives and you can connect again at once; or soon anyway.
    if (socket && socket.readyState < 2) socket.onclose = () => goBack();
    setTimeout(goBack, 3000);
  };
  // In full screen, Edge and Chrome also pass on Alt+Tab, Ctrl+W and the Windows key. Hold Esc to leave.
  const fill = async () => {
    if (!document.fullscreenElement) await $('stage').requestFullscreen();
    if (!control) return;
    canvas.focus({preventScroll: true});
    if (navigator.keyboard && navigator.keyboard.lock) await navigator.keyboard.lock().catch(() => {});
  };
  $('full').onclick = () => document.fullscreenElement ? document.exitFullscreen() : fill();
  $('lock').onclick = async () => {
    locking = true; hidden = !shown;
    await lock();  // first: going full screen uses up the click, and without one the browser refuses
    if (locking) await fill().catch(() => {});  // it stays locked in the window too
  };
  document.addEventListener('fullscreenchange', () => { if (!document.fullscreenElement) unlock(); });
  document.addEventListener('pointerlockchange', () => {
    by = null;
    if (locked()) return void ($('ghost').hidden = true);
    letGo();
    // Lost while the program still hides its pointer: you left (Esc, another window), so it stays off.
    if (!shown || !hidden) locking = false;
  });

  if (!('VideoDecoder' in window)) finish('This browser can’t show the stream. Use a current Edge, Chrome or Safari.');
  else if (!secret) finish('Open this page from the ContextBridge dashboard: choose Connect on the device.');
  else connect();
})();
