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
    stop_button: 'Someone at the device stopped the session.', hotkey: 'Someone at the device stopped the session.',
    locked: 'The device was locked.', session_changed: 'Someone else signed in at the device.', expired: 'The time is up.',
    disconnected: 'Disconnected.', signed_out: 'You signed out of ContextBridge.', viewer_left: 'The connection was lost.',
    gateway_lost: 'The device lost its ContextBridge gateway, so the session ended.', agent_stopped: 'ContextBridge stopped on the device.',
    capture_stopped: 'The device could not go on capturing its screen.', banner_closed: 'The notice on the device was closed.',
  };
  let socket = null, decoder = null, codec = '', bytes = 0, drawn = 0, over = false, retryUntil = 0, left = 0, live = false;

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

  const slow = (id, on) => $(id).classList.toggle('slow', on);
  const hear = message => {
    if (message.type === 'welcome') {
      secret = message.resume; kind = 'resume'; left = message.seconds;
      $('device').textContent = message.device;
      document.title = `${message.device} · ContextBridge`;
      note(live ? '' : 'Connected. Waiting for the first picture…');
    } else if (message.type === 'stats') {
      left = message.seconds;
      $('route').textContent = ROUTES[message.route] + (message.region ? ` (${message.region.toUpperCase()})` : '');
      slow('route', message.route === 'derp');
      if (message.latency_ms !== null) {
        $('latency').textContent = `${Math.round(message.latency_ms)} ms`;
        slow('latency', message.latency_ms > 150);
      }
    } else if (message.type === 'capture') {
      note(message.ok ? '' : 'Windows is asking for administrator approval, or the screen is changing. It can’t be shown until that ends.');
    } else if (message.type === 'pong') {
      say({type: 'rtt', t: performance.now() - message.t});
    }
  };

  const finish = text => { over = true; note(text); $('bye').disabled = true; for (const id of ['route', 'latency', 'bitrate', 'fps', 'left']) $(id).textContent = '–'; };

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
      if (event.code === 4000) return finish(ENDED[event.reason] || `The session ended: ${event.reason}.`);
      if (event.code === 4001) return finish('This link was already used or has expired. Connect again from the ContextBridge dashboard.');
      if (event.code === 4002) return finish('This session continues in another window.');
      if (kind !== 'resume') return finish('Could not connect to the device over Tailscale. Connect again from the ContextBridge dashboard.');
      retryUntil = retryUntil || performance.now() + 9000;
      if (performance.now() > retryUntil) return finish(ENDED.viewer_left);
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

  $('bye').onclick = () => { say({type: 'bye'}); finish(ENDED.disconnected); };
  $('full').onclick = () => document.fullscreenElement ? document.exitFullscreen() : $('stage').requestFullscreen();

  if (!('VideoDecoder' in window)) finish('This browser can’t show the stream. Use a current Edge, Chrome or Safari.');
  else if (!secret) finish('Open this page from the ContextBridge dashboard: choose Connect on the device.');
  else connect();
})();
