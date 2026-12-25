// ContextBridge dashboard: chunked, SHA-256-verified, resumable uploads for the Files page.
//
// The device does the real work (upload_begin / upload_chunk / upload_commit, see computer/transfer.py);
// this script slices the chosen file, hashes it as it goes, and sends one chunk per request. Nothing is
// placed on the device until every byte has arrived and the device has checked the whole file's SHA-256.
//
// Resuming: each unfinished upload is remembered in localStorage (device, folder, file name, size and
// modification time, transfer id; never file contents). Choosing the same file again in the same folder
// continues from what the device already has. Browsers cannot keep a file open across page loads, so the
// file has to be chosen again.
"use strict";

(function () {
  // ---------------------------------------------------------------- SHA-256, incremental
  // WebCrypto's digest() needs the whole input at once, so it cannot hash a file larger than memory.
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  class Sha256 {
    constructor() {
      this.h = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
      ]);
      this.w = new Uint32Array(64);
      this.buf = new Uint8Array(64);
      this.bufLen = 0;
      this.length = 0; // bytes hashed so far
    }

    update(data) {
      let i = 0;
      this.length += data.length;
      if (this.bufLen > 0) {
        const take = Math.min(64 - this.bufLen, data.length);
        this.buf.set(data.subarray(0, take), this.bufLen);
        this.bufLen += take;
        i = take;
        if (this.bufLen < 64) return this;
        this.block(this.buf, 0);
        this.bufLen = 0;
      }
      for (; i + 64 <= data.length; i += 64) this.block(data, i);
      if (i < data.length) {
        this.buf.set(data.subarray(i), 0);
        this.bufLen = data.length - i;
      }
      return this;
    }

    block(d, o) {
      const w = this.w;
      for (let t = 0; t < 16; t++) {
        const j = o + 4 * t;
        w[t] = (d[j] << 24) | (d[j + 1] << 16) | (d[j + 2] << 8) | d[j + 3];
      }
      for (let t = 16; t < 64; t++) {
        const x = w[t - 15];
        const y = w[t - 2];
        const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
      }
      const h = this.h;
      let a = h[0], b = h[1], c = h[2], e = h[4], f = h[5], g = h[6], dd = h[3], hh = h[7];
      for (let t = 0; t < 64; t++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K[t] + w[t]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        hh = g; g = f; f = e; e = (dd + t1) | 0; dd = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + dd) | 0;
      h[4] = (h[4] + e) | 0; h[5] = (h[5] + f) | 0; h[6] = (h[6] + g) | 0; h[7] = (h[7] + hh) | 0;
    }

    hex() {
      const bits = this.length * 8;
      const pad = new Uint8Array(((this.bufLen < 56 ? 56 : 120) - this.bufLen) + 8);
      pad[0] = 0x80;
      const view = new DataView(pad.buffer);
      view.setUint32(pad.length - 8, Math.floor(bits / 0x100000000));
      view.setUint32(pad.length - 4, bits >>> 0);
      const saved = this.length;
      this.update(pad);
      this.length = saved;
      return Array.from(this.h, (v) => (v >>> 0).toString(16).padStart(8, "0")).join("");
    }
  }

  async function chunkHash(bytes) {
    if (window.crypto && crypto.subtle && window.isSecureContext) {
      const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
      return Array.from(digest, (v) => v.toString(16).padStart(2, "0")).join("");
    }
    return new Sha256().update(bytes).hex();
  }

  // ---------------------------------------------------------------- requests

  class Stop extends Error {}

  function form(fields) {
    const body = new URLSearchParams();
    for (const [k, v] of Object.entries(fields)) if (v !== undefined && v !== null) body.set(k, String(v));
    return body;
  }

  async function call(ctx, path, { body, query, signal }) {
    // A user's pages live under /account and an admin session's under /admin; the requests go where the page came from.
    const base = (location.pathname.match(/^\/(?:account|admin)(?=\/)/) || [""])[0];
    const url = base + path + (query ? "?" + new URLSearchParams(query) : "");
    const response = await fetch(url, {
      method: "POST",
      body,
      signal,
      credentials: "same-origin",
      headers: { "X-CSRF-Token": ctx.csrf, ...(body instanceof Uint8Array ? { "Content-Type": "application/octet-stream" } : {}) },
    });
    let data = {};
    try { data = await response.json(); } catch (_) { /* not JSON */ }
    return { ok: response.ok, status: response.status, data };
  }

  async function withRetries(fn, signal) {
    let wait = 500;
    for (let attempt = 1; ; attempt++) {
      try {
        const result = await fn();
        if (result.status < 500 || attempt >= 5) return result;
      } catch (err) {
        if (signal.aborted) throw new Stop();
        if (attempt >= 5) throw err;
      }
      await new Promise((r) => setTimeout(r, wait));
      wait = Math.min(wait * 2, 8000);
    }
  }

  // ---------------------------------------------------------------- remembered uploads

  const STORE = "cb-uploads";
  const remembered = () => { try { return JSON.parse(localStorage.getItem(STORE) || "{}"); } catch (_) { return {}; } };
  const keyOf = (ctx, file) => [ctx.device, ctx.dir, file.name, file.size, file.lastModified].join("\u0000");
  function remember(key, value) {
    const all = remembered();
    if (value) all[key] = value; else delete all[key];
    try { localStorage.setItem(STORE, JSON.stringify(all)); } catch (_) { /* storage full or disabled */ }
  }

  // ---------------------------------------------------------------- display

  function size(n) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i ? n.toFixed(1) : String(n)) + " " + units[i];
  }

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function jobView(container, name) {
    const box = el("div", { class: "fx-job" });
    const label = el("span", { class: "fx-name" }, name);
    const buttons = el("span", { class: "row", style: "gap:6px" });
    const pause = el("button", { type: "button", class: "btn btn-secondary btn-sm" }, "Pause");
    const cancel = el("button", { type: "button", class: "btn btn-secondary btn-sm" }, "Cancel");
    buttons.append(pause, cancel);
    const bar = el("progress", { max: "1", value: "0" });
    const text = el("span", { class: "small muted", style: "grid-column:1/-1" }, "Starting…");
    box.append(label, buttons, bar, text);
    container.prepend(box);
    return {
      pause, cancel,
      progress(done, total, note) {
        bar.max = Math.max(total, 1);
        bar.value = done;
        text.textContent = note || `${size(done)} of ${size(total)} · ${total ? Math.floor((done / total) * 100) : 100}%`;
      },
      finish(note, ok) {
        buttons.remove();
        text.textContent = note;
        text.className = "small " + (ok ? "muted" : "");
        if (!ok) box.classList.add("note", "note-warn");
      },
    };
  }

  // ---------------------------------------------------------------- one upload

  async function upload(ctx, file, container) {
    const key = keyOf(ctx, file);
    const view = jobView(container, file.name);
    const controller = new AbortController();
    const signal = controller.signal;
    let paused = false;
    let transfer = (remembered()[key] || {}).transfer || null;

    view.cancel.addEventListener("click", async () => {
      controller.abort();
      if (transfer) await call(ctx, "/devices/files/upload/cancel", { body: form({ device: ctx.device, transfer }) });
      remember(key, null);
      view.finish("Cancelled. Nothing was placed on the device.", false);
    });
    view.pause.addEventListener("click", () => {
      paused = true;
      controller.abort();
    });

    try {
      let received = 0;
      let chunkSize = 1024 * 1024;
      let status = null;
      if (transfer) {
        status = await call(ctx, "/devices/files/upload/status", { body: form({ device: ctx.device, transfer }), signal });
        if (status.ok) {
          received = status.data.received;
          chunkSize = status.data.chunk_size;
        } else {
          transfer = null;
          remember(key, null);
        }
      }
      if (!transfer) {
        let begun = await call(ctx, "/devices/files/upload/begin", {
          body: form({ device: ctx.device, dir: ctx.dir, name: file.name, size: file.size }), signal,
        });
        if (begun.status === 409 && begun.data.exists) {
          // Replacing a file is never implied: the owner says so for this file, now.
          if (!window.confirm(`${file.name} already exists in this folder. Replace it?`)) {
            view.finish("Not uploaded: a file with that name exists.", false);
            return;
          }
          begun = await call(ctx, "/devices/files/upload/begin", {
            body: form({ device: ctx.device, dir: ctx.dir, name: file.name, size: file.size, overwrite: "yes" }), signal,
          });
        }
        if (!begun.ok) throw new Error(begun.data.error || `Could not start (HTTP ${begun.status}).`);
        transfer = begun.data.transfer_id;
        chunkSize = begun.data.chunk_size;
        remember(key, { transfer, name: file.name, size: file.size, dir: ctx.dir, device: ctx.device, at: Date.now() });
      }

      // The whole file's hash must cover the bytes the device already has: hash that part locally first.
      const hash = new Sha256();
      for (let at = 0; at < received; at += chunkSize) {
        if (signal.aborted) throw new Stop();
        hash.update(new Uint8Array(await file.slice(at, Math.min(at + chunkSize, received)).arrayBuffer()));
        view.progress(received, file.size, `Checking what already arrived… ${size(at)} of ${size(received)}`);
      }

      const started = Date.now();
      const startedAt = received;
      while (received < file.size) {
        if (signal.aborted) throw new Stop();
        const bytes = new Uint8Array(await file.slice(received, Math.min(received + chunkSize, file.size)).arrayBuffer());
        const digest = await chunkHash(bytes);
        const sent = await withRetries(() => call(ctx, "/devices/files/upload/chunk", {
          body: bytes, query: { device: ctx.device, transfer, offset: received, sha256: digest }, signal,
        }), signal);
        if (!sent.ok) throw new Error(sent.data.error || `Upload failed (HTTP ${sent.status}).`);
        if (sent.data.received !== received + bytes.length && !sent.data.duplicate) {
          throw new Error("The device reports a different size than expected; choose the file again to resume.");
        }
        hash.update(bytes);
        received += bytes.length;
        const seconds = Math.max((Date.now() - started) / 1000, 0.001);
        view.progress(received, file.size, `${size(received)} of ${size(file.size)} · ${Math.floor((received / Math.max(file.size, 1)) * 100)}% · ${size((received - startedAt) / seconds)}/s`);
      }

      view.progress(file.size, file.size, "Verifying SHA-256 on the device…");
      const sha256 = hash.hex();
      const done = await call(ctx, "/devices/files/upload/commit", { body: form({ device: ctx.device, transfer, sha256 }), signal });
      remember(key, null);
      if (!done.ok) throw new Error(done.data.error || `The device refused the file (HTTP ${done.status}).`);
      view.finish(`Uploaded ${size(file.size)} · SHA-256 ${done.data.sha256}${done.data.replaced ? " · replaced the old file" : ""}`, true);
      ctx.changed = true;
    } catch (err) {
      if (err instanceof Stop || (err && err.name === "AbortError")) {
        if (paused) view.finish("Paused. Choose the same file in this folder again to resume.", false);
        return;
      }
      view.finish(String((err && err.message) || err), false);
    }
  }

  // ---------------------------------------------------------------- page

  function showPending(ctx, box) {
    box.textContent = "";
    for (const [key, item] of Object.entries(remembered())) {
      if (item.device !== ctx.device || item.dir !== ctx.dir) continue;
      const row = el("div", { class: "note row wrap", style: "justify-content:space-between" });
      row.append(el("span", { class: "small" }, `Unfinished: ${item.name} (${size(item.size)}). Choose it again to resume.`));
      const discard = el("button", { type: "button", class: "btn btn-secondary btn-sm" }, "Discard");
      discard.addEventListener("click", async () => {
        await call(ctx, "/devices/files/upload/cancel", { body: form({ device: ctx.device, transfer: item.transfer }) });
        remember(key, null);
        row.remove();
      });
      row.append(discard);
      box.append(row);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const formEl = document.getElementById("fx-upload");
    if (!formEl) return;
    const ctx = { device: formEl.dataset.device, dir: formEl.dataset.dir, csrf: formEl.dataset.csrf, changed: false };
    const progress = document.getElementById("fx-progress");
    const pending = document.getElementById("fx-pending");
    showPending(ctx, pending);
    formEl.addEventListener("submit", async (event) => {
      event.preventDefault();
      const input = formEl.querySelector('input[type="file"]');
      const chosen = Array.from(input.files || []);
      input.value = "";
      for (const file of chosen) await upload(ctx, file, progress);
      showPending(ctx, pending);
      if (ctx.changed) {
        const again = el("a", { href: location.href, class: "btn btn-secondary btn-sm" }, "Refresh the listing");
        progress.prepend(again);
      }
    });
  });

  window.ContextBridgeSha256 = Sha256; // for tests
})();
