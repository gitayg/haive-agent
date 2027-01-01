// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The page of `itai screen`: draws what the device sends (docs/SCREEN-PROTOCOL.md) and sends it the
// mouse, the keyboard and the clipboard. Every request goes to this itai, which carries it end to end.
'use strict';
const $ = id => document.getElementById(id), cv = $('cv'), ctx = cv.getContext('2d'), cur = $('cur');
const sid = Array.from(crypto.getRandomValues(new Uint8Array(12)), b => b.toString(16).padStart(2, '0')).join('');
const now = () => performance.now(), sleep = ms => new Promise(r => setTimeout(r, ms));
let I = { control: false, screen: {} };        // what this itai was let do
let codec = 'tiles', ack = 0, shown = false, over = false, note = '', noteAt = 0;
let dec = null, avc = '', ts = 0;
let q = 70, w = 1600, slow = 0, fast = 0, stats = [];
let mine = null, theirs = null;                // the pointer: where this mouse is, where the device says

function say(t) { note = t; noteAt = now(); status(); }
function message(t) { $('msg').textContent = t; $('msg').hidden = !t; }

// --- the screen ---

function dropDecoder() { if (dec) { try { dec.close(); } catch (e) { /* it was */ } } dec = null; avc = ''; }
// Any trouble with H.264: pictures from now on, from a whole one.
function noVideo(why) { dropDecoder(); codec = 'tiles'; ack = 0; say('video did not work here (' + why + '), so it sends pictures'); }

// The codec string in an access unit's SPS: profile, constraints, level.
function spsCodec(b) {
  for (let i = 0; i + 6 < b.length; i++)
    if (!b[i] && !b[i + 1] && b[i + 2] === 1 && (b[i + 3] & 31) === 7)
      return 'avc1.' + [b[i + 4], b[i + 5], b[i + 6]].map(x => x.toString(16).padStart(2, '0')).join('');
  return '';
}
function size(h) { if (cv.width !== h.w || cv.height !== h.h) { cv.width = h.w; cv.height = h.h; } }

async function video(h, data) {
  if (h.unchanged || !data.length) return true;
  if (h.key) {
    const c = spsCodec(data);
    if (!c) throw new Error('no SPS');
    size(h);
    if (!dec) dec = new VideoDecoder({ output: f => { ctx.drawImage(f, 0, 0, cv.width, cv.height); f.close(); }, error: e => noVideo(e.message) });
    if (c !== avc) { dec.configure({ codec: c, optimizeForLatency: true, codedWidth: h.w, codedHeight: h.h }); avc = c; }
  } else if (!avc) return false;
  dec.decode(new EncodedVideoChunk({ type: h.key ? 'key' : 'delta', timestamp: ts += 33333, data }));
  return true;
}
async function pictures(h, data) {
  const l = await Promise.all(h.rects.map(r => createImageBitmap(new Blob([data.subarray(r.off, r.off + r.len)], { type: 'image/jpeg' }))));
  if (h.key) size(h);
  l.forEach((b, i) => { ctx.drawImage(b, h.rects[i].x, h.rects[i].y); b.close(); });
  return true;
}

async function frame(buf) {
  const v = new DataView(buf), n = v.getUint32(4, true);
  if (v.getUint32(0) !== 0x49545331) throw new Error('not a frame');
  const h = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 8, n))), data = new Uint8Array(buf, 8 + n);
  if (h.note) say(h.note);
  if (h.codec !== 'h264' && codec === 'h264') { dropDecoder(); codec = 'tiles'; }
  let ok;
  try { ok = await (h.codec === 'h264' ? video(h, data) : pictures(h, data)); }
  catch (e) { if (h.codec === 'h264') noVideo(e.message); ok = false; }
  ack = ok ? h.seq : 0;
  if (ok && !shown) { shown = true; message(''); cv.focus(); }
  theirs = h.cursor; pointer();
  return h;
}

// Smaller and coarser when a picture takes long to arrive, better again when it does not.
function adapt(net) {
  if (net > 400) { fast = 0; if (++slow >= 2) { slow = 0; if (q > 40) q -= 10; else if (w > 960) w -= 320; } }
  else if (net < 180) { slow = 0; if (++fast >= 12) { fast = 0; if (w < 1920) w += 320; else if (q < 80) q += 5; } }
}
function status() {
  const t = now(); stats = stats.filter(x => t - x.t < 2000);
  const parts = [I.control ? '' : 'view only', (stats.filter(x => x.f).length / 2).toFixed(0) + ' frames/s', Math.round(stats.reduce((a, x) => a + x.b, 0) / 2048) + ' KB/s', 'end to end encrypted'];
  if (note && t - noteAt < 12000) parts.push(note);
  $('st').textContent = parts.filter(Boolean).join(' · ');
}

async function look() {
  while (!over) {
    const t0 = now();
    try {
      const r = await fetch(`screen?sid=${sid}&ack=${ack}&codec=${codec}&q=${q}&w=${w}`, { cache: 'no-store' });
      if (!r.ok) {
        ack = 0; shown = false;
        const t = (await r.text()).slice(0, 400);
        if (r.status === 410) { over = true; shown = false; pointer(); message(t); return; }
        message(t || 'The screen cannot be shown right now. Trying again…');
        await sleep(1500); continue;
      }
      const buf = await r.arrayBuffer(), rtt = now() - t0, h = await frame(buf);
      stats.push({ t: now(), b: buf.byteLength, f: !h.unchanged });
      if (!h.unchanged) adapt(rtt - h.enc_ms);
      status();
    } catch (e) {
      ack = 0;
      if (e instanceof TypeError) { shown = false; message('itai has stopped on this computer. Start it again to go on.'); await sleep(2000); }
      else await sleep(300);
    }
  }
}

// --- the pointer, the mouse and the keyboard ---

function pointer() {
  const p = mine && now() - mine.t < 1500 ? { x: mine.x * cv.width, y: mine.y * cv.height } : theirs;
  cv.style.cursor = I.control && p ? 'none' : 'default';
  if (!p || !shown) { cur.style.display = 'none'; return; }
  const r = cv.getBoundingClientRect(), v = $('vp').getBoundingClientRect();
  cur.style.left = r.left - v.left + p.x / cv.width * r.width + 'px';
  cur.style.top = r.top - v.top + p.y / cv.height * r.height + 'px';
  cur.style.display = 'block';
}
let out = [], busy = false;
const held = new Set();                        // keys and buttons that are down on the device
function send(ev) {
  if (!I.control || !shown || over) return;
  if (ev.type === 'key') held[ev.action === 'down' ? 'add' : 'delete'](ev.key);
  const last = out[out.length - 1];
  if (ev.type === 'move' && last && last.type === 'move') out[out.length - 1] = ev; else out.push(ev);
  pump();
}
async function pump() {
  if (busy) return;
  busy = true;
  while (out.length) {
    const l = out.splice(0, 64);
    try {
      const r = await fetch('input', { method: 'POST', body: JSON.stringify(l) });
      if (!r.ok) say('the device did not take it: ' + (await r.text()).slice(0, 200));
    } catch (e) { say('not sent: ' + e.message); }
  }
  busy = false;
}
const at = e => { const r = cv.getBoundingClientRect(), c = (v, n) => Math.min(1, Math.max(0, v / n)); return { x: c(e.clientX - r.left, r.width), y: c(e.clientY - r.top, r.height) }; };
function here(e) { const p = at(e); if (I.control) { mine = { ...p, t: now() }; pointer(); } return p; }
cv.addEventListener('mousemove', e => send({ type: 'move', ...here(e) }));
cv.addEventListener('mousedown', e => { e.preventDefault(); cv.focus(); send({ type: 'down', button: e.button, ...here(e) }); });
addEventListener('mouseup', e => { if (e.target === cv || e.buttons === 0) send({ type: 'up', button: e.button }); });
cv.addEventListener('contextmenu', e => e.preventDefault());
cv.addEventListener('wheel', e => { e.preventDefault(); if (e.deltaY) send({ type: 'scroll', dy: Math.sign(e.deltaY) * Math.max(1, Math.round(Math.abs(e.deltaY) / 100)) }); }, { passive: false });
const mod = () => /mac/i.test(I.platform || '') ? 'Meta' : 'Control';
function key(action) {
  return e => {
    if (!I.control || !shown) return;
    const k = e.key.toLowerCase(), cmd = (e.ctrlKey || e.metaKey) && !e.altKey;
    // The browser's own paste event follows, with what is to be pasted.
    if (cmd && k === 'v' && I.screen.clipboard) return;
    e.preventDefault();
    send({ type: 'key', action, key: e.key });
    if (cmd && action === 'down' && (k === 'c' || k === 'x') && I.screen.clipboard) setTimeout(() => copy(true), 500);
  };
}
cv.addEventListener('keydown', key('down'));
cv.addEventListener('keyup', key('up'));
// Nothing stays pressed there when this window is left.
function release() { [...held].forEach(k => send({ type: 'key', action: 'up', key: k })); }
cv.addEventListener('blur', release);

// --- the clipboard and files ---

async function ask(path, o) {
  const r = await fetch(path, o), j = await r.json().catch(() => ({ error: 'HTTP ' + r.status }));
  if (!r.ok || !j.ok) throw new Error(j.error || 'HTTP ' + r.status);
  return j;
}
function press() {
  const m = mod(), had = held.has(m);
  if (!had) send({ type: 'key', action: 'down', key: m });
  send({ type: 'key', action: 'down', key: 'v' }); send({ type: 'key', action: 'up', key: 'v' });
  if (!had) send({ type: 'key', action: 'up', key: m });
}
async function paste(text) {
  if (!text) { say('there is no text on this computer’s clipboard'); return; }
  try { await ask('clipboard', { method: 'POST', body: JSON.stringify({ text }) }); press(); say('pasted ' + text.length + ' characters'); }
  catch (e) { say('not pasted: ' + e.message); }
  cv.focus();
}
async function copy(quiet) {
  try {
    const j = await ask('clipboard', { cache: 'no-store' });
    if (j.files && j.files.length) { if (!quiet) say('there are files on the device’s clipboard: get them with itai get'); return; }
    if (!j.text) { if (!quiet) say('the device’s clipboard is empty'); return; }
    await navigator.clipboard.writeText(j.text);
    say('copied ' + j.text.length + ' characters' + (j.truncated ? ' (cut at 1 MB)' : ''));
  } catch (e) { say('not copied: ' + e.message); }
}
async function files(l) {
  for (const f of l) {
    if (f.size > 100 * 1024 * 1024) { say(f.name + ' is over 100 MB: send it with itai put'); continue; }
    say('sending ' + f.name + '…');
    try { const j = await ask('clipboard/file?name=' + encodeURIComponent(f.name), { method: 'POST', body: f }); say(f.name + ' is at ' + j.saved); }
    catch (e) { say(f.name + ' was not sent: ' + e.message); }
  }
}
document.addEventListener('paste', e => {
  if (!I.control || !I.screen.clipboard || document.activeElement !== cv) return;
  e.preventDefault();
  const d = e.clipboardData;
  if (d.files.length) files(d.files); else paste(d.getData('text/plain'));
});
$('paste').onclick = async () => { try { paste(await navigator.clipboard.readText()); } catch (e) { say('click the screen and press ' + (/Mac/.test(navigator.platform) ? 'Cmd' : 'Ctrl') + '+V'); } };
$('copy').onclick = () => copy(false);
$('file').onclick = () => { $('fi').value = ''; $('fi').click(); };
$('fi').onchange = () => files($('fi').files);
$('vp').addEventListener('dragover', e => e.preventDefault());
$('vp').addEventListener('drop', e => { e.preventDefault(); if (I.control && I.screen.clipboard) files(e.dataTransfer.files); });
$('sas').onclick = async () => { const r = await fetch('sas', { method: 'POST', body: '' }); say(r.ok ? 'Ctrl+Alt+Del sent' : 'not sent: ' + (await r.text()).slice(0, 300)); cv.focus(); };
$('full').onclick = () => { if (document.fullscreenElement) document.exitFullscreen(); else document.documentElement.requestFullscreen(); cv.focus(); };
addEventListener('resize', pointer);

(async () => {
  for (;;) {
    try { I = await (await fetch('info', { cache: 'no-store' })).json(); } catch (e) { I = { error: 'itai has stopped on this computer.' }; }
    if (!I.waiting) break;
    message(I.waiting);
    await sleep(700);
  }
  if (I.error) { message(I.error); return; }
  const can = I.screen.codecs || [];
  if (can.includes('h264') && self.VideoDecoder) {
    try { if ((await VideoDecoder.isConfigSupported({ codec: 'avc1.42e01f', optimizeForLatency: true })).supported) codec = 'h264'; } catch (e) { /* pictures */ }
  }
  for (const id of ['paste', 'copy', 'file']) $(id).hidden = !(I.control && I.screen.clipboard);
  $('sas').hidden = !(I.control && I.screen.sas);
  look();
})();
