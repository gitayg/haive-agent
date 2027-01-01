"use strict";
// HaiveKVM browser client: MJPEG video + keyboard/mouse capture over a WS to the
// USB-HID gadget, plus virtual-media controls.

const $ = (id) => document.getElementById(id);
const video = $("video"), stage = $("stage"), statusEl = $("status");

// --- token (only if the gateway enforces one) ---
// A first-visit ?token= is accepted once, then immediately moved into localStorage + a cookie and
// scrubbed from the URL, so it never lingers in history/Referer. Control calls carry it in the
// X-KVM-Token header; the <img> stream and HID WebSocket can't set headers, so they rely on the
// cookie (Secure when the console is served over HTTPS).
function token() {
  let t = new URLSearchParams(location.search).get("token") || localStorage.getItem("kvm_token") || "";
  if (t) localStorage.setItem("kvm_token", t);
  return t;
}
const T = token();
const secure = location.protocol === "https:" ? ";Secure" : "";
if (T) document.cookie = "kvm_token=" + encodeURIComponent(T) + ";path=/;SameSite=Strict" + secure;
// Don't leave it in the address bar and the history.
if (location.search) history.replaceState(null, "", location.pathname);
function authHeaders(h) { h = h || {}; if (T) h["X-KVM-Token"] = T; return h; }
fetch("/api/video", { headers: authHeaders() }).then((r) => {
  if (r.status !== 401) return;
  const t = prompt((T ? "That access token is not right. " : "") + "Access token (KVM_AUTH_TOKEN in /etc/kvm/gateway.env on the box):");
  if (t) { localStorage.setItem("kvm_token", t.trim()); location.reload(); }
});

// --- video ---
function startVideo() { video.src = "/stream?t=" + Date.now(); }  // authed by the kvm_token cookie
video.addEventListener("load", () => { $("novideo").classList.add("hidden"); });
video.addEventListener("error", () => { $("novideo").classList.remove("hidden"); });
$("btnRetry").onclick = startVideo;
startVideo();

// --- HID websocket ---
let ws, wsReady = false;
function connect() {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  ws = new WebSocket(proto + "//" + location.host + "/ws/hid");  // authed by the kvm_token cookie
  ws.onopen = () => { wsReady = true; statusEl.textContent = "connected"; statusEl.className = "status ok"; };
  ws.onclose = () => { wsReady = false; statusEl.textContent = "reconnecting…"; statusEl.className = "status"; setTimeout(connect, 1000); };
  ws.onerror = () => ws.close();
}
connect();
function send(o) { if (wsReady) ws.send(JSON.stringify(o)); }

// --- modes ---
let mode = "abs", kbdGrab = false;
function setMode(m) {
  mode = m;
  $("btnAbs").classList.toggle("on", m === "abs");
  $("btnRel").classList.toggle("on", m === "rel");
  if (m === "rel") stage.requestPointerLock && stage.requestPointerLock();
  else document.exitPointerLock && document.exitPointerLock();
}
$("btnAbs").onclick = () => setMode("abs");
$("btnRel").onclick = () => setMode("rel");

// --- mouse ---
function absXY(e) {
  const r = video.getBoundingClientRect();
  return { x: Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)),
           y: Math.min(1, Math.max(0, (e.clientY - r.top) / r.height)) };
}
stage.addEventListener("mousemove", (e) => {
  if (mode === "abs") { const p = absXY(e); send({ t: "ma", x: p.x, y: p.y, b: e.buttons & 7, w: 0 }); }
  else { send({ t: "mr", dx: e.movementX | 0, dy: e.movementY | 0, b: e.buttons & 7, w: 0 }); }
});
function btn(e) {
  e.preventDefault();
  if (mode === "abs") { const p = absXY(e); send({ t: "ma", x: p.x, y: p.y, b: e.buttons & 7, w: 0 }); }
  else send({ t: "mr", dx: 0, dy: 0, b: e.buttons & 7, w: 0 });
}
stage.addEventListener("mousedown", btn);
stage.addEventListener("mouseup", btn);
stage.addEventListener("contextmenu", (e) => e.preventDefault());
stage.addEventListener("wheel", (e) => {
  e.preventDefault();
  const w = e.deltaY > 0 ? -1 : 1;
  if (mode === "abs") { const p = absXY(e); send({ t: "ma", x: p.x, y: p.y, b: 0, w }); }
  else send({ t: "mr", dx: 0, dy: 0, b: 0, w });
}, { passive: false });

// --- keyboard ---
function onKey(e, down) {
  if (!kbdGrab) return;
  e.preventDefault();
  send({ t: "k", code: e.code, down });
}
window.addEventListener("keydown", (e) => onKey(e, true));
window.addEventListener("keyup", (e) => onKey(e, false));
$("btnKbd").onclick = () => {
  kbdGrab = !kbdGrab;
  $("btnKbd").classList.toggle("on", kbdGrab);
  statusEl.textContent = kbdGrab ? "keyboard grabbed (Esc-hold to release)" : "connected";
};
window.addEventListener("blur", () => send({ t: "reset" }));
$("btnCAD").onclick = () => {
  send({ t: "k", code: "ControlLeft", down: true });
  send({ t: "k", code: "AltLeft", down: true });
  send({ t: "k", code: "Delete", down: true });
  setTimeout(() => send({ t: "reset" }), 80);
};

// --- fullscreen ---
$("btnFull").onclick = () => { stage.requestFullscreen && stage.requestFullscreen(); };

// --- virtual media ---
const panel = $("media");
$("btnMedia").onclick = () => { panel.classList.toggle("hidden"); refreshMedia(); };
async function api(path, opts) {
  opts = opts || {};
  opts.headers = authHeaders(opts.headers);
  return fetch(path, opts).then((r) => r.json());
}
async function refreshMedia() {
  const j = await api("/api/media");
  $("mstat").textContent = j.status.attached
    ? `attached: ${j.status.file}${j.status.readonly ? " (ro)" : " (rw)"}` : "no media attached";
  const sel = $("mlist"); sel.innerHTML = "";
  (j.library || []).forEach((m) => {
    const o = document.createElement("option");
    o.value = m.name; o.textContent = `${m.name} (${(m.size / 1048576).toFixed(0)} MB)`;
    sel.appendChild(o);
  });
}
$("btnEject").onclick = async () => { await api("/api/media/eject", { method: "POST" }); refreshMedia(); };
$("btnAttach").onclick = async () => {
  await api("/api/media/attach", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name: $("mlist").value, writable: $("mwrite").checked }),
  });
  refreshMedia();
};
$("btnUpload").onclick = async () => {
  const f = $("fupload").files[0]; if (!f) return;
  const fd = new FormData(); fd.append("file", f);
  statusEl.textContent = "uploading…";
  await fetch("/api/media/upload", { method: "POST", body: fd, headers: authHeaders() });
  statusEl.textContent = "connected"; refreshMedia();
};
$("btnDrop").onclick = async () => {
  const fs = $("fdrop").files; if (!fs.length) return;
  const fd = new FormData();
  for (const f of fs) fd.append("file", f);
  statusEl.textContent = "building USB drive…";
  await fetch("/api/media/drop", { method: "POST", body: fd, headers: authHeaders() });
  statusEl.textContent = "connected"; refreshMedia();
};
