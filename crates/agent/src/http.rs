// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// HTTP(S) server: routing, auth, and the browser viewer page.
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use base64::Engine;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::capture::Grabber;
use crate::input::Ev;

mod fsread;
pub(crate) mod netcheck;
mod lanbind;
#[cfg(test)]
mod standalone_tests;
#[cfg(test)]
mod capability_tests;

type Resp = Response<std::io::Cursor<Vec<u8>>>;

/// Port of the plaintext loopback server (127.0.0.1 only) the relay self-calls.
/// 0 until `serve` has bound it.
static LOOPBACK_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

pub fn loopback_port() -> u16 {
    LOOPBACK_PORT.load(std::sync::atomic::Ordering::Relaxed)
}

// Set once at startup (relay mode only) so the loopback /ai/chat handler can reach
// the hub's relay AI endpoint on the user's behalf — the tray chat posts here.
static AI_CRED: std::sync::OnceLock<std::sync::Arc<crate::relaycred::RelayCred>> = std::sync::OnceLock::new();

/// Whether this agent has a hub to answer the assistant.
#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
pub(crate) fn ai_ready() -> bool {
    AI_CRED.get().is_some()
}

/// What the assistant's pages send with every call, new at each start (3.61.0). The loopback
/// port is open to every account on the computer and to any website in a browser; only the
/// tray, which runs as the person at the screen, gives this out.
fn page_key() -> &'static str {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    // No random bytes: empty, and `page_ok` then refuses everyone.
    KEY.get_or_init(|| it_ai_crypto::random_bytes::<16>().map(|b| b.iter().map(|b| format!("{b:02x}")).collect()).unwrap_or_default())
}

/// The address of one of the assistant's pages. The key is in the part after `#`, which is
/// not sent anywhere; the page takes it out of the address bar.
#[cfg_attr(all(target_os = "linux", not(feature = "screen")), allow(dead_code))]
pub(crate) fn page_url(port: u16, page: &str) -> String {
    format!("http://127.0.0.1:{port}{page}#k={}", page_key())
}

const PAGE_HEADER: &str = "X-ITAI-Page";

fn page_ok(req: &Request, key: &str) -> bool {
    !key.is_empty() && req.headers().iter().any(|h| h.field.equiv(PAGE_HEADER) && ct_eq(h.value.as_str(), key))
}

fn page_refused() -> Resp {
    json_resp(&serde_json::json!({"ok": false, "error": "This page was not opened from the IT-AI icon, or the agent has restarted since. Close it and open it again from the icon."}), 403)
}

/// The hub's capability public keys (ed25519, and ML-DSA-65 from hub 3.43.0) and
/// this agent's own relay id, set once at startup (relay mode only) from `main`. A
/// LAN-direct request must carry a capability one of these keys signed, naming this id.
///
/// `OnceLock` rather than a refreshable cell on purpose: the keys are the root of
/// trust for the direct path, so a later fetch must not be able to replace them. If
/// the startup fetches failed nothing is stored, and `capability_ok` refuses every
/// privileged LAN request — fail closed. Those callers fall back to the relay,
/// which authorizes on the hub, so the agent stays fully usable meanwhile.
static CAP_KEYS: std::sync::OnceLock<CapKeys> = std::sync::OnceLock::new();

struct CapKeys {
    dev: String,
    ed25519: Option<[u8; 32]>,
    mldsa65: Option<Vec<u8>>,
}

impl CapKeys {
    fn new(relay_id: &str, ed25519_hex: Option<&str>, mldsa65_hex: Option<&str>) -> CapKeys {
        CapKeys {
            dev: relay_id.to_string(),
            ed25519: ed25519_hex.and_then(it_ai_cap::pubkey_from_hex),
            mldsa65: mldsa65_hex.and_then(it_ai_cap::mldsa65_pubkey_from_hex),
        }
    }

    /// The keys a token may verify against. Once the agent holds the hub's ML-DSA-65
    /// key it accepts ML-DSA-65 tokens only (docs/PQ-SIGNATURES.md): a forged ed25519
    /// token is no way back in, whatever its version.
    fn accepted(&self) -> Vec<(&'static str, &[u8])> {
        match (&self.mldsa65, &self.ed25519) {
            (Some(m), _) => vec![(it_ai_cap::ML_DSA_65, m.as_slice())],
            (None, Some(e)) => vec![(it_ai_cap::ED25519, e.as_slice())],
            (None, None) => Vec::new(),
        }
    }

    /// Every algorithm the agent holds a key for: the relay hello's `cap_algs`.
    fn algs(&self) -> Vec<&'static str> {
        [(self.ed25519.is_some(), it_ai_cap::ED25519), (self.mldsa65.is_some(), it_ai_cap::ML_DSA_65)]
            .into_iter()
            .filter_map(|(held, alg)| held.then_some(alg))
            .collect()
    }
}

/// The relay hello's `cap_algs` field, given the algorithms held: present only when
/// they include ML-DSA-65, so an agent without that key says nothing new and the hub
/// keeps minting ed25519 tokens for it.
pub fn hello_cap_algs(algs: &[&'static str]) -> Option<serde_json::Value> {
    algs.contains(&it_ai_cap::ML_DSA_65).then(|| serde_json::json!(algs))
}

/// Store the capability keys the startup fetches returned (hex, as the hub serves
/// them). Returns the algorithms now held; empty means none was usable.
/// The hub's ML-DSA-65 key, as fetched at startup (it is also the hub's HC1 and E2E1 key).
pub fn hub_mldsa_key() -> Option<Vec<u8>> {
    CAP_KEYS.get().and_then(|k| k.mldsa65.clone())
}

pub fn set_capability_keys(relay_id: &str, ed25519_hex: Option<&str>, mldsa65_hex: Option<&str>) -> Vec<&'static str> {
    let keys = CapKeys::new(relay_id, ed25519_hex, mldsa65_hex);
    let algs = keys.algs();
    if algs.is_empty() || CAP_KEYS.set(keys).is_err() {
        return Vec::new();
    }
    algs
}

/// Nonces spent by already-served capabilities. Bounded by `ReplayCache` itself
/// (expiry sweep plus a hard ceiling) — it cannot grow without limit.
fn replay_cache() -> &'static std::sync::Mutex<it_ai_cap::ReplayCache> {
    static C: std::sync::OnceLock<std::sync::Mutex<it_ai_cap::ReplayCache>> = std::sync::OnceLock::new();
    C.get_or_init(Default::default)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Whether a request that arrived on the LAN listener carries a hub-issued
/// capability for exactly this endpoint and argument.
///
/// This is an ADDITIONAL gate, layered on top of `authorized`: the per-device
/// `dtok` proves the caller got the device's token from the hub at some point,
/// which is a long-lived secret and says nothing about whether this particular
/// command is allowed. The capability is what carries the hub's decision about
/// *this* call — the authorization check, the deny-list and the audit entry all
/// happened on the hub before it was signed.
fn capability_ok(req: &Request, path: &str, body: Option<&serde_json::Value>) -> Result<(), it_ai_cap::CapError> {
    let keys = CAP_KEYS.get().ok_or(it_ai_cap::CapError::Missing)?;
    let now = unix_now();
    let p = capability_payload(keys, header_value(req, it_ai_cap::HEADER).as_deref(), path, body, now)?;
    replay_cache().lock().unwrap().claim(&p.nonce, p.exp, now)
}

fn capability_payload(
    keys: &CapKeys,
    token: Option<&str>,
    path: &str,
    body: Option<&serde_json::Value>,
    now: u64,
) -> Result<it_ai_cap::Payload, it_ai_cap::CapError> {
    let accepted = keys.accepted();
    if accepted.is_empty() {
        return Err(it_ai_cap::CapError::Missing);
    }
    let (op, arg) = it_ai_cap::op_for(path, body).ok_or(it_ai_cap::CapError::WrongOp)?;
    let token = token.ok_or(it_ai_cap::CapError::Missing)?;
    it_ai_cap::parse_and_verify_keys(token.trim(), &accepted, &keys.dev, op, &arg, now)
}

pub fn set_ai_relay(cred: std::sync::Arc<crate::relaycred::RelayCred>) {
    let _ = AI_CRED.set(cred);
}

pub(crate) fn ai_url(hub: &str, endpoint: &str, relay_id: &str, token: &str) -> String {
    format!("{hub}/relay/{endpoint}?{}", crate::relaycred::auth_query(relay_id, token))
}

/// A device-authenticated call to the hub's `/relay/<endpoint>` (relay mode only), with
/// `extra` appended to the query. The JSON answer, whatever its status.
pub(crate) fn hub_relay_json(post: bool, endpoint: &str, extra: &str) -> Result<serde_json::Value, String> {
    let cred = AI_CRED.get().ok_or("this agent is not in relay mode")?;
    let url = format!("{}&{extra}", ai_url(&cred.base(), endpoint, cred.relay_id(), &cred.token()));
    let t = Some(std::time::Duration::from_secs(20));
    let r = if post {
        crate::relay_redirect::post(cred, &url, crate::relay_redirect::Body::Bytes(Some("application/json"), b"{}"), t)
    } else {
        crate::relay_redirect::get(cred, &url, t)
    };
    let text = match r {
        Ok(r) => r.into_string().unwrap_or_default(),
        Err(ureq::Error::Status(code, r)) => {
            let body = r.into_string().unwrap_or_default();
            return serde_json::from_str::<serde_json::Value>(&body).map_err(|_| format!("hub returned {code}: {body}"));
        }
        Err(e) => return Err(format!("could not reach the hub: {e}")),
    };
    serde_json::from_str(&text).map_err(|_| format!("the hub's answer was not JSON: {}", text.chars().take(200).collect::<String>()))
}

/// Forward the local chat message up to the hub, which runs the cloud AI loop
/// (Claude + read-only tools dispatched back down to us) and returns the answer.
/// The endpoint never sees the API key — it lives on the hub.
fn ai_chat_forward(req: &mut Request) -> Resp {
    ai_forward(req, "ai-chat")
}

fn ai_apply_forward(req: &mut Request) -> Resp {
    ai_forward(req, "ai-apply")
}

/// Forward a user-initiated local-admin request up to the hub. The agent only
/// carries the request; the hub decides whether to grant/deny (out of scope here).
fn request_admin_forward(req: &mut Request) -> Resp {
    ai_forward(req, "request-elevation")
}

/// Forward a tray-chat request out through the relay to the hub's cloud AI. The hub
/// owns the API key and the tool loop; the endpoint never sees the key. `endpoint`
/// picks the hub route: `ai-chat` (diagnose) or `ai-apply` (run an approved fix).
fn ai_forward(req: &mut Request, endpoint: &str) -> Resp {
    let Some(cred) = AI_CRED.get() else {
        return json_resp(&serde_json::json!({"ok": false, "error": "The AI assistant needs relay mode (this agent was started without --relay)."}), 200);
    };
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);
    let url = ai_url(&cred.base(), endpoint, cred.relay_id(), &cred.token());
    let json = crate::relay_redirect::Body::Bytes(Some("application/json"), body.as_bytes());
    match crate::relay_redirect::post(cred, &url, json, Some(std::time::Duration::from_secs(150))) {
        Ok(r) => Response::from_string(r.into_string().unwrap_or_default())
            .with_status_code(200)
            .with_header(hdr("Content-Type", "application/json")),
        Err(ureq::Error::Status(code, r)) => {
            json_resp(&serde_json::json!({"ok": false, "error": format!("hub returned {code}: {}", r.into_string().unwrap_or_default())}), 200)
        }
        Err(e) => json_resp(&serde_json::json!({"ok": false, "error": format!("could not reach hub: {e}")}), 200),
    }
}

/// #50 — the loopback page the person at the device uses to chat with the operator.
const OPCHAT_PAGE: &str = r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>IT-AI — Chat with support</title>
<style>body{font-family:system-ui,sans-serif;margin:0;background:#0f1115;color:#e8e8e8;display:flex;flex-direction:column;height:100vh}
header{padding:12px 16px;background:#161a22;font-weight:600;border-bottom:1px solid #2b3346}
#log{flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:8px}
.m{max-width:75%;padding:8px 12px;border-radius:12px;line-height:1.35;white-space:pre-wrap;word-break:break-word}
.operator{align-self:flex-start;background:#223056}
.user{align-self:flex-end;background:#2a7d4f}
.who{font-size:11px;opacity:.7;margin-bottom:2px}
form{display:flex;gap:8px;padding:12px;border-top:1px solid #2b3346;background:#161a22}
input{flex:1;background:#0f1115;color:#e8e8e8;border:1px solid #2b3346;border-radius:8px;padding:10px}
button{background:#2a7d4f;color:#fff;border:0;border-radius:8px;padding:10px 16px;font-weight:600;cursor:pointer}</style></head>
<body><header>Chat with your IT support</header><div id="log"></div>
<form id="f"><input id="t" placeholder="Type a message to support…" autocomplete="off"><button>Send</button></form>
<script>
var seq=0,log=document.getElementById('log');
function esc(s){var d=document.createElement('div');d.textContent=s;return d.innerHTML;}
function add(m){var el=document.createElement('div');el.className='m '+(m.from==='operator'?'operator':'user');el.innerHTML='<div class="who">'+(m.from==='operator'?'Support':'You')+'</div>'+esc(m.text);log.appendChild(el);log.scrollTop=log.scrollHeight;}
function poll(){fetch('/chat/log?since='+seq).then(function(r){return r.json();}).then(function(j){(j.messages||[]).forEach(function(m){add(m);if(m.seq>seq)seq=m.seq;});}).catch(function(){});}
document.getElementById('f').addEventListener('submit',function(e){e.preventDefault();var t=document.getElementById('t');var v=t.value.trim();if(!v)return;t.value='';fetch('/chat/reply',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:v})}).then(poll);});
poll();setInterval(poll,2000);
</script></body></html>"#;

const CHAT_PAGE: &str = r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>IT-AI — IT Assistant</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,'Segoe UI',Roboto,sans-serif;background:#0b0d13;color:#e7ebf2;height:100vh;display:flex;flex-direction:column}
header{padding:14px 18px;border-bottom:1px solid #1c2130;font-weight:600;font-size:15px}
header span{color:#8a93a6;font-weight:400;font-size:12px}
#log{flex:1;overflow:auto;padding:16px 18px;display:flex;flex-direction:column;gap:10px}
.msg{font-size:14px;line-height:1.55;padding:9px 13px;border-radius:12px;max-width:82%;white-space:pre-wrap;word-wrap:break-word}
.user{align-self:flex-end;background:#5b9dff;color:#fff}
.bot{align-self:flex-start;background:#161c27;border:1px solid #212836}
.bot code{background:#0b0d13;padding:1px 5px;border-radius:4px;font-size:12px}
.err{border-color:#5b2b2b;color:#f0a0a0}
.think{opacity:.6}
.steps{align-self:flex-start;display:flex;flex-wrap:wrap;gap:6px;max-width:100%}
.step{font-family:ui-monospace,Menlo,monospace;font-size:11px;background:#0b0d13;border:1px solid #212836;border-radius:5px;padding:2px 7px;color:#7bd88f;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.step.bad{color:#f0a0a0;border-color:#5b2b2b}
.fix{border-left:3px solid #5b9dff!important}
.fx-t{font-weight:600;margin-bottom:3px}
.fx-x{font-size:12.5px;color:#9fb0c8;margin-bottom:7px}
.fx-badges{display:flex;gap:6px;margin-bottom:7px;flex-wrap:wrap}
.fx-badge{font-size:10.5px;padding:1px 8px;border-radius:20px;border:1px solid #2a3242;color:#9fb0c8}
.fx-badge.safe,.fx-badge.ok{color:#7bd88f;border-color:#2e5e3f}
.fx-badge.imp{color:#f5c451;border-color:#5e4e2a}
.fx-badge.warn{color:#f0a0a0;border-color:#5b2b2b}
.fx-ap.fx-warn{background:#c9863a}
.fx-c{font-family:ui-monospace,Menlo,monospace;font-size:11px;background:#0b0d13;border:1px solid #212836;border-radius:5px;padding:4px 7px;color:#8fb3ff;white-space:pre-wrap;word-break:break-all;margin-bottom:8px}
.fx-row{display:flex;gap:8px}
.fx-ap{background:#5b9dff;color:#fff;border:none;border-radius:8px;padding:6px 16px;font-size:13px;cursor:pointer}
.fx-sk{background:transparent;color:#9fb0c8;border:1px solid #2a3242;border-radius:8px;padding:6px 14px;font-size:13px;cursor:pointer}
.fx-ap:disabled,.fx-sk:disabled{opacity:.5}
.fx-sk-d{font-size:12.5px;color:#8a94a6}
.fx-res{font-size:13px}
.fx-res.ok{color:#7bd88f}
.fx-res.bad{color:#f0a0a0}
.fx-out{font-family:ui-monospace,Menlo,monospace;font-size:11px;background:#0b0d13;border:1px solid #212836;border-radius:5px;padding:4px 7px;color:#c3ccdb;white-space:pre-wrap;word-break:break-word;margin-top:6px;max-height:150px;overflow:auto}
footer{display:flex;gap:8px;padding:12px 18px;border-top:1px solid #1c2130}
#in{flex:1;background:#0b0d13;border:1px solid #212836;border-radius:10px;padding:10px 13px;color:#e7ebf2;font-size:14px}
#send{background:#5b9dff;color:#fff;border:none;border-radius:10px;padding:0 18px;font-size:14px;cursor:pointer}
#send:disabled{opacity:.5}
</style></head><body>
<header>&#129302; IT Assistant <span>&mdash; diagnose &amp; fix this computer</span></header>
<div id="log"><div class="msg bot">Hi &mdash; tell me what's wrong with this computer and I'll take a look. I inspect it first, and if I find a fix I'll offer you a button to apply it &mdash; nothing changes until you approve. For example: &quot;my wifi keeps dropping&quot; or &quot;why is it so slow?&quot;</div></div>
<footer><input id="in" placeholder="Describe the problem&hellip;" autofocus><button id="send">Send</button></footer>
<script>
var K=(location.hash.match(/k=([0-9a-f]+)/)||[])[1]||sessionStorage.getItem('k')||'';if(K){sessionStorage.setItem('k',K);history.replaceState(null,'',location.pathname);}
var HIST=[],BUSY=false;
var log=document.getElementById('log'),inp=document.getElementById('in'),send=document.getElementById('send');
function esc(t){return (t+'').replace(/[&<>]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;'}[c];});}
function md(t){return esc(t).replace(/`([^`]+)`/g,'<code>$1</code>').replace(/\*\*([^*]+)\*\*/g,'<b>$1</b>');}
function add(cls,html){var d=document.createElement('div');d.className='msg '+cls;d.innerHTML=html;log.appendChild(d);log.scrollTop=log.scrollHeight;return d;}
function go(){if(BUSY)return;var m=inp.value.trim();if(!m)return;inp.value='';add('user',esc(m));BUSY=true;send.disabled=true;var t=add('bot think','investigating&hellip;');
fetch('/ai/chat',{method:'POST',headers:{'Content-Type':'application/json','X-ITAI-Page':K},body:JSON.stringify({message:m,history:HIST})}).then(function(r){return r.json();}).then(function(j){t.remove();BUSY=false;send.disabled=false;inp.focus();
if(!j.ok){add('bot err','&#9888; '+esc(j.error||'failed'));return;}
if(j.steps&&j.steps.length){var s=document.createElement('div');s.className='steps';s.innerHTML=j.steps.map(function(x){return '<span class="step'+(x.ok?'':' bad')+'" title="'+esc(x.arg||'')+'">'+esc(x.tool==='system_report'?('report: '+(x.arg||'')):('$ '+(x.arg||x.tool)))+'</span>';}).join('');log.appendChild(s);}
add('bot',md(j.reply||'(no answer)'));if(j.proposals&&j.proposals.length){j.proposals.forEach(proposal);}HIST=j.history||HIST;log.scrollTop=log.scrollHeight;
}).catch(function(e){t.remove();BUSY=false;send.disabled=false;add('bot err','error: '+esc(''+e));});}
function badge(cls,txt){var s=document.createElement('span');s.className='fx-badge '+cls;s.textContent=txt;return s;}
function proposal(p){var card=add('bot fix','');var imp=(p.tier==='impactful');var t=document.createElement('div');t.className='fx-t';t.innerHTML='&#128295; '+esc(p.title||'Proposed fix');card.appendChild(t);
var bw=document.createElement('div');bw.className='fx-badges';bw.appendChild(badge(imp?'imp':'safe',imp?'⚠ Needs admin':'Safe'));if(p.reversible===true){bw.appendChild(badge('ok','self-recovering'));}else if(p.reversible===false){bw.appendChild(badge('warn','not easily undone'));}card.appendChild(bw);
var x=document.createElement('div');x.className='fx-x';x.textContent=p.explanation||'';card.appendChild(x);var c=document.createElement('div');c.className='fx-c';c.textContent=p.command||'';card.appendChild(c);
var row=document.createElement('div');row.className='fx-row';var ap=document.createElement('button');ap.className='fx-ap';ap.textContent=imp?'Apply (needs admin)':'Apply';var sk=document.createElement('button');sk.className='fx-sk';sk.textContent='Skip';var armed=false;
ap.onclick=function(){if(imp&&!armed){armed=true;ap.textContent='Confirm — changes system settings';ap.className='fx-ap fx-warn';return;}apply(p,ap,sk,row);};
sk.onclick=function(){row.innerHTML='<span class="fx-sk-d">Skipped</span>';};row.appendChild(ap);row.appendChild(sk);card.appendChild(row);log.scrollTop=log.scrollHeight;}
function apply(p,ap,sk,row){ap.disabled=true;sk.disabled=true;ap.textContent='Applying…';fetch('/ai/apply',{method:'POST',headers:{'Content-Type':'application/json','X-ITAI-Page':K},body:JSON.stringify({kind:p.kind,arg:p.arg||''})}).then(function(r){return r.json();}).then(function(j){var res=document.createElement('div');if(!j.ok){res.className='fx-res bad';res.textContent='⚠ '+(j.error||'failed');}else{res.className='fx-res ok';res.innerHTML='✓ Applied'+(j.output&&j.output.trim()?('<pre class="fx-out">'+esc(j.output)+'</pre>'):'');}row.replaceWith(res);log.scrollTop=log.scrollHeight;}).catch(function(e){ap.disabled=false;sk.disabled=false;ap.textContent='Apply';add('bot err','apply error: '+esc(''+e));});}
send.onclick=go;inp.addEventListener('keydown',function(e){if(e.key==='Enter')go();});
</script></body></html>"#;

const REQUEST_ADMIN_PAGE: &str = r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>IT-AI — Request Admin</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,'Segoe UI',Roboto,sans-serif;background:#0b0d13;color:#e7ebf2;min-height:100vh;padding:22px 20px}
h1{font-size:18px;font-weight:600;margin-bottom:8px}
.intro{font-size:13px;line-height:1.55;color:#9fb0c8;margin-bottom:20px}
label{display:block;font-size:12px;color:#8a93a6;margin:0 0 6px}
.field{margin-bottom:16px}
select,textarea{width:100%;background:#0b0d13;border:1px solid #212836;border-radius:10px;padding:10px 12px;color:#e7ebf2;font-size:14px;font-family:inherit}
select:focus,textarea:focus{outline:none;border-color:#5b9dff}
textarea{min-height:96px;resize:vertical;line-height:1.5}
#send{width:100%;background:#5b9dff;color:#fff;border:none;border-radius:10px;padding:11px 18px;font-size:14px;font-weight:600;cursor:pointer}
#send:disabled{opacity:.5;cursor:default}
.note{font-size:13px;margin-top:14px;line-height:1.5}
.note.err{color:#f0a0a0}
.done{font-size:14px;line-height:1.6;color:#7bd88f}
.done .sub{display:block;margin-top:8px;color:#9fb0c8;font-size:13px}
</style></head><body>
<div id="wrap">
<h1>&#128272; Request Admin Rights</h1>
<div class="intro">Ask an administrator for temporary local-admin on this computer. They'll approve or deny it &mdash; nothing changes until they do.</div>
<div class="field">
<label for="mins">How long do you need it?</label>
<select id="mins">
<option value="15">15 minutes</option>
<option value="30" selected>30 minutes</option>
<option value="60">1 hour</option>
<option value="120">2 hours</option>
</select>
</div>
<div class="field">
<label for="reason">Reason</label>
<textarea id="reason" placeholder="Why do you need admin? (e.g. install a printer driver)"></textarea>
</div>
<button id="send">Send request</button>
<div id="note" class="note"></div>
</div>
<script>
var K=(location.hash.match(/k=([0-9a-f]+)/)||[])[1]||sessionStorage.getItem('k')||'';if(K){sessionStorage.setItem('k',K);history.replaceState(null,'',location.pathname);}
var wrap=document.getElementById('wrap'),send=document.getElementById('send'),mins=document.getElementById('mins'),reason=document.getElementById('reason'),note=document.getElementById('note');
function esc(t){return (t+'').replace(/[&<>]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;'}[c];});}
send.onclick=function(){
note.className='note';note.textContent='';
send.disabled=true;send.textContent='Sending…';
fetch('/request-admin',{method:'POST',headers:{'Content-Type':'application/json','X-ITAI-Page':K},body:JSON.stringify({minutes:parseInt(mins.value,10),reason:reason.value})}).then(function(r){return r.json();}).then(function(j){
if(j&&j.ok){wrap.innerHTML='<h1>&#128272; Request Admin Rights</h1><div class="done">&#10003; Request sent &mdash; waiting for an administrator to approve.<span class="sub">You can close this window.</span></div>';return;}
send.disabled=false;send.textContent='Send request';
note.className='note err';note.textContent='⚠ '+esc((j&&j.error)||'Request failed. Please try again.');
}).catch(function(e){send.disabled=false;send.textContent='Send request';note.className='note err';note.textContent='⚠ '+esc(''+e);});
};
</script></body></html>"#;

pub struct Config {
    pub password: String,
    pub port: u16,
    pub quality: u8,
    pub max_width: u32,
    pub exec_enabled: bool,
    pub tls: bool,
    pub share: String,
    pub grabber: Grabber,
    pub cert: Option<(Vec<u8>, Vec<u8>)>,
    /// The hub-signed ML-DSA-65 leaf (hub 3.43.0+), served only to a controller that asks for it
    /// with ALPN `itai-pq/1`; everyone else gets `cert`. docs/PQ-SIGNATURES.md part 3.
    pub cert_mldsa: Option<(Vec<u8>, Vec<u8>)>,
    pub direct_token: String,
}

pub fn serve(cfg: Arc<Config>, input_tx: Sender<Ev>) {
    // A plaintext, loopback-only twin of the main server. It reuses the same
    // handler, so the relay can self-call every endpoint over 127.0.0.1 without
    // dealing with the self-signed TLS cert. Bound to 127.0.0.1 → not remotely
    // reachable; loopback requests are treated as authorized in `handle`.
    if let Ok(lb) = Server::http("127.0.0.1:0") {
        if let Some(addr) = lb.server_addr().to_ip() {
            LOOPBACK_PORT.store(addr.port(), std::sync::atomic::Ordering::Relaxed);
        }
        let lb = Arc::new(lb);
        for _ in 0..16 {
            let (s, c, tx) = (lb.clone(), cfg.clone(), input_tx.clone());
            std::thread::spawn(move || loop {
                match s.recv() {
                    Ok(req) => handle(req, &c, &tx),
                    Err(_) => break,
                }
            });
        }
    }

    // The public LAN listener is a convenience for direct (non-relay) access. A
    // relay-enrolled device is fully functional over the outbound tunnel plus the
    // loopback twin above, so failing to bind it must NOT kill the agent. This used
    // to `.expect()` — on the MAIN thread — so a taken port (a previous instance
    // still releasing it, or WSL mirroring localhost with Windows) panicked the
    // whole process, taking the relay thread with it. With `--background` stderr is
    // /dev/null, so the agent died silently right after printing "running in the
    // background" and never registered.
    let server = match lanbind::until_bound(cfg.port, &lanbind::PACE, || build_server(&cfg)) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!(
                "warn: could not bind port {} ({e}) — continuing with relay + loopback only",
                cfg.port
            );
            // Park the main thread so the process stays alive for the relay loop.
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    };
    let mut handles = Vec::new();
    for _ in 0..8 {
        let (s, c, tx) = (server.clone(), cfg.clone(), input_tx.clone());
        handles.push(std::thread::spawn(move || loop {
            match s.recv() {
                Ok(req) => handle(req, &c, &tx),
                Err(_) => break,
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
}

/// Bind the public LAN listener, or why it can't be bound. Never panics —
/// the caller degrades to relay + loopback rather than killing the agent.
fn build_server(cfg: &Config) -> Result<Server, lanbind::BindError> {
    // LAN-direct: a relay-enrolled device now binds 0.0.0.0 too, so a controller
    // that shares the LAN can skip the cloud round trip entirely. The listener
    // serves the hub-signed leaf cert fetched at startup (SANs = our LAN IPs), so
    // the controller validates us against the hub CA — no self-signed exception.
    // `authorized`/`privileged_path` are unchanged and still apply to every LAN
    // request: reachability is not authentication, the per-device token is.
    //
    // The listener is our vendored tiny_http (vendor/tiny_http, agent 3.22.0: rustls
    // 0.23 with aws-lc-rs, hybrid X25519MLKEM768 key exchange; before it pinned
    // rustls 0.20.9, RUSTSEC-2024-0336). It is a separate threadpool from the
    // outbound relay client: an attacker who exhausts these 8 threads takes down the
    // LAN shortcut, not the agent, and controllers fall back to the relay. Set
    // HIVE_LAN=0 to opt back out and bind loopback-only.
    let lan_ok = cfg.direct_token.is_empty()
        || std::env::var("HIVE_LAN").map(|v| v != "0").unwrap_or(true);
    let host = if lan_ok { "0.0.0.0" } else { "127.0.0.1" };
    let addr = format!("{host}:{}", cfg.port);
    if cfg.tls {
        let (c, k) = cfg.cert.clone().ok_or("TLS is on but there is no certificate")?;
        let pq = cfg.cert_mldsa.clone().map(|(c, k)| tiny_http::SslConfig { certificate: c, private_key: k });
        Server::https_pq(addr, tiny_http::SslConfig { certificate: c, private_key: k }, pq)
    } else {
        Server::http(addr)
    }
}

fn hdr(k: &str, v: &str) -> Header {
    Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap()
}

fn header_value(req: &Request, name: &'static str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_string())
}

/// Constant-time byte-equality (avoids the early-return timing oracle of `==` on
/// secrets). The length comparison can leak length, which is not sensitive here.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn authorized(req: &Request, cfg: &Config) -> bool {
    // A relay-enrolled agent carries a hub-issued per-device token. When set, a
    // non-loopback (LAN) request MUST present it (or the password) — there is NO
    // open-access bypass in this mode. This closes the "empty password ⇒ anyone on
    // the LAN can drive /exec,/update,…" hole: the default password is empty, so
    // without this gate a relay device would accept unauthenticated LAN commands.
    let relay_enrolled = !cfg.direct_token.is_empty();
    if relay_enrolled {
        if let Some(q) = req.url().split('?').nth(1) {
            if q.split('&').any(|kv| kv.strip_prefix("dtok=").map(|v| ct_eq(v, &cfg.direct_token)).unwrap_or(false)) {
                return true;
            }
        }
    }
    // No open access: a standalone agent (no relay enrollment) always has a password,
    // given or generated (`lanpass`); one it could not get leaves it refusing all.
    if let Some(v) = header_value(req, "Authorization") {
        if let Some(b64) = v.strip_prefix("Basic ") {
            if let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                if let Ok(s) = String::from_utf8(dec) {
                    if let Some((_, pass)) = s.split_once(':') {
                        return !cfg.password.is_empty() && ct_eq(pass, &cfg.password);
                    }
                }
            }
        }
    }
    false
}

fn json_resp(v: &serde_json::Value, code: u16) -> Resp {
    Response::from_string(v.to_string())
        .with_status_code(code)
        .with_header(hdr("Content-Type", "application/json"))
}

/// Endpoints that run code, read or write files, drive input, or change the
/// agent's own lifetime — the ones an attacker actually wants.
///
/// Loopback is NOT a credential. Every local process, running as ANY user, can
/// reach 127.0.0.1, while this agent may itself be running as SYSTEM (service /
/// `--install`) — so trusting loopback let an unprivileged local user drive
/// `/exec` at the agent's privilege, i.e. a local privilege escalation. A
/// relay-enrolled agent already holds a token, so it is required for these paths
/// even locally. The tray UI is unaffected: it only uses the static pages and the
/// hub forwarders (`/chat`, `/ai/*`, `/request-admin`), none of which execute
/// anything on this machine — the work they trigger comes back through the relay,
/// which presents the token. Screen and camera reads are included too: a frame of
/// someone's desktop is exactly the kind of thing another local user should not be
/// able to take silently. The built-in viewer page still works over the LAN (the
/// browser authenticates), and over the relay (which presents the token); only an
/// unauthenticated local browser hitting 127.0.0.1 loses its live image.
/// Privileged file-management / read endpoints that a STANDALONE agent still serves
/// to loopback without a credential (confined to its home). These disclose or write
/// files but do not run code or drive the device, so unauthenticated local access is
/// not the privilege escalation that the execution/control endpoints would be.
fn loopback_file_op(path: &str) -> bool {
    matches!(
        path,
        "/download"
            | "/list"
            | "/stat"
            | "/hash"
            | "/net-check"
            | "/file-status"
            | "/upload"
            | "/fetch-file"
            | "/xfer-start"
            | "/xfer-part"
            | "/xfer-status"
            | "/jobs/logs"
            | "/jobs/list"
            | "/schedule/list"
    )
}

fn privileged_path(path: &str) -> bool {
    matches!(
        path,
        "/exec"
            | "/frame"
            | "/screen"
            | "/screen/rtc"
            | "/screen/live"
            | "/displays"
            | "/logsearch"
            | "/isolate"
            | "/discover"
            | "/discover/status"
            | "/discover/stop"
            | "/identify"
            | "/identify/status"
            | "/fingerprint"
            | "/chat/push"
            | "/chat/log"
            | "/sas"
            | "/camera"
            | "/stream"
            | "/camstream"
            | "/input"
            | "/clipboard"
            | "/clipboard/file"
            | "/wol"
            | "/update"
            | "/restart"
            | "/dissolve"
            | "/socks/open"
            | "/socks/up"
            | "/socks/down"
            | "/socks/close"
            | "/socks/ping"
            | "/socks/rtc"
            | "/move"
            | "/elevate"
            | "/boot-service"
            | "/persist"
            | "/download"
            | "/list"
            | "/stat"
            | "/hash"
            | "/net-check"
            | "/upload"
            | "/fetch-file"
            | "/file-status"
            | "/xfer-start"
            | "/xfer-part"
            | "/xfer-status"
            | "/schedule/add"
            | "/schedule/del"
            | "/schedule/list"
            | "/jobs/start"
            | "/jobs/logs"
            | "/jobs/stop"
            | "/jobs/list"
            | "/monitor"
            | "/monitor/note"
            | "/extra-screen"
            | "/e2e/v1/open"
            | "/e2e/v1/call"
    ) || path.starts_with("/shell/")
        || path.starts_with("/vpn/")
}

fn handle(mut req: Request, cfg: &Config, tx: &Sender<Ev>) {
    let method = req.method().clone();
    let url = req.url().to_string();
    let path = url.split('?').next().unwrap_or("/").to_string();
    // See `privileged_path`: loopback alone authorizes only the harmless local
    // surface. A LAN-only agent (no relay enrollment, so no token to present)
    // keeps the old behaviour so local dev is not broken.
    let is_local = req.remote_addr().map(|a| a.ip().is_loopback()).unwrap_or(false);
    // An E2E1 inner request (e2edev.rs): its session was opened on the hub's signed permission,
    // so it needs no LAN token, but it reaches only the privileged endpoints, every one of which
    // the LAN-direct capability gate below checks (it is not loopback).
    let e2e_inner = crate::e2edev::is_inner(req.remote_addr());
    if e2e_inner && (!privileged_path(&path) || cfg.direct_token.is_empty()) {
        let _ = req.respond(Response::from_string(format!("{path} is not reachable over E2E1")).with_status_code(403));
        return;
    }
    // A file shared to another IT-AI instance (agent 3.40.0): a device enrolled elsewhere pulls it
    // over the LAN with the share capability this device's hub signed, and no LAN token (it is
    // not this hub's controller). Nothing else is reachable that way.
    if method == Method::Get && path == "/share" {
        share_ep(req, &url, cfg);
        return;
    }
    // A proxy's traffic (socks.rs): only end to end, and its secret, which the hub never had, is
    // the authorization. Under strict governance the gate before this one has already refused it.
    if matches!(path.as_str(), "/socks/up" | "/socks/down" | "/socks/close" | "/socks/ping" | "/socks/rtc") {
        if !e2e_inner {
            let _ = req.respond(Response::from_string(format!("{path} is served only end to end")).with_status_code(403));
            return;
        }
        let q = |k: &str| query_val(&url, k).unwrap_or_default();
        let n = |k: &str| q(k).parse().unwrap_or(0);
        let (st, b) = crate::socks::call(&path, &q("k"), n("seq"), n("ack"), &percent_decode(&q("stun")), || {
            let mut b = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), 4 << 20), &mut b);
            b
        });
        let _ = req.respond(Response::from_data(b).with_status_code(st));
        return;
    }
    // Execution/control/surveillance endpoints (/exec, /input, /screen, /update, …)
    // ALWAYS need auth, even on loopback. Earlier a standalone agent (empty
    // direct_token) was exempt from auth on EVERY loopback path, so any local process
    // — any user's code, a browser hitting 127.0.0.1, a sandboxed app — could drive
    // /exec as the agent's account (root/SYSTEM) with no credential. A standalone
    // agent always has a LAN password (given or generated by `lanpass`), so a
    // legitimate local client presents it. File-management endpoints (download, list,
    // upload, stat, …) stay open to loopback for a standalone agent: they are confined
    // to its home and a local caller usually has equivalent file access already, so
    // they are not an escalation the way running code as the service account is. A
    // relay agent (non-empty direct_token) still authenticates every privileged path
    // on loopback exactly as before — its own self-call carries its dtok.
    let local_exempt = is_local
        && (!privileged_path(&path) || (cfg.direct_token.is_empty() && loopback_file_op(&path)));
    if !local_exempt && !e2e_inner && !authorized(&req, cfg) {
        let _ = req.respond(
            Response::from_string("Authentication required")
                .with_status_code(401)
                .with_header(hdr("WWW-Authenticate", "Basic realm=\"IT-AI\"")),
        );
        return;
    }
    // LAN-direct capability gate. A non-loopback request can only have arrived on
    // the public listener: the relay drives this agent by self-calling the
    // loopback twin, so relay traffic and local traffic are both `is_local` and
    // neither reaches this check. Nothing above it changed — `authorized` and
    // `privileged_path` still decide exactly what they decided before, and this
    // only ever REMOVES access from the one path that previously had none of the
    // hub's per-call controls applied to it.
    //
    // Three endpoints bind their capability to the request body (`/exec`, `/input`,
    // `/jobs/start`), so it is read here and handed down rather than re-read (tiny_http's
    // reader is one-shot). Only those — an `/upload` body must not be pulled into memory to
    // authorize it.
    // Strict governance (gov.rs): a privileged endpoint answers only end to end, where this device
    // classifies, approves and audits it itself. The relay (where the hub decides) and LAN-direct
    // (where a hub-minted capability decides) are refused. A LAN-only agent with no enrollment
    // has no policy and is not affected.
    if !e2e_inner && privileged_path(&path) && !path.starts_with("/e2e/v1/") && !(is_local && cfg.direct_token.is_empty()) {
        let via = if req.headers().iter().any(|h| h.field.equiv(crate::monitor::VIA_HEADER) && h.value.as_str() == "relay") {
            "the hub relay"
        } else if is_local {
            "loopback"
        } else {
            "LAN-direct"
        };
        let actor = req.headers().iter().find(|h| h.field.equiv(crate::monitor::ACTOR_HEADER)).map(|h| it_ai_cap::actor_decode(h.value.as_str())).unwrap_or_default();
        if let Some(why) = crate::gov::refuse_plaintext(method.as_str(), &path, &actor, via) {
            let _ = req.respond(Response::from_string(why).with_status_code(403));
            return;
        }
    }
    let lan_direct = !is_local && !cfg.direct_token.is_empty() && privileged_path(&path);
    let prebody: Option<String> = if method == Method::Post && matches!(path.as_str(), "/exec" | "/input" | "/jobs/start" | "/screen/live") {
        let mut s = String::new();
        let _ = req.as_reader().read_to_string(&mut s);
        Some(s)
    } else {
        None
    };
    // The live screen's requests are under the lease the hub granted it (live.rs).
    let live = e2e_inner && crate::live::allows(method.as_str(), &path);
    if lan_direct && !live {
        let parsed = prebody.as_deref().and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok());
        if let Err(e) = capability_ok(&req, &path, parsed.as_ref()) {
            let _ = req.respond(Response::from_string(e.as_str()).with_status_code(403));
            return;
        }
    }
    let prebody = prebody.unwrap_or_default();
    // Monitor mode (monitor.rs): who sent this (a label only), and the action on the screen.
    let actor = req
        .headers()
        .iter()
        .find(|h| h.field.equiv(crate::monitor::ACTOR_HEADER))
        .map(|h| it_ai_cap::actor_decode(h.value.as_str()))
        .unwrap_or_else(|| if is_local { "hub".to_string() } else { "LAN-direct".to_string() });
    let via_relay = req.headers().iter().any(|h| h.field.equiv(crate::monitor::VIA_HEADER) && h.value.as_str() == "relay");
    crate::monitor::set_via(if via_relay {
        "hub relay".to_string()
    } else if crate::e2edev::is_inner(req.remote_addr()) {
        "end-to-end (E2E1) through the hub".to_string()
    } else if !is_local {
        format!("LAN-direct from {}", req.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default())
    } else {
        "this machine".to_string()
    });
    if crate::monitor::on() {
        let query = url.split_once('?').map(|(_, q)| q).unwrap_or("");
        if let Some((kind, text, every)) = crate::monitor::describe(method.as_str(), &path, query, &prebody) {
            crate::monitor::record(&actor, kind, &text, "", None, every);
        }
    }
    // Live MJPEG streams have their own body type (a Read that never ends), so
    // they can't flow through the `Resp` (Cursor) match below — respond directly.
    if method == Method::Get && path == "/stream" {
        stream_screen(req, cfg, &url);
        return;
    }
    if method == Method::Get && path == "/camstream" {
        let index = query_index(&url);
        stream_camera(req, cfg, index);
        return;
    }
    let resp = match (&method, path.as_str()) {
        (Method::Get, "/") => Response::from_string(PAGE).with_header(hdr("Content-Type", "text/html")),
        (Method::Get, "/chat") => Response::from_string(CHAT_PAGE).with_header(hdr("Content-Type", "text/html")),
        (Method::Get, "/opchat") if is_local => Response::from_string(OPCHAT_PAGE).with_header(hdr("Content-Type", "text/html; charset=utf-8")),
        (Method::Post, "/chat/push") => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16 * 1024), &mut b);
            let text = serde_json::from_str::<serde_json::Value>(&b).ok().and_then(|v| v.get("text").and_then(|t| t.as_str()).map(String::from)).unwrap_or_default();
            if text.trim().is_empty() {
                json_resp(&serde_json::json!({"ok": false, "error": "empty message"}), 400)
            } else {
                let m = crate::opchat::push_operator(text.trim());
                json_resp(&serde_json::json!({"ok": true, "seq": m.seq}), 200)
            }
        }
        (Method::Get, "/chat/log") => {
            let since = query_val(&url, "since").and_then(|s| s.parse().ok()).unwrap_or(0);
            json_resp(&serde_json::json!({"ok": true, "messages": crate::opchat::since(since)}), 200)
        }
        (Method::Post, "/chat/reply") if is_local => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16 * 1024), &mut b);
            let text = serde_json::from_str::<serde_json::Value>(&b).ok().and_then(|v| v.get("text").and_then(|t| t.as_str()).map(String::from)).unwrap_or_default();
            if text.trim().is_empty() {
                json_resp(&serde_json::json!({"ok": false}), 400)
            } else {
                let m = crate::opchat::push_user(text.trim());
                json_resp(&serde_json::json!({"ok": true, "seq": m.seq}), 200)
            }
        }
        (Method::Get, "/request-admin") => Response::from_string(REQUEST_ADMIN_PAGE).with_header(hdr("Content-Type", "text/html")),
        (Method::Post, "/request-admin" | "/ai/chat" | "/ai/apply") if !page_ok(&req, page_key()) => page_refused(),
        (Method::Post, "/request-admin") => request_admin_forward(&mut req),
        (Method::Post, "/ai/chat") => ai_chat_forward(&mut req),
        (Method::Post, "/ai/apply") => ai_apply_forward(&mut req),
        (Method::Get, "/frame") => frame_ep(cfg, &url),
        (Method::Get, "/screen") => screen_ep(cfg, &url),
        (Method::Post, "/screen/live") => {
            let (st, v) = crate::live::open(prebody.as_bytes());
            json_resp(&v, st)
        }
        (Method::Post, "/screen/rtc") => screen_rtc_ep(&mut req, &url, cfg, tx, &actor),
        (Method::Get, "/displays") => json_resp(&displays_json(), 200),
        (Method::Get, "/logsearch") => logsearch_ep(&url),
        (Method::Post, "/isolate") => isolate_ep(&url),
        (Method::Post, "/discover") => discover_ep(&mut req),
        (Method::Get, "/discover/status") => json_resp(&crate::netscan::progress::status(), 200),
        (Method::Post, "/discover/stop") => json_resp(&serde_json::json!({"ok": true, "was_running": crate::netscan::progress::stop()}), 200),
        (Method::Post, "/identify") => identify_ep(&mut req),
        (Method::Get, "/identify/status") => identify_status_ep(&url),
        (Method::Post, "/fingerprint") => fingerprint_ep(&mut req),
        (Method::Post, "/sas") => sas_ep(),
        (Method::Get, "/camera") => camera_ep(&url, cfg),
        (Method::Post, "/input") => {
            // Under a lease, several at once: what was typed while the last ones were on their way.
            match live.then(|| serde_json::from_str::<Vec<serde_json::Value>>(&prebody).ok()).flatten() {
                Some(l) => l.iter().for_each(|ev| input_ep(&ev.to_string(), tx)),
                None => input_ep(&prebody, tx),
            }
            Response::from_string("").with_status_code(204)
        }
        (Method::Post, "/exec") => {
            let r = exec_ep(&prebody, cfg);
            if crate::monitor::on() {
                let code = r.status_code().0;
                let body = {
                    use std::io::Read as _;
                    let mut b = Vec::new();
                    let _ = r.into_reader().read_to_end(&mut b);
                    b
                };
                crate::monitor::record_run(&actor, "run", &prebody, &body);
                Response::from_data(body).with_status_code(code).with_header(hdr("Content-Type", "application/json"))
            } else {
                r
            }
        }
        (Method::Post, "/monitor") => {
            let on = matches!(query_val(&url, "on").as_deref(), Some("1" | "true" | "on"));
            match crate::monitor::set(on, &actor) {
                Ok(msg) => json_resp(&serde_json::json!({"ok": true, "on": on, "message": msg}), 200),
                Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e}), 409),
            }
        }
        (Method::Post, "/extra-screen") => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 4096), &mut b);
            let (st, v) = crate::extrascreen::call(&serde_json::from_str(&b).unwrap_or_default());
            json_resp(&v, st)
        }
        (Method::Post, "/monitor/note") => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16 * 1024), &mut b);
            let text = serde_json::from_str::<serde_json::Value>(&b).ok().and_then(|v| v.get("text").and_then(|t| t.as_str()).map(String::from)).unwrap_or(b);
            match crate::monitor::note(&actor, &text) {
                Ok(()) => json_resp(&serde_json::json!({"ok": true}), 200),
                Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e}), 409),
            }
        }
        (Method::Post, "/monitor/close") if is_local => {
            if crate::monitor::close_by_person(&query_val(&url, "k").unwrap_or_default()) {
                json_resp(&serde_json::json!({"ok": true}), 200)
            } else {
                json_resp(&serde_json::json!({"ok": false}), 403)
            }
        }
        (Method::Post, "/monitor/update") if is_local => match crate::monitor::update_by_person(&query_val(&url, "k").unwrap_or_default()) {
            Ok(m) => json_resp(&serde_json::json!({"ok": true, "message": m}), 200),
            Err((st, e)) => json_resp(&serde_json::json!({"ok": false, "error": e}), st),
        },
        (Method::Post, "/monitor/approval") if is_local => {
            let q = |k| query_val(&url, k).unwrap_or_default();
            match crate::monitor::decide_by_person(&q("k"), &q("aid"), &q("decision")) {
                Ok(m) => json_resp(&serde_json::json!({"ok": true, "message": m}), 200),
                Err((st, e)) => json_resp(&serde_json::json!({"ok": false, "error": e}), st),
            }
        }
        (Method::Post, "/monitor/away") if is_local => {
            let ok = crate::monitor::front(&query_val(&url, "k").unwrap_or_default(), false, None);
            json_resp(&serde_json::json!({"ok": ok}), if ok { 200 } else { 403 })
        }
        (Method::Get, "/monitor/view") if is_local => Response::from_string(crate::monitor::PAGE).with_header(hdr("Content-Type", "text/html; charset=utf-8")),
        // App-update notification (loopback-only, key-gated): the small window the
        // agent opens on the device while winget updates an app.
        (Method::Get, "/notify/view") if is_local => Response::from_string(crate::appnotify::PAGE).with_header(hdr("Content-Type", "text/html; charset=utf-8")),
        (Method::Get, "/notify/state") if is_local => match crate::appnotify::state_json(&query_val(&url, "k").unwrap_or_default()) {
            Some(j) => Response::from_string(j).with_header(hdr("Content-Type", "application/json")),
            None => Response::from_string(String::new()).with_status_code(403),
        },
        (Method::Post, "/notify/mute") if is_local => {
            if crate::appnotify::valid_key(&query_val(&url, "k").unwrap_or_default()) {
                crate::appnotify::set_muted(query_val(&url, "on").as_deref() == Some("1"));
                json_resp(&serde_json::json!({"ok": true}), 200)
            } else {
                json_resp(&serde_json::json!({"ok": false}), 403)
            }
        }
        (Method::Get, "/monitor/events") if is_local => {
            let k = query_val(&url, "k").unwrap_or_default();
            let after = query_val(&url, "after").and_then(|a| a.parse().ok()).unwrap_or(0);
            if let Some(f) = query_val(&url, "front") {
                crate::monitor::front(&k, f == "1", query_val(&url, "wl").map(|w| w == "1"));
            }
            match crate::monitor::events_json(&k, after) {
                Some(v) => json_resp(&v, 200),
                None => json_resp(&serde_json::json!({"ok": false}), 403),
            }
        }
        (Method::Post, "/e2e/v1/open") => crate::e2edev::open_ep(&mut req, hub_mldsa_key()),
        (Method::Post, "/e2e/v1/call") => {
            let sid = query_val(&url, "sid").unwrap_or_default();
            crate::e2edev::call_ep(&mut req, &sid, |inner| handle(inner, cfg, tx))
        }
        (Method::Get, "/wol") => wol_ep(&url),
        (Method::Post, "/schedule/add") => {
            let mut b = String::new();
            let _ = req.as_reader().read_to_string(&mut b);
            crate::schedule::add(serde_json::from_str(&b).unwrap_or_default());
            json_resp(&serde_json::json!({"ok": true}), 200)
        }
        (Method::Post, "/schedule/del") => {
            let mut b = String::new();
            let _ = req.as_reader().read_to_string(&mut b);
            let id = serde_json::from_str::<serde_json::Value>(&b).ok().and_then(|v| v.get("id").and_then(|x| x.as_str()).map(String::from)).unwrap_or_default();
            crate::schedule::del(&id);
            json_resp(&serde_json::json!({"ok": true}), 200)
        }
        (Method::Get, "/schedule/list") => json_resp(&crate::schedule::list(), 200),
        (Method::Post, "/socks/open") => {
            let q = |k: &str| query_val(&url, k).unwrap_or_default();
            if !cfg.exec_enabled {
                json_resp(&serde_json::json!({"ok": false, "error": "this device does not allow commands or proxies (SCREEN_EXEC=0)"}), 403)
            } else {
                match crate::socks::open(&q("key"), q("minutes").parse().unwrap_or(480)) {
                    Ok(()) => json_resp(&serde_json::json!({"ok": true}), 200),
                    Err((st, e)) => json_resp(&serde_json::json!({"ok": false, "error": e}), st),
                }
            }
        }
        (Method::Post, "/shell/open") => shell_open_ep(cfg),
        (Method::Post, "/shell/rtc") => shell_rtc_ep(&mut req, &url, cfg),
        (Method::Get, "/shell/read") => shell_read_ep(&url),
        (Method::Post, "/shell/input") => shell_input_ep(&mut req, &url),
        (Method::Post, "/shell/resize") => {
            let sid = query_val(&url, "sid").unwrap_or_default();
            let cols = query_val(&url, "cols").and_then(|v| v.parse().ok()).unwrap_or(120);
            let rows = query_val(&url, "rows").and_then(|v| v.parse().ok()).unwrap_or(30);
            crate::shell::resize(&sid, cols, rows);
            Response::from_string("").with_status_code(204)
        }
        (Method::Post, "/shell/close") => {
            crate::shell::close(&query_val(&url, "sid").unwrap_or_default());
            Response::from_string("closed")
        }
        (Method::Post, "/update") => update_ep(&mut req),
        (Method::Post, "/dissolve") => dissolve_ep(),
        (Method::Get, "/restart") => {
            let (v, st) = crate::restart::get_ep();
            json_resp(&v, st)
        }
        (Method::Post, "/restart") => {
            let (v, st) = crate::restart::post_ep();
            json_resp(&v, st)
        }
        (Method::Post, "/move") => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16 * 1024), &mut b);
            let (v, st) = crate::hubmove::move_ep(&b);
            json_resp(&v, st)
        }
        (Method::Get, "/elevate") => {
            let (v, st) = crate::elevate::get_ep();
            json_resp(&v, st)
        }
        (Method::Post, "/elevate") => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 32 * 1024), &mut b);
            let (v, st) = crate::elevate::post_ep(&b);
            json_resp(&v, st)
        }
        #[cfg(windows)]
        (Method::Get, "/boot-service") => {
            let (v, st) = crate::winservice::get_ep();
            json_resp(&v, st)
        }
        #[cfg(windows)]
        (Method::Post, "/boot-service") => {
            let (v, st) = crate::winservice::post_ep();
            json_resp(&v, st)
        }
        (Method::Post, "/persist") => persist_ep(),
        (Method::Get, "/download") => download_ep(&url, cfg),
        (Method::Get, "/list") => fsread::list_ep(&url, cfg),
        (Method::Get, "/stat") => fsread::stat_ep(&url, cfg),
        (Method::Get, "/hash") => fsread::hash_ep(&url, cfg),
        (Method::Get, "/net-check") => netcheck::net_check_ep(),
        (Method::Post, "/upload") => upload_ep(&mut req, cfg),
        (Method::Get, "/clipboard") => {
            let (st, v) = crate::clipboard::get_ep();
            json_resp(&v, st)
        }
        (Method::Post, "/clipboard") => {
            let mut b = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), (crate::clipboard::MAX_TEXT * 2) as u64), &mut b);
            let (st, v) = crate::clipboard::set_ep(&b);
            json_resp(&v, st)
        }
        (Method::Post, "/clipboard/file") => {
            let declared = req.body_length();
            if declared.is_some_and(|n| n > crate::clipboard::MAX_FILE) {
                json_resp(&serde_json::json!({"ok": false, "error": "file too large for the live view: use the Files browser"}), 413)
            } else {
                let lim = std::io::Read::take(req.as_reader(), crate::clipboard::MAX_FILE as u64 + 1);
                match read_declared(lim, declared) {
                    Ok(b) => {
                        let (st, v) = crate::clipboard::file_ep(&percent_decode(&query_val(&url, "name").unwrap_or_default()), &b);
                        json_resp(&v, st)
                    }
                    Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
                }
            }
        }
        (Method::Post, "/fetch-file") => fetch_file_ep(&mut req, cfg),
        (Method::Get, "/file-status") => file_status_ep(&url),
        (Method::Post, "/xfer-start") => xfer_start_ep(&mut req, cfg),
        (Method::Put, "/xfer-part") => {
            let i = query_val(&url, "i").and_then(|v| v.parse().ok());
            let (xfer, sha, enc) = (query_val(&url, "xfer"), query_val(&url, "sha256"), query_val(&url, "enc"));
            let len = req.body_length();
            let (v, code) = crate::xfer::put_part(&xfer.unwrap_or_default(), i, &sha.unwrap_or_default(), &enc.unwrap_or_default(), len, req.as_reader());
            json_resp(&v, code)
        }
        (Method::Get, "/xfer-status") => json_resp(&crate::xfer::status(&query_val(&url, "xfer").unwrap_or_default()), 200),
        (Method::Post, "/jobs/start") => {
            if !cfg.exec_enabled {
                json_resp(&serde_json::json!({"ok": false, "error": "remote exec disabled"}), 403)
            } else {
                // Read above (`prebody`): a job's capability binds its command.
                let b = &prebody;
                let (v, code) = crate::jobs::start_ep(b, shell_command);
                crate::monitor::record_run(&actor, "job", b, v.to_string().as_bytes());
                json_resp(&v, code)
            }
        }
        (Method::Get, "/jobs/logs") => {
            let id = query_val(&url, "id").unwrap_or_default();
            let (off, max) = (query_val(&url, "offset"), query_val(&url, "max"));
            let (v, code) = crate::jobs::logs_ep(&id, off.as_deref(), max.as_deref(), as_user(&url));
            json_resp(&v, code)
        }
        (Method::Post, "/jobs/stop") => {
            let (v, code) = crate::jobs::stop_ep(&query_val(&url, "id").unwrap_or_default(), as_user(&url));
            json_resp(&v, code)
        }
        (Method::Get, "/jobs/list") => {
            let (v, code) = crate::jobs::list_ep(as_user(&url));
            json_resp(&v, code)
        }
        (Method::Get, "/vpn/status") => json_resp(&crate::vpn::status(), 200),
        (Method::Post, "/vpn/apply") => {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 1 << 20), &mut b);
            let (v, code) = crate::vpn::apply_ep(&b);
            json_resp(&v, code)
        }
        (Method::Post, "/vpn/disable") => {
            let (v, code) = crate::vpn::disable_ep();
            json_resp(&v, code)
        }
        _ => Response::from_string("not found").with_status_code(404),
    };
    let _ = req.respond(resp);
}

fn update_ep(req: &mut Request) -> Resp {
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);
    let url = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v.get("url").and_then(|u| u.as_str()).map(String::from));
    let url = match url {
        Some(u) => u,
        None => return Response::from_string("no url").with_status_code(400),
    };
    update_from(&url)
}

/// Install the agent build at `url` (signature-checked) and restart: the hub's `/update`, and
/// the monitor page's Update button (3.35.4).
pub fn update_from(url: &str) -> Resp {
    let url = url.to_string();
    // Only accept HTTPS update sources (no plaintext http:// MITM surface).
    if !url.starts_with("https://") {
        return Response::from_string("update url must be https").with_status_code(400);
    }
    // A FIPS agent installs only a FIPS build; a hub that does not know this agent is one
    // would otherwise replace it with the default build.
    if !crate::asset::update_keeps_fips(&url) {
        return Response::from_string("a FIPS agent updates only to a -fips build").with_status_code(400);
    }
    // One update at a time (see `updatelock`). Refuse rather than wait: this is the
    // HTTP thread, and the other update may be mid-download for minutes.
    let Some(slot) = crate::updatelock::try_begin() else {
        return Response::from_string("an update is already in progress; try again shortly").with_status_code(409);
    };
    // Running as IT-AI.app: install the signed app, never the bare binary (see `appbundle`).
    if crate::appbundle::running_bundle().is_some() {
        let Some(zip) = crate::appbundle::zip_url(&url) else {
            return Response::from_string("cannot derive the app zip from the update url").with_status_code(400);
        };
        return match crate::appbundle::install(&zip, slot) {
            Ok(crate::appbundle::Outcome::Current(v)) => {
                Response::from_string(format!("the published app ({v}) is not newer than this one; nothing to do"))
            }
            Ok(crate::appbundle::Outcome::Installed(v)) => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(700));
                    std::process::exit(0);
                });
                Response::from_string(format!("updated the app to {v}; restarting"))
            }
            Err(e) => {
                eprintln!("update: {e}");
                Response::from_string(e).with_status_code(500)
            }
        };
    }
    // A bare-binary Mac agent moves into the signed app instead (see `appbundle::migrate`);
    // when it can't, it updates the binary as before. Not a FIPS one: IT-AI.app is the
    // default build.
    if cfg!(target_os = "macos") && !it_ai_crypto::FIPS {
        match crate::appbundle::migrate(&url) {
            Ok(crate::appbundle::Outcome::Installed(v)) => {
                slot.hold_until_exit();
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(700));
                    std::process::exit(0);
                });
                return Response::from_string(format!("moved into {} {v}; restarting", crate::appbundle::APP_NAME));
            }
            Ok(crate::appbundle::Outcome::Current(v)) => eprintln!("update: the published app ({v}) is older than this agent; updating the binary"),
            Err(e) => eprintln!("update: {e}"),
        }
    }
    let bytes = match download_bytes(&url) {
        Some(b) if !b.is_empty() => b,
        _ => return Response::from_string("download failed").with_status_code(502),
    };
    // Already running exactly this build: installing it again would only restart
    // the agent and drop its tunnel. A hub that keeps pushing the same binary must
    // not be able to turn that into a restart loop. Nothing is installed on this
    // path, so there is nothing for the signature check below to protect.
    if crate::updatecheck::is_running_binary(&bytes) {
        return Response::from_string(format!("already running this build ({} bytes); nothing to do", bytes.len()));
    }
    // Refuse to self-replace with an unsigned/forged binary: require every
    // detached signature in `updatesig::UPDATE_KEYS` (served as <url><suffix>) to
    // verify against its pinned key.
    match crate::updatesig::verify_update(&bytes, |suffix| download_bytes(&format!("{url}{suffix}"))) {
        Ok(()) => {}
        Err(crate::updatesig::SigError::Missing) => {
            return Response::from_string("update signature missing").with_status_code(400)
        }
        Err(crate::updatesig::SigError::Invalid) => {
            return Response::from_string("update signature invalid").with_status_code(400)
        }
    }
    // Anti-rollback. The signature only proves the bytes are a genuine signed build,
    // not that they are a NEWER one — every official build is signed with the same
    // key, so a malicious or MITM'd source could feed back an old, vulnerable build.
    // The version lives inside the (now verified) bytes, so it is authentic: refuse a
    // build older than the one running, or one with no version marker at all (every
    // build from this release on carries one, so a marker-less candidate is older).
    let running = env!("CARGO_PKG_VERSION");
    match crate::updatecheck::embedded_version(&bytes) {
        Some(cand) if crate::monitor::is_newer(running, &cand) => {
            return Response::from_string(format!("refusing downgrade: build {cand} is older than the running {running}")).with_status_code(409);
        }
        None => {
            return Response::from_string(format!("refusing update: the downloaded build carries no version marker, so it is not newer than {running}")).with_status_code(409);
        }
        Some(_) => {}
    }
    if !apply_update(slot, &bytes) {
        return Response::from_string("update failed").with_status_code(500);
    }
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(700));
        std::process::exit(0);
    });
    Response::from_string(format!("updated ({} bytes); restarting", bytes.len()))
}

/// Replace the running executable with `bytes` and restart it (same args). On
/// Unix this `execv`s in place (same PID, inherited env + fds; the old listening
/// socket closes on exec) — which avoids the spawn-then-exit race where the new
/// process tried to bind :8765 before the old one released it and panicked with
/// AddrInUse. On Windows it spawns a fresh process; the caller then exits.
///
/// `slot` proves the caller holds the one-update-at-a-time lock. It is released
/// if the update fails and held for good once the replacement has launched.
pub(crate) fn apply_update(slot: crate::updatelock::UpdateSlot, bytes: &[u8]) -> bool {
    // A hub may serve an older agent, which Windows could not start as a service any more.
    #[cfg(windows)]
    if crate::winservice::running() && !crate::winservice::can_be_service(bytes) {
        eprintln!("update: the agent this hub serves is too old to run as a Windows service; staying on {}", crate::VERSION);
        return false;
    }
    // Resolve our own path BEFORE self_replace. Afterwards, on Linux, the running
    // binary's inode is unlinked and current_exe() returns a stale
    // ".../it-ai (deleted)" path — exec/spawn against that fail with ENOENT, so we'd
    // be unable to restart. Capturing it here keeps a valid path that resolves to
    // the freshly written binary. (This is what killed an unsupervised agent on
    // 2.24.1→2.24.3: relaunch silently failed, yet the caller still exited.)
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("update: current_exe failed: {e}");
            return false;
        }
    };
    // A UNIQUE temp path per call. A fixed "it-ai-update.bin" was shared by the two
    // updaters a relay agent runs at once — the auto_update_relay loop and a
    // hub-pushed POST /update. `std::fs::write` opens with O_TRUNC, so it zeroes the
    // file before writing; if the other updater's self_replace copied it during that
    // window it copied 0 bytes and renamed a 0-byte file over the launch path. That
    // is the LMmOS-AHGQCQ0G6CR brick (2026-09-01, during the hub's OOM restart loop
    // re-pushing /update). A per-call name means the two never touch the same file.
    let tmp = std::env::temp_dir().join(format!(
        "it-ai-update-{}-{}.bin",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    ));
    if std::fs::write(&tmp, bytes).is_err() {
        return false;
    }
    let replaced = self_replace::self_replace(&tmp).is_ok();
    let _ = std::fs::remove_file(&tmp);
    // POST-CONDITION: the launch path must end up holding the new binary, or we
    // must not exit. See `selfheal` for why, and for the tests.
    if !crate::selfheal::ensure_installed(&exe, bytes, replaced) {
        return false;
    }
    restart_exe(slot, &exe)
}

/// Restart this agent as it is (`hubmove`): the same handover as after an update. True when
/// the replacement has launched and this process should exit.
pub(crate) fn restart_agent(slot: crate::updatelock::UpdateSlot) -> bool {
    match std::env::current_exe() {
        Ok(exe) => restart_exe(slot, &exe),
        Err(e) => {
            eprintln!("restart: current_exe failed: {e}");
            false
        }
    }
}

fn restart_exe(slot: crate::updatelock::UpdateSlot, exe: &std::path::Path) -> bool {
    // Windows starts a service again when it ends by itself; a child of it would be a second agent.
    #[cfg(windows)]
    if crate::winservice::running() {
        slot.hold_until_exit();
        return true;
    }
    // Same args, except a relay token moves from argv to HIVE_RELAY_TOKEN so the
    // restarted agent doesn't carry it on its command line.
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(unix)]
    {
        // exec() replaces the process on success and never returns; if it returns,
        // it failed — fall through and spawn a fresh process instead.
        let e = crate::instance::exec(crate::relaycred::restart_command(exe, args.clone()));
        eprintln!("update: exec failed ({e}); spawning a replacement instead");
    }
    // Report whether the replacement actually launched. Callers must NOT exit the
    // still-running process when this is false — a failed relaunch with no
    // supervisor would otherwise leave the device dead.
    #[cfg(windows)]
    let mut c = update_restart_command(exe, args, &crate::log_path());
    #[cfg(not(windows))]
    let mut c = crate::relaycred::restart_command(exe, args);
    match c.spawn() {
        Ok(_) => {
            slot.hold_until_exit();
            true
        }
        Err(e) => {
            eprintln!("update: relaunch failed: {e}; staying on the current version");
            false
        }
    }
}

/// The process a Windows self-update starts in place of this one: same args
/// (the token in its environment, see `restart_command`), windowless and
/// detached. A plain spawn pops a fresh console window (the "second terminal"
/// after an update) and ties the new agent to the old console: CREATE_NO_WINDOW
/// hides it, and a new process group with no stdin detaches it from ours so it
/// lives on after this process exits. Its stdout+stderr are appended to the same
/// `agent.log` a `--background` start writes (`logfile::redirect`); before 3.8.2
/// they went to null, so an updated Windows agent logged nowhere. Unix does not
/// use this: it `exec`s, which keeps the old process's stdout/stderr (agent.log
/// since 3.8.3 unless a terminal, file or service journal: `logfile::adopt_stdio`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn update_restart_command(exe: &std::path::Path, args: Vec<String>, log: &std::path::Path) -> std::process::Command {
    let mut c = crate::relaycred::restart_command(exe, args);
    c.stdin(std::process::Stdio::null());
    crate::logfile::redirect(&mut c, log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000 | 0x0000_0200); // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
    }
    c
}

/// GET /wol?mac=AA:BB:CC:DD:EE:FF — this (online) agent broadcasts a Wake-on-LAN
/// magic packet on its LAN, so the hub can wake a SLEEPING peer it can't reach
/// directly. Pure UDP broadcast; no elevation needed. (#39)
fn wol_ep(url: &str) -> Resp {
    let mac = url
        .split('?')
        .nth(1)
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("mac=")))
        .unwrap_or("")
        .to_string();
    match send_wol(&mac) {
        Ok(()) => json_resp(&serde_json::json!({"ok": true, "woke": mac}), 200),
        Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
    }
}

/// Broadcast a Wake-on-LAN magic packet (6× 0xFF then 16× the MAC) to the LAN
/// broadcast address on UDP/9. Accepts `:` or `-` separated MACs.
fn send_wol(mac: &str) -> Result<(), String> {
    let hex: Vec<u8> = mac
        .split(|c| c == ':' || c == '-')
        .filter(|s| !s.is_empty())
        .map(|b| u8::from_str_radix(b, 16).map_err(|_| format!("bad MAC octet '{b}'")))
        .collect::<Result<Vec<u8>, _>>()?;
    if hex.len() != 6 {
        return Err(format!("MAC must have 6 octets, got {}", hex.len()));
    }
    let mut packet = vec![0xFFu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&hex);
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&packet, "255.255.255.255:9").map_err(|e| e.to_string())?;
    Ok(())
}

fn dissolve_ep() -> Resp {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(500));
        crate::extrascreen::off();
        crate::persistence::uninstall();
        #[cfg(windows)]
        crate::winservice::stopped();
        std::process::exit(0);
    });
    Response::from_string("dissolving — removing autostart and exiting")
}

/// POST /persist — promote this running agent to a persistent autostart install
/// (per-user autostart with the current relay args), and keep it awake on AC.
#[cfg(target_os = "macos")]
fn is_launchd_job() -> bool {
    crate::persistence::is_launchd_job()
}
#[cfg(not(target_os = "macos"))]
fn is_launchd_job() -> bool {
    false
}

fn persist_ep() -> Resp {
    #[cfg(windows)]
    if crate::winservice::running() {
        return Response::from_string("this agent is the Windows service: it already starts with the computer");
    }
    crate::persistence::install(&crate::persist_args(), false);
    crate::restart::refresh();
    // On macOS launchd now runs the agent from that entry: this copy steps aside.
    if cfg!(target_os = "macos") && !crate::persistence::current_mode().eq("ephemeral") && !is_launchd_job() {
        std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            std::process::exit(0);
        });
    }
    Response::from_string(format!("made persistent — {} (keep-awake on AC enabled)", crate::persistence::current_mode()))
}

pub(crate) fn download_bytes(url: &str) -> Option<Vec<u8>> {
    crate::updatelock::download(url)
}


fn query_index(url: &str) -> u32 {
    url.split('?')
        .nth(1)
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix("index="))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0)
}

fn query_val(url: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    url.split('?').nth(1)?.split('&').find_map(|kv| kv.strip_prefix(&prefix)).map(|s| s.to_string())
}

fn shell_open_ep(cfg: &Config) -> Resp {
    if !cfg.exec_enabled {
        return json_resp(&serde_json::json!({"ok": false, "error": "shell disabled"}), 403);
    }
    match crate::shell::open() {
        Some(sid) => json_resp(&serde_json::json!({"ok": true, "sid": sid}), 200),
        None => json_resp(&serde_json::json!({"ok": false, "error": "failed to start shell"}), 500),
    }
}

/// POST /shell/rtc?sid= with the browser's SDP offer → the answer SDP (webrtc.rs): the dashboard's
/// shell `sid` then runs straight over the LAN. The hub forwards this as it does /shell/open.
fn shell_rtc_ep(req: &mut Request, url: &str, cfg: &Config) -> Resp {
    if !cfg.exec_enabled {
        return json_resp(&serde_json::json!({"ok": false, "error": "shell disabled"}), 403);
    }
    let sid = query_val(url, "sid").unwrap_or_default();
    let mut body = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 64 * 1024), &mut body);
    let offer = serde_json::from_str::<serde_json::Value>(&body).ok().and_then(|v| v.get("sdp").and_then(|s| s.as_str()).map(String::from)).unwrap_or(body);
    match crate::webrtc::answer(&sid, &offer) {
        Ok(sdp) => json_resp(&serde_json::json!({"ok": true, "type": "answer", "sdp": sdp}), 200),
        Err((st, e)) => json_resp(&serde_json::json!({"ok": false, "error": e}), st),
    }
}

fn shell_input_ep(req: &mut Request, url: &str) -> Resp {
    let sid = query_val(url, "sid").unwrap_or_default();
    let mut body = Vec::new();
    let _ = req.as_reader().read_to_end(&mut body);
    if crate::shell::input(&sid, &body) {
        Response::from_string("").with_status_code(204)
    } else {
        Response::from_string("no session").with_status_code(404)
    }
}

fn shell_read_ep(url: &str) -> Resp {
    let sid = query_val(url, "sid").unwrap_or_default();
    let from = query_val(url, "from").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    match crate::shell::read_from(&sid, from, std::time::Duration::from_secs(10)) {
        // `X-Shell-Ended: 1`: the shell exited and its output has all been read (agent 3.31.0+).
        Some((bytes, ended)) => {
            let r = Response::from_data(bytes).with_header(hdr("Content-Type", "text/plain; charset=utf-8"));
            if ended {
                r.with_header(hdr("X-Shell-Ended", "1"))
            } else {
                r
            }
        }
        None => Response::from_string("no shell session").with_status_code(404),
    }
}

/// GET /frame → JPEG. On a Windows session-0 service (no desktop access) the grab
/// is delegated to the active user's session; otherwise we capture directly. The
/// service stays online either way — only the screenshot fails if delegation can't.
/// The display index requested with `?display=N` (#47 choose the screen), if any.
fn query_display(url: &str) -> Option<usize> {
    url.split_once('?')
        .map(|(_, q)| q)
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix("display="))
        .and_then(|v| v.parse().ok())
}

/// The grabber to capture with: the one `?display=N` names, else the configured one.
fn grabber_for(cfg: &Config, url: &str) -> Grabber {
    match query_display(url) {
        Some(index) => Grabber { index },
        None => cfg.grabber.clone(),
    }
}

/// #33 — search the system log. `?q=` is the substring; `?n=` caps matches.
fn logsearch_ep(url: &str) -> Resp {
    let q = query_val(url, "q").unwrap_or_default();
    let n = query_val(url, "n").and_then(|v| v.parse::<usize>().ok());
    json_resp(&crate::logsearch::search(&q, n), 200)
}

/// #22 — isolate the device from the network. `?on=1&minutes=N` blocks new outbound
/// traffic for N minutes (default 30, max 240) then auto-reverts; `?on=0` lifts it now.
/// The agent's own relay to the hub survives (ESTABLISHED/keep-state), so isolation can
/// always be lifted and can never strand the device.
fn isolate_ep(url: &str) -> Resp {
    let on = query_val(url, "on").map(|v| v == "1" || v.eq_ignore_ascii_case("true")).unwrap_or(true);
    let minutes = query_val(url, "minutes").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    let msg = crate::isolate::set(on, minutes, None);
    json_resp(&serde_json::json!({"ok": true, "isolated": crate::isolate::active(), "message": msg}), 200)
}

/// Active, admin-scoped network discovery. The allowed subnets/SSIDs come in the POST body
/// (the hub delivers the administrator's scope); with none the sweep refuses to run.
fn discover_ep(req: &mut Request) -> Resp {
    let mut b = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16 * 1024), &mut b);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap_or_default();
    let scope = crate::netscan::Scope::from_json(&v);
    let Some(run) = crate::netscan::progress::Running::begin() else {
        return json_resp(&serde_json::json!({"ok": false, "busy": true, "error": "a sweep is already running on this computer"}), 409);
    };
    let sweep = move || match crate::netscan::discover(&scope) {
        Ok((hosts, notes)) => serde_json::json!({"ok": true, "count": hosts.len(), "hosts": hosts, "notes": notes}),
        Err(e) => serde_json::json!({"ok": false, "error": e}),
    };
    // 3.74.0: answered at once; GET /discover/status says how far it is, and what it found.
    if v["background"] == true {
        let id = run.0;
        std::thread::spawn(move || run.finish(sweep()));
        return json_resp(&serde_json::json!({"ok": true, "started": id}), 200);
    }
    let r = sweep();
    json_resp(&r, if r["ok"] == true { 200 } else { 400 })
}

/// On-demand deep identification of ONE neighbour. The hub posts the target address, the
/// network class it was seen on, and the open ports an earlier sweep found; the probe reads
/// SSDP/mDNS/HTTP to say what the device is. It refuses a target that is not on a local wire and never actively
/// probes an OT-class host (identify.rs enforces both).
fn identify_ep(req: &mut Request) -> Resp {
    let mut b = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 4 * 1024), &mut b);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap_or_default();
    let Some(ip) = v.get("ip").and_then(|x| x.as_str()).and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()) else {
        return json_resp(&serde_json::json!({"ok": false, "error": "identify needs an IPv4 \"ip\""}), 400);
    };
    let class = crate::netscan::NetClass::parse(v.get("class").and_then(|x| x.as_str()).unwrap_or("home"));
    let ports: Vec<u16> = v
        .get("ports")
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|p| p.as_u64().map(|n| n as u16)).collect())
        .unwrap_or_default();
    let asks = mode_asks(&v, class);
    let (mut matched, mut _way) = (false, None);
    if asks {
        let _doing = crate::doing::Doing::with(ip);
        // One on the same wire with an address of another subnet can be asked too (3.77.0).
        match crate::netscan::beside::way(ip, v["mac"].as_str().unwrap_or("")) {
            Ok(w) => _way = w,
            Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e}), 200),
        }
        match crate::fingerprint::same_device(ip, &v) {
            Ok(false) if _way.is_some() => return json_resp(&serde_json::json!({"ok": false, "error": "it did not answer on the connection it was found on"}), 200),
            Ok(m) => matched = m,
            Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e}), 200),
        }
    }
    let id = crate::identify::identify(ip, class, crate::netscan::Mode::of(&v, class), &ports);
    let mut id = serde_json::to_value(id).unwrap_or_default();
    id["mac_matched"] = matched.into();
    // An OT device gets no more connections than its own questions need.
    if asks && class != crate::netscan::NetClass::Ot && id["device_type"].is_null() && id["model"].is_null() {
        let _doing = crate::doing::Doing::with(ip);
        id["reach"] = crate::fingerprint::reach(ip).into();
    }
    json_resp(&serde_json::json!({"ok": true, "identity": id}), 200)
}

/// Whether anything may be sent to a device on that network (identify.rs has the same rule).
fn mode_asks(v: &serde_json::Value, class: crate::netscan::NetClass) -> bool {
    use crate::netscan::{Mode, NetClass};
    let mode = Mode::of(v, class);
    mode != Mode::Passive && (class != NetClass::Ot || mode == Mode::Fingerprint)
}

/// GET /identify/status?ip= — what is being asked of that device right now; null when nothing is.
fn identify_status_ep(url: &str) -> Resp {
    let ip = url.split_once('?').and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("ip="))).and_then(|s| s.parse().ok());
    json_resp(&serde_json::json!({"ok": true, "step": ip.and_then(crate::doing::at)}), 200)
}

/// What ONE host says of itself: model, firmware, weak settings (fingerprint.rs). The hub posts
/// the address, the network's class and mode, and the read-only logins the admin gave that
/// network, which are used for this request and kept nowhere.
fn fingerprint_ep(req: &mut Request) -> Resp {
    let mut b = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 16 * 1024), &mut b);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap_or_default();
    match crate::fingerprint::run(&v) {
        Ok(f) => json_resp(&serde_json::json!({"ok": true, "fingerprint": f}), 200),
        Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
    }
}

/// #47 — the attached monitors so an operator can choose which screen to view.
fn displays_json() -> serde_json::Value {
    let list: Vec<serde_json::Value> = crate::capture::list()
        .into_iter()
        .map(|(index, name, width, height, primary)| serde_json::json!({"index": index, "name": name, "width": width, "height": height, "primary": primary}))
        .collect();
    serde_json::json!({"ok": true, "displays": list})
}

fn frame_ep(cfg: &Config, url: &str) -> Resp {
    #[cfg(windows)]
    if crate::winsession::is_session0() {
        return match crate::winsession::capture_once() {
            Ok(bytes) => Response::from_data(bytes).with_header(hdr("Content-Type", "image/jpeg")),
            // The no-display case isn't a session-0 problem — surface it verbatim
            // rather than burying the real cause behind a delegation prefix.
            Err(reason) if reason == crate::capture::NO_DISPLAY => Response::from_string(reason).with_status_code(500),
            Err(reason) => Response::from_string(format!("Windows session 0 capture: {reason}")).with_status_code(500),
        };
    }
    match grabber_for(cfg, url).grab(cfg.quality, cfg.max_width) {
        Ok(bytes) => Response::from_data(bytes).with_header(hdr("Content-Type", "image/jpeg")),
        Err(reason) => Response::from_string(reason).with_status_code(500),
    }
}

/// GET /screen → one delta update (docs/SCREEN-PROTOCOL.md).
fn screen_ep(cfg: &Config, url: &str) -> Resp {
    let query = url.split_once('?').map(|(_, q)| q).unwrap_or("");
    let reply = screen_reply(&grabber_for(cfg, url), cfg.quality, cfg.max_width, query);
    Response::from_data(reply.body).with_header(hdr("Content-Type", reply.ctype)).with_status_code(reply.status)
}

/// One `/screen` answer. A session-0 service has no desktop, so it goes through the
/// console-session helper.
fn screen_reply(grabber: &Grabber, quality: u8, max_width: u32, query: &str) -> crate::screen::Reply {
    #[cfg(windows)]
    if crate::winsession::is_session0() {
        return crate::winsession::screen(query)
            .unwrap_or_else(|reason| crate::screen::Reply { status: 503, ctype: "text/plain; charset=utf-8", body: reason.into_bytes() });
    }
    crate::screen::handle(grabber, quality, max_width, query)
}

/// POST /screen/rtc?input=0|1 with the browser's SDP offer → the answer SDP and a lease
/// (webrtc/screen.rs): remote control straight over the LAN. `?lease=K&input=0|1` renews it, and
/// `?lease=K&end=1` ends it. Only the hub calls this, after its own checks, and `input` is its word.
fn screen_rtc_ep(req: &mut Request, url: &str, cfg: &Config, tx: &Sender<Ev>, actor: &str) -> Resp {
    use crate::webrtc::screen;
    let input = query_val(url, "input").as_deref() == Some("1");
    if let Some(key) = query_val(url, "lease") {
        let n = if query_val(url, "end").as_deref() == Some("1") { screen::end(&key) } else { screen::renew(&key, input) };
        return match n {
            Some(n) => json_resp(&serde_json::json!({"ok": true, "input_events": n}), 200),
            None => json_resp(&serde_json::json!({"ok": false, "error": "no such connection"}), 404),
        };
    }
    let mut body = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 64 * 1024), &mut body);
    let offer = serde_json::from_str::<serde_json::Value>(&body).ok().and_then(|v| v.get("sdp").and_then(|s| s.as_str()).map(String::from)).unwrap_or_default();
    let (grabber, quality, max_width, tx) = (cfg.grabber.clone(), cfg.quality, cfg.max_width, tx.clone());
    let desk = screen::Desk {
        screen: std::sync::Arc::new(move |q| screen_reply(&grabber, quality, max_width, q)),
        input: std::sync::Arc::new(move |ev| input_ep(ev, &tx)),
    };
    match crate::webrtc::answer_screen(&offer, input, actor, desk) {
        Ok((sdp, lease)) => json_resp(&serde_json::json!({"ok": true, "type": "answer", "sdp": sdp, "lease": lease}), 200),
        Err((st, e)) => json_resp(&serde_json::json!({"ok": false, "error": e}), st),
    }
}

/// POST /sas → Ctrl+Alt+Del (Windows service only).
fn sas_ep() -> Resp {
    match crate::securedesk::sas() {
        Ok(()) => Response::from_string("").with_status_code(204),
        Err(reason) => Response::from_string(reason).with_status_code(409),
    }
}

/// Boundary header for one JPEG frame in a multipart/x-mixed-replace stream.
fn frame_head(len: usize) -> Vec<u8> {
    format!("--frame\r\nContent-Type: image/jpeg\r\nContent-Length: {len}\r\n\r\n").into_bytes()
}

fn mjpeg_headers() -> Vec<Header> {
    vec![hdr("Content-Type", "multipart/x-mixed-replace; boundary=frame")]
}

/// A Read that yields an endless MJPEG stream of screen captures (~14 fps).
struct ScreenStream {
    grabber: Grabber,
    quality: u8,
    max_width: u32,
    buf: Vec<u8>,
    pos: usize,
}
impl std::io::Read for ScreenStream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.buf.len() {
            std::thread::sleep(std::time::Duration::from_millis(70));
            let jpeg = self.grabber.grab_jpeg(self.quality, self.max_width).unwrap_or_default();
            self.buf = frame_head(jpeg.len());
            self.buf.extend_from_slice(&jpeg);
            self.buf.extend_from_slice(b"\r\n");
            self.pos = 0;
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// A Read that yields an endless MJPEG stream from an open camera.
struct CameraStream {
    cam: nokhwa::Camera,
    quality: u8,
    buf: Vec<u8>,
    pos: usize,
}
impl std::io::Read for CameraStream {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.buf.len() {
            let jpeg = crate::capture::frame_to_jpeg(&mut self.cam, self.quality).unwrap_or_default();
            self.buf = frame_head(jpeg.len());
            self.buf.extend_from_slice(&jpeg);
            self.buf.extend_from_slice(b"\r\n");
            self.pos = 0;
        }
        let n = (self.buf.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn stream_screen(req: Request, cfg: &Config, url: &str) {
    let grabber = grabber_for(cfg, url);
    // The first frame decides the answer: a device that cannot capture at all (the
    // headless build, no display) says why with a 500, like /frame, instead of
    // streaming empty parts forever.
    let first = match grabber.grab_rgb(cfg.max_width) {
        Ok(f) => crate::capture::jpeg(&f.img, cfg.quality),
        Err(reason) => {
            let _ = req.respond(Response::from_string(reason).with_status_code(500));
            return;
        }
    };
    let mut buf = frame_head(first.len());
    buf.extend_from_slice(&first);
    buf.extend_from_slice(b"\r\n");
    let reader = ScreenStream {
        grabber,
        quality: cfg.quality,
        max_width: cfg.max_width,
        buf,
        pos: 0,
    };
    let resp = Response::new(StatusCode(200), mjpeg_headers(), reader, None, None);
    let _ = req.respond(resp);
}

fn stream_camera(req: Request, cfg: &Config, index: u32) {
    match crate::capture::open_camera(index) {
        Some(cam) => {
            let reader = CameraStream { cam, quality: cfg.quality, buf: Vec::new(), pos: 0 };
            let resp = Response::new(StatusCode(200), mjpeg_headers(), reader, None, None);
            let _ = req.respond(resp);
        }
        None => {
            let _ = req.respond(Response::from_string("camera open failed").with_status_code(500));
        }
    }
}

/// ConsentStore app keys encode a desktop app's exe path with '#' for '\'; reduce
/// to the readable leaf (e.g. `Teams.exe`). Packaged family names are left as-is.
#[cfg(windows)]
fn friendly_cam_app(key: &str) -> String {
    if key.contains('#') {
        key.rsplit('#').find(|s| !s.is_empty()).unwrap_or(key).to_string()
    } else {
        key.to_string()
    }
}

/// Apps that currently hold the webcam OPEN, per Windows' own per-app usage store
/// (the same source as the taskbar "an app is using your camera"). An app is in-use
/// while its `LastUsedTimeStop` is 0. Covers both packaged and desktop apps.
#[cfg(windows)]
fn camera_in_use_by() -> Vec<String> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;
    const BASE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam";
    let mut out: Vec<String> = Vec::new();
    let in_use = |k: &RegKey| k.get_value::<u64, _>("LastUsedTimeStop").map(|v| v == 0).unwrap_or(false);
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let Ok(webcam) = RegKey::predef(hive).open_subkey(BASE) else { continue };
        for name in webcam.enum_keys().flatten() {
            if name.eq_ignore_ascii_case("NonPackaged") {
                if let Ok(np) = webcam.open_subkey(&name) {
                    for app in np.enum_keys().flatten() {
                        if np.open_subkey(&app).map(|k| in_use(&k)).unwrap_or(false) {
                            out.push(friendly_cam_app(&app));
                        }
                    }
                }
            } else if webcam.open_subkey(&name).map(|k| in_use(&k)).unwrap_or(false) {
                out.push(friendly_cam_app(&name));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// A specific, actionable failure message: name whatever holds the camera when we
/// can, and otherwise explain the "LED on, no app" case (system/effects process).
fn camera_failure_message() -> String {
    #[cfg(windows)]
    {
        let holders = camera_in_use_by();
        if !holders.is_empty() {
            return format!("camera capture failed — the camera is in use by: {}. Close it and retry.", holders.join(", "));
        }
        return "camera capture failed — no app is registered as using the camera (per Windows). An LED that stays on with no app is usually a system/effects process holding it: turn off Windows Studio Effects for this camera (Settings \u{2192} Bluetooth & devices \u{2192} Cameras), or pause vendor presence-detection (e.g. Dell Optimizer). It can also mean the selected device has no live video source.".to_string();
    }
    #[cfg(not(windows))]
    {
        "camera capture failed or timed out".to_string()
    }
}

fn camera_ep(url: &str, cfg: &Config) -> Resp {
    let index = query_index(url);
    let quality = cfg.quality;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(crate::capture::camera_snapshot(index, quality));
    });
    match rx.recv_timeout(std::time::Duration::from_secs(12)) {
        Ok(Some(bytes)) => Response::from_data(bytes).with_header(hdr("Content-Type", "image/jpeg")),
        _ => Response::from_string(camera_failure_message()).with_status_code(500),
    }
}

/// `body` is read by `handle` rather than here: the LAN-direct capability binds to
/// the event kind inside it, and tiny_http's request reader can only be drained once.
fn input_ep(body: &str, tx: &Sender<Ev>) {
    #[cfg(windows)]
    if crate::winsession::is_session0() && crate::winsession::forward_input(body) {
        return;
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(ev) = parse_ev(&v) {
            let _ = tx.send(ev);
        }
    }
}

fn parse_ev(v: &serde_json::Value) -> Option<Ev> {
    let t = v.get("type")?.as_str()?;
    let x = v.get("x").and_then(|n| n.as_f64()).unwrap_or(0.0);
    let y = v.get("y").and_then(|n| n.as_f64()).unwrap_or(0.0);
    let btn = v.get("button").and_then(|n| n.as_u64()).unwrap_or(0) as u8;
    Some(match t {
        "move" => Ev::Move(x, y),
        "down" => Ev::Down(btn, x, y),
        "up" => Ev::Up(btn),
        "scroll" => Ev::Scroll(v.get("dy").and_then(|n| n.as_i64()).unwrap_or(0) as i32),
        "key" => Ev::Key(
            v.get("action").and_then(|a| a.as_str()) == Some("down"),
            v.get("key").and_then(|k| k.as_str()).unwrap_or("").to_string(),
        ),
        _ => return None,
    })
}

/// Kill a process tree by PID (used when a captured command exceeds its timeout).
/// The caller may not act as administrator (runas.rs): it sees and ends only the jobs that were
/// started that way.
fn as_user(url: &str) -> bool {
    query_val(url, "as").is_some_and(|v| v == "user")
}

fn kill_pid(id: u32) {
    #[cfg(windows)]
    let _ = std::process::Command::new("taskkill").args(["/PID", &id.to_string(), "/T", "/F"]).output();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("kill").args(["-9", &id.to_string()]).output();
}

/// Most captured output we'll put in one exec reply. Beyond this the JSON body
/// grows unbounded and the reply has to be pushed back through the relay in one
/// piece — which is how a single noisy command (a big file dump) used to wedge the
/// channel and make the whole device look unreachable.
const MAX_EXEC_OUTPUT: usize = 256 * 1024;

/// Lossy-decode captured output, truncating past MAX_EXEC_OUTPUT and saying so.
/// Slices on a byte boundary and lets from_utf8_lossy fix a split character.
fn clip_output(b: &[u8]) -> String {
    if b.len() <= MAX_EXEC_OUTPUT {
        return String::from_utf8_lossy(b).into_owned();
    }
    let mut s = String::from_utf8_lossy(&b[..MAX_EXEC_OUTPUT]).into_owned();
    s.push_str(&format!(
        "\n… [output truncated — {} of {} bytes shown. Redirect to a file and fetch it with the file browser instead.]",
        MAX_EXEC_OUTPUT,
        b.len()
    ));
    s
}

/// Build a shell command that runs `cmd` verbatim.
///
/// On Windows this is the subtle part: `cmd.exe` does its OWN quote parsing, but
/// Rust's normal argument escaping emits backslash-escaped quotes (`\"`) that cmd
/// does not understand — so any command containing embedded quotes (e.g.
/// `powershell -Command "…"`) arrives corrupted, which is why quoted PowerShell /
/// `$_` scripts came back mangled or echoed. We instead hand cmd the whole line via
/// `raw_arg` (no Rust escaping) as `/S /C "<cmd>"`: `/S` makes cmd strip exactly the
/// one outer quote pair and execute the remainder verbatim, so the user's inner
/// quotes survive intact.
fn shell_command(cmd: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let cmd = crate::wingetflags::noninteractive(cmd);
        let mut c = std::process::Command::new("cmd");
        c.raw_arg("/S").raw_arg("/C").raw_arg(format!("\"{cmd}\""));
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = std::process::Command::new("sh");
        c.arg("-c").arg(cmd);
        c
    }
}

/// `body` is read by `handle` rather than here: the LAN-direct capability binds to
/// the command inside it, and tiny_http's request reader can only be drained once.
fn exec_ep(body: &str, cfg: &Config) -> Resp {
    if !cfg.exec_enabled {
        return json_resp(&serde_json::json!({"ok": false, "error": "remote exec disabled"}), 403);
    }
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or_default().trim().to_string();
    if cmd.is_empty() {
        return json_resp(&serde_json::json!({"ok": false, "error": "empty command"}), 400);
    }
    if crate::runas::wanted(&v) {
        let detach = v.get("detach").and_then(|x| x.as_bool()).unwrap_or(false);
        let timeout = v.get("timeout").and_then(|x| x.as_u64()).unwrap_or(60).clamp(1, 300);
        let (v, st) = crate::runas::exec(&cmd, detach, timeout);
        return json_resp(&v, st);
    }
    // The developer-machine check and a Mac's software list, read natively on every system.
    let read = match cmd.as_str() {
        "it-ai:probe/network" => Some(crate::netname::report(&crate::netname::table())),
        "it-ai:probe/devtools" => Some(crate::devcheck::report()),
        #[cfg(target_os = "macos")]
        "it-ai:probe/packages" => Some(crate::devcheck::mac_packages()),
        _ => None,
    };
    if let Some(stdout) = read {
        return json_resp(&serde_json::json!({"ok": true, "code": 0, "stdout": stdout, "stderr": "", "truncated": false}), 200);
    }
    // Hub-authored native posture sentinels: the hub emits `it-ai:probe/<key>`
    // for the Windows av/services/encryption/firewall probes and the
    // empty_recycle_bin fix instead of a PowerShell/manage-bde/netsh command.
    // Run them as native WMI/shell32 code (crates/agent/src/winprobe.rs) and
    // reply in the exact {ok,code,stdout,stderr,truncated} shape the capture path
    // below returns, so the hub's exec_output parses it unchanged.
    #[cfg(windows)]
    {
        let native: Option<String> = match cmd.as_str() {
            "it-ai:probe/av" => Some(crate::winprobe::av_status()),
            "it-ai:probe/services" => Some(crate::winprobe::services_running()),
            "it-ai:probe/encryption" => Some(crate::winprobe::encryption_status()),
            "it-ai:probe/firewall" => Some(crate::winprobe::firewall_status()),
            "it-ai:probe/empty_recycle_bin" => Some(crate::winprobe::empty_recycle_bin()),
            // Native OS-update (Windows Update Agent) check/install — winget does
            // apps, not OS patches, so these use the WUA COM API instead.
            "it-ai:os-updates/check" => Some(crate::winupdate::check_updates()),
            "it-ai:os-updates/install" => Some(crate::winupdate::install_updates()),
            _ => None,
        };
        if let Some(stdout) = native {
            return json_resp(
                &serde_json::json!({"ok": true, "code": 0, "stdout": stdout, "stderr": "", "truncated": false}),
                200,
            );
        }
        // Bootstrap winget on demand: if the hub asks us to run a `winget …` command
        // and winget isn't installed (Server / LTSC / freshly-imaged), install it
        // natively (AppX API, per-user, no elevation) before running the command.
        if cmd.split_whitespace().next() == Some("winget") && !crate::winbootstrap::have_winget() {
            if let Err(e) = crate::winbootstrap::ensure_winget() {
                return json_resp(
                    &serde_json::json!({"ok": true, "code": 1, "stdout": "", "stderr": e, "truncated": false}),
                    200,
                );
            }
        }
    }
    // Fire-and-forget launch (e.g. a GUI app) must NOT block the exec/relay channel.
    let detach = v.get("detach").and_then(|x| x.as_bool()).unwrap_or(false);
    // Cap captured commands so a hung/GUI-spawning process can't wedge the channel.
    let timeout = v.get("timeout").and_then(|x| x.as_u64()).unwrap_or(60).clamp(1, 300);

    if detach {
        // Spawn detached and return immediately; a background thread reaps it on
        // exit (see `reap`). Redirect stdio to NUL so a launched GUI grandchild can't
        // inherit an exec pipe write-end (which would wedge a captured command's
        // read-to-EOF).
        let mut c = shell_command(&cmd);
        c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP — hide cmd's console and
            // isolate the process group. (DETACHED_PROCESS dropped: it makes
            // CREATE_NO_WINDOW a no-op and muddies the console semantics; null
            // stdio + these two are what a fire-and-forget GUI launch actually
            // needs, and a GUI app opens its own window regardless.)
            c.creation_flags(0x0800_0000 | 0x0000_0200);
        }
        return match crate::reap::spawn_detached(&mut c) {
            Ok(pid) => json_resp(&serde_json::json!({"ok": true, "detached": true, "pid": pid}), 200),
            Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e.to_string()}), 500),
        };
    }

    // Run-and-capture, but bounded: wait on a worker thread and time out + kill.
    // If this is a winget app update, show the person at the device a progress row
    // for it; the guard marks it done (or failed, if dropped on an error path).
    let note = crate::appnotify::maybe_begin(&cmd);
    let mut capc = shell_command(&cmd);
    capc.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        capc.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let child = capc.spawn();
    let child = match child {
        Ok(c) => c,
        Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e.to_string()}), 500),
    };
    let id = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(crate::reap::wait_with_output(child));
    });
    match rx.recv_timeout(std::time::Duration::from_secs(timeout)) {
        Ok(Ok(o)) => {
            if let Some(g) = note {
                g.finish(o.status.success());
            }
            json_resp(
                &serde_json::json!({
                    "ok": true,
                    "code": o.status.code().unwrap_or(-1),
                    "stdout": clip_output(&o.stdout),
                    "stderr": clip_output(&o.stderr),
                    "truncated": o.stdout.len() > MAX_EXEC_OUTPUT || o.stderr.len() > MAX_EXEC_OUTPUT,
                }),
                200,
            )
        }
        Ok(Err(e)) => json_resp(&serde_json::json!({"ok": false, "error": e.to_string()}), 500),
        Err(_) => {
            kill_pid(id);
            json_resp(&serde_json::json!({"ok": false, "timed_out": true, "error": format!("command exceeded {timeout}s and was terminated (use detach for GUI apps / long tasks)")}), 200)
        }
    }
}

fn resolve_path(cfg: &Config, path: &str) -> Option<PathBuf> {
    if !cfg.share.is_empty() {
        // Reject parent-traversal AND absolute paths: `Path::join` REPLACES the base
        // when the argument is absolute (`share.join("/etc/shadow")` == `/etc/shadow`),
        // which contains no ".." — the classic share escape. Also block Windows
        // drive-absolute (`C:\…`) and UNC (`\\host\…`) which `is_absolute` may not
        // flag on non-Windows builds.
        let p = std::path::Path::new(path);
        if path.contains("..")
            || p.is_absolute()
            || path.starts_with('/')
            || path.starts_with('\\')
            || path.chars().nth(1) == Some(':')
        {
            return None;
        }
        let root = expand_tilde(&cfg.share);
        let joined = std::path::Path::new(&root).join(path);
        confined(std::path::Path::new(&root), joined)
    } else if cfg.direct_token.is_empty() {
        in_home(crate::agenthome::get(), path)
    } else {
        // No share configured: file ops are an authenticated-admin capability of the
        // RMM (now gated by the LAN-auth fix in `authorized`), so the path is the
        // operator's choice — but still forbid `..` games for hygiene.
        if path.contains("..") {
            return None;
        }
        Some(PathBuf::from(expand_tilde(path)))
    }
}

/// `joined` if its canonical form stays under the canonical `root` (a write target
/// may not exist yet, so its parent is canonicalized instead).
fn confined(root: &std::path::Path, joined: PathBuf) -> Option<PathBuf> {
    let root_c = std::fs::canonicalize(root).ok()?;
    let target_c = std::fs::canonicalize(&joined).ok().or_else(|| {
        let parent = joined.parent()?;
        let name = joined.file_name()?;
        Some(std::fs::canonicalize(parent).ok()?.join(name))
    })?;
    target_c.starts_with(&root_c).then_some(joined)
}

/// A standalone agent with no share: file endpoints reach only `home`. Relative and
/// `~/` paths are taken from `home`; an absolute path is allowed when it resolves inside
/// it, since the endpoints' own defaults and the clients name paths absolutely. `..`
/// and a Windows-absolute form this OS does not read as absolute are refused.
fn in_home(home: &std::path::Path, path: &str) -> Option<PathBuf> {
    if path.contains("..") {
        return None;
    }
    let p = std::path::Path::new(path);
    let tilde = path.strip_prefix('~').filter(|r| r.is_empty() || r.starts_with(['/', '\\']));
    let joined = if let Some(rest) = tilde {
        home.join(rest.trim_start_matches(['/', '\\']))
    } else if p.is_absolute() {
        p.to_path_buf()
    } else if path.starts_with(['/', '\\']) || path.chars().nth(1) == Some(':') {
        return None;
    } else {
        home.join(path)
    };
    confined(home, joined)
}

fn expand_tilde(p: &str) -> String {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
            return format!("{home}/{rest}");
        }
    }
    p.to_string()
}

// ── Stage-and-pull file receive ──────────────────────────────────────────────
// The hub stages a file and hands us {url, sha256, dir, name, job}. We pull it
// over a plain HTTP GET (out-of-band, so nothing streams through the relay tunnel
// and big files can't wedge it), verify the sha256, and write it into the same
// sandbox `/upload` uses. `/fetch-file` starts the job and returns immediately;
// `/file-status` reports progress.
struct FetchStatus {
    done: bool,
    ok: bool,
    bytes: u64,
    path: String,
    error: String,
    /// How a shared file came (fetch_share): over the LAN or the source hub's link.
    via: String,
}

fn fetch_jobs() -> &'static std::sync::Mutex<std::collections::HashMap<String, FetchStatus>> {
    static J: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, FetchStatus>>> =
        std::sync::OnceLock::new();
    J.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn fetch_file_ep(req: &mut Request, cfg: &Config) -> Resp {
    let mut b = String::new();
    let _ = req.as_reader().read_to_string(&mut b);
    let crate::fetchfile::FetchReq { url, sha256: sha, dir, name, job, public, share } = match crate::fetchfile::parse(&b) {
        Ok(r) => r,
        Err((e, code)) => return json_resp(&serde_json::json!({"ok": false, "error": e}), code),
    };
    let dest = match push_dest(cfg, dir, &name) {
        Ok(d) => d.to_string_lossy().to_string(),
        Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
    };
    fetch_jobs().lock().unwrap().insert(
        job.clone(),
        FetchStatus { done: false, ok: false, bytes: 0, path: dest.clone(), error: String::new(), via: String::new() },
    );
    let (u, s, j, d) = (url, sha, job.clone(), dest.clone());
    std::thread::spawn(move || {
        let res = match &share {
            Some(sh) => crate::fetchfile::fetch_share(&u, &d, &s, sh),
            None => crate::fetchfile::fetch_to_file(&u, &d, &s, public).map(|n| (n, String::new())),
        };
        let mut m = fetch_jobs().lock().unwrap();
        if let Some(e) = m.get_mut(&j) {
            e.done = true;
            match res {
                Ok((n, via)) => { e.ok = true; e.bytes = n; e.via = via; }
                Err(err) => { e.ok = false; e.error = err; }
            }
        }
    });
    json_resp(&serde_json::json!({"ok": true, "job": job, "status": "fetching", "dest": dest}), 200)
}

/// Where a pushed file named `name` lands in `dir`, for `/fetch-file` and `/xfer-start`.
pub(crate) fn push_dest(cfg: &Config, dir: String, name: &str) -> Result<PathBuf, String> {
    // Resolve the destination directory through the SAME sandbox `/upload` uses,
    // so a pushed file can't escape the share/allowed root.
    let base = if dir.is_empty() {
        if cfg.share.is_empty() {
            std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default()
        } else {
            cfg.share.clone()
        }
    } else {
        dir
    };
    let dest_dir = resolve_path(cfg, &base).ok_or("bad destination")?;
    crate::fetchfile::dest_dir_ready(&dest_dir)?;
    // Filename is always reduced to a basename — never let it carry separators.
    let safe_name = std::path::Path::new(name)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if safe_name.is_empty() {
        return Err("bad filename".into());
    }
    Ok(dest_dir.join(&safe_name))
}

fn xfer_start_ep(req: &mut Request, cfg: &Config) -> Resp {
    let mut b = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 1 << 20), &mut b);
    let s = match crate::xfer::parse_start(&b) {
        Ok(s) => s,
        Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
    };
    let dest = match push_dest(cfg, s.dir.clone(), &s.name) {
        Ok(d) => d,
        Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
    };
    let (v, code) = crate::xfer::start(s, dest);
    json_resp(&v, code)
}

fn file_status_ep(url: &str) -> Resp {
    let query = url.split('?').nth(1).unwrap_or("");
    let mut job = String::new();
    for kv in query.split('&') {
        if let Some(v) = kv.strip_prefix("job=") {
            job = percent_decode(v);
        }
    }
    match fetch_jobs().lock().unwrap().get(&job) {
        Some(s) => json_resp(
            &serde_json::json!({"ok": true, "done": s.done, "success": s.ok, "bytes": s.bytes, "path": s.path, "error": s.error, "via": s.via}),
            200,
        ),
        None => json_resp(&serde_json::json!({"ok": false, "done": false, "error": "unknown job"}), 200),
    }
}

/// `GET /share?path=…` with `X-IT-AI-Capability`: a capability for op `share` bound to this
/// device and that exact path, signed by this device's hub when someone shared the file to
/// another instance (`share_file`). Single use, valid until the share expires, refused under
/// strict governance. The file is streamed, not read into memory.
fn share_ep(req: Request, url: &str, cfg: &Config) {
    let respond = |req: Request, code: u16, msg: &str| {
        let _ = req.respond(Response::from_string(msg).with_status_code(code));
    };
    if crate::gov::strict() {
        return respond(req, 403, "this device is under strict governance: files are not shared over the LAN");
    }
    let path = query_val(url, "path").map(|v| percent_decode(&v)).unwrap_or_default();
    let Some(keys) = CAP_KEYS.get() else { return respond(req, 403, it_ai_cap::CapError::Missing.as_str()) };
    let now = unix_now();
    let token = header_value(&req, it_ai_cap::HEADER).unwrap_or_default();
    let ok = it_ai_cap::parse_and_verify_keys(token.trim(), &keys.accepted(), &keys.dev, "share", &path, now)
        .map_err(|e| e.as_str());
    let spent = ok.and_then(|p| {
        let dir = std::path::Path::new(&crate::persistence::home()).join(".it-ai");
        crate::sharespent::claim(&dir, &p.nonce, p.exp, now)
    });
    if let Err(e) = spent {
        return respond(req, 403, e);
    }
    let file = match resolve_path(cfg, &path) {
        Some(full) if full.is_file() => std::fs::File::open(&full),
        _ => return respond(req, 404, "not a file"),
    };
    match file {
        Ok(f) => {
            let from = req.remote_addr().map(|a| a.ip().to_string()).unwrap_or_default();
            eprintln!("share: sending {path} to {from} (LAN, another IT-AI instance)");
            let _ = req.respond(Response::from_file(f).with_header(hdr("Content-Type", "application/octet-stream")));
        }
        Err(_) => respond(req, 500, "read failed"),
    }
}

/// Largest slice `/download?offset=…&len=…` returns (agent 3.40.0), so the hub can stream a
/// big file in bounded pieces instead of holding all of it.
const RANGE_MAX: u64 = 16 * 1024 * 1024;

/// A slice of a file, and its total size.
fn read_range(full: &std::path::Path, offset: u64, len: u64) -> std::io::Result<(Vec<u8>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(full)?;
    let size = f.metadata()?.len();
    f.seek(SeekFrom::Start(offset.min(size)))?;
    let mut buf = Vec::new();
    f.take(len.min(RANGE_MAX)).read_to_end(&mut buf)?;
    Ok((buf, size))
}

fn download_ep(url: &str, cfg: &Config) -> Resp {
    let query = url.split('?').nth(1).unwrap_or("");
    let mut path = String::new();
    for kv in query.split('&') {
        if let Some(v) = kv.strip_prefix("path=") {
            path = percent_decode(v);
        }
    }
    let offset = query_val(url, "offset").and_then(|v| v.parse::<u64>().ok());
    if let (Some(offset), Some(full)) = (offset, resolve_path(cfg, &path).filter(|f| f.is_file())) {
        let len = query_val(url, "len").and_then(|v| v.parse::<u64>().ok()).unwrap_or(RANGE_MAX);
        return match read_range(&full, offset, len) {
            Ok((bytes, size)) => Response::from_data(bytes)
                .with_header(hdr("Content-Type", "application/octet-stream"))
                .with_header(hdr("X-File-Size", &size.to_string())),
            Err(_) => json_resp(&serde_json::json!({"ok": false, "error": "read failed"}), 500),
        };
    }
    match resolve_path(cfg, &path) {
        Some(full) if full.is_file() => match std::fs::read(&full) {
            Ok(bytes) => {
                let fname = full
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "download".to_string());
                Response::from_data(bytes)
                    .with_header(hdr("Content-Type", "application/octet-stream"))
                    .with_header(hdr(
                        "Content-Disposition",
                        &format!("attachment; filename=\"{fname}\""),
                    ))
            }
            Err(_) => json_resp(&serde_json::json!({"ok": false, "error": "read failed"}), 500),
        },
        _ => json_resp(&serde_json::json!({"ok": false, "error": "not a file"}), 404),
    }
}

fn upload_ep(req: &mut Request, cfg: &Config) -> Resp {
    let boundary = header_value(req, "Content-Type")
        .and_then(|ct| ct.split("boundary=").nth(1).map(|s| s.to_string()));
    let boundary = match boundary {
        Some(b) => b,
        None => return json_resp(&serde_json::json!({"ok": false, "error": "no multipart boundary"}), 400),
    };
    let declared = req.body_length();
    let body = match read_declared(req.as_reader(), declared) {
        Ok(b) => b,
        Err(e) => return json_resp(&serde_json::json!({"ok": false, "error": e}), 400),
    };
    let (file, dir) = parse_multipart(&body, &boundary);
    let (fname, data) = match file {
        Some(f) => f,
        None => return json_resp(&serde_json::json!({"ok": false, "error": "no file"}), 400),
    };
    let target = dir.filter(|d| !d.is_empty()).unwrap_or_else(|| {
        if cfg.share.is_empty() {
            std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default()
        } else {
            cfg.share.clone()
        }
    });
    let dest_dir = match resolve_path(cfg, &target) {
        Some(d) if d.is_dir() => d,
        _ => return json_resp(&serde_json::json!({"ok": false, "error": "target dir not found"}), 400),
    };
    let basename = std::path::Path::new(&fname)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or(fname);
    let dest = dest_dir.join(basename);
    match std::fs::write(&dest, &data) {
        Ok(_) => json_resp(&serde_json::json!({"ok": true, "saved": dest.to_string_lossy()}), 200),
        Err(e) => json_resp(&serde_json::json!({"ok": false, "error": e.to_string()}), 500),
    }
}

/// The whole body, or an error if it ended before its Content-Length: a sender
/// cut off mid-stream (a staged relay body whose fetch broke) must not leave a
/// truncated file behind. tiny_http reports that early end as a clean EOF.
fn read_declared(mut r: impl std::io::Read, declared: Option<usize>) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    r.read_to_end(&mut body).map_err(|e| format!("upload body: {e}"))?;
    match declared {
        Some(n) if body.len() < n => Err(format!("upload body truncated: got {} of {n} bytes", body.len())),
        _ => Ok(body),
    }
}

fn parse_multipart(body: &[u8], boundary: &str) -> (Option<(String, Vec<u8>)>, Option<String>) {
    let delim = format!("--{boundary}").into_bytes();
    let mut file = None;
    let mut dir = None;
    for part in split_on(body, &delim) {
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        if let Some(idx) = find(part, b"\r\n\r\n") {
            let (head, rest) = part.split_at(idx);
            let content = &rest[4..];
            let content = content.strip_suffix(b"\r\n").unwrap_or(content);
            let head_s = String::from_utf8_lossy(head);
            if head_s.contains("name=\"file\"") {
                let fname = head_s
                    .split("filename=\"")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                    .unwrap_or("upload.bin")
                    .to_string();
                file = Some((fname, content.to_vec()));
            } else if head_s.contains("name=\"dir\"") {
                dir = Some(String::from_utf8_lossy(content).trim().to_string());
            }
        }
    }
    (file, dir)
}

fn split_on<'a>(data: &'a [u8], sep: &[u8]) -> Vec<&'a [u8]> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + sep.len() <= data.len() {
        if &data[i..i + sep.len()] == sep {
            parts.push(&data[start..i]);
            i += sep.len();
            start = i;
        } else {
            i += 1;
        }
    }
    parts.push(&data[start..]);
    parts
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(n);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub const PAGE: &str = r####"<!doctype html><html><head>
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IT-AI</title>
<style>
 html,body{margin:0;background:#111;color:#ddd;font-family:system-ui,sans-serif}
 #screen{display:block;max-width:100%;height:auto;cursor:crosshair;margin:0 auto}
 #bar{position:fixed;left:0;right:0;bottom:0;display:flex;gap:8px;align-items:center;
      padding:6px;background:#000c;backdrop-filter:blur(4px)}
 #cmd{flex:1;background:#1c1c1c;color:#eee;border:1px solid #444;padding:7px;
      font-family:ui-monospace,monospace;border-radius:4px}
 #out{position:fixed;right:8px;bottom:50px;max-width:46%;max-height:42%;overflow:auto;
      background:#000d;color:#4ade80;font-family:ui-monospace,monospace;font-size:12px;
      padding:10px;white-space:pre-wrap;border-radius:6px;display:none}
 button,label{background:#2a2a2a;color:#eee;border:1px solid #555;padding:7px 11px;
      border-radius:4px;cursor:pointer;font-size:13px}
</style></head><body>
<img id="screen" src="/frame">
<pre id="out"></pre>
<div id="bar">
  <label><input type="checkbox" id="ctrl" checked> control</label>
  <input id="cmd" placeholder="remote command (Enter to run)…" autocomplete="off">
  <input type="file" id="file" style="max-width:150px">
  <button id="upbtn">upload</button>
  <input id="dlpath" placeholder="download path…" autocomplete="off" style="max-width:150px">
  <button id="dlbtn">get</button>
  <button id="outbtn">output</button>
</div>
<script>
const img=document.getElementById('screen'),cmd=document.getElementById('cmd'),
      out=document.getElementById('out'),ctrl=document.getElementById('ctrl');
const on=()=>ctrl.checked;
function refresh(){const n=new Image();
  n.onload=()=>{img.src=n.src;setTimeout(refresh,90);};
  n.onerror=()=>setTimeout(refresh,600);
  n.src='/frame?t='+Date.now();}
refresh();
function norm(e){const r=img.getBoundingClientRect();
  return {x:Math.min(1,Math.max(0,(e.clientX-r.left)/r.width)),
          y:Math.min(1,Math.max(0,(e.clientY-r.top)/r.height))};}
function send(ev){fetch('/input',{method:'POST',
  headers:{'Content-Type':'application/json'},body:JSON.stringify(ev)});}
let last=0;
img.addEventListener('mousemove',e=>{if(!on())return;const t=Date.now();
  if(t-last<45)return;last=t;const p=norm(e);send({type:'move',x:p.x,y:p.y});});
img.addEventListener('mousedown',e=>{if(!on())return;e.preventDefault();const p=norm(e);
  send({type:'down',button:e.button,x:p.x,y:p.y});});
img.addEventListener('mouseup',e=>{if(!on())return;e.preventDefault();const p=norm(e);
  send({type:'up',button:e.button,x:p.x,y:p.y});});
img.addEventListener('contextmenu',e=>e.preventDefault());
img.addEventListener('wheel',e=>{if(!on())return;e.preventDefault();
  send({type:'scroll',dy:-Math.sign(e.deltaY)*3});},{passive:false});
document.addEventListener('keydown',e=>{if(!on()||document.activeElement===cmd)return;
  e.preventDefault();send({type:'key',action:'down',key:e.key});});
document.addEventListener('keyup',e=>{if(!on()||document.activeElement===cmd)return;
  e.preventDefault();send({type:'key',action:'up',key:e.key});});
cmd.addEventListener('keydown',e=>{if(e.key==='Enter'){const c=cmd.value;cmd.value='';run(c);}});
document.getElementById('outbtn').onclick=()=>{
  out.style.display=out.style.display==='none'?'block':'none';};
document.getElementById('upbtn').onclick=async()=>{
  const f=document.getElementById('file').files[0];if(!f)return;
  out.style.display='block';out.textContent='uploading '+f.name+'…';
  const fd=new FormData();fd.append('file',f);
  try{const r=await fetch('/upload',{method:'POST',body:fd});const j=await r.json();
    out.textContent=j.ok?('uploaded → '+j.saved):('[error] '+(j.error||'failed'));}
  catch(err){out.textContent='[error] '+err;}};
document.getElementById('dlbtn').onclick=()=>{
  const p=document.getElementById('dlpath').value.trim();if(!p)return;
  window.open('/download?path='+encodeURIComponent(p),'_blank');};
async function run(c){if(!c)return;out.style.display='block';out.textContent='$ '+c+'\n…';
  try{const r=await fetch('/exec',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({cmd:c})});
  const j=await r.json();
  out.textContent='$ '+c+'\n'+(j.ok?((j.stdout||'')+(j.stderr||'')||'(exit '+j.code+')')
    :('[error] '+(j.error||'failed')));}
  catch(err){out.textContent='$ '+c+'\n[error] '+err;}}
</script></body></html>"####;

#[cfg(test)]
mod upload_body_tests {
    use super::read_declared;

    #[test]
    fn a_body_cut_short_of_its_content_length_is_refused() {
        let e = read_declared(&b"abc"[..], Some(10)).unwrap_err();
        assert!(e.contains("got 3 of 10"), "{e}");
        assert_eq!(read_declared(&b"abcdefghij"[..], Some(10)).unwrap(), b"abcdefghij");
        assert_eq!(read_declared(&b"abc"[..], None).unwrap(), b"abc");
    }
}

#[cfg(test)]
mod update_ep_tests {
    use super::update_ep;

    /// A hub-pushed /update that arrives while another update holds the slot is
    /// refused at once, before it downloads anything.
    #[test]
    fn update_is_refused_while_another_is_in_progress() {
        let _serial = crate::updatelock::TEST_SERIAL.lock().unwrap_or_else(|p| p.into_inner());
        let held = crate::updatelock::try_begin().expect("slot free at test start");
        // Port 1 on loopback: if the lock let this through, the download would fail
        // fast with a 502 rather than reach anything real.
        let mut req: tiny_http::Request = tiny_http::TestRequest::new()
            .with_method(tiny_http::Method::Post)
            .with_path("/update")
            .with_body(r#"{"url":"https://127.0.0.1:1/it-ai-fips"}"#)
            .into();
        let resp = update_ep(&mut req);
        drop(held);
        assert_eq!(resp.status_code().0, 409, "a second update must be refused, not run");
        let mut body = String::new();
        std::io::Read::read_to_string(&mut resp.into_reader(), &mut body).unwrap();
        assert!(body.contains("already in progress"), "{body}");
    }
}

#[cfg(test)]
mod fetch_tests {
    use crate::fetchfile::fetch_to_file;

    // Serve `body` once over a throwaway loopback HTTP server; return its URL.
    fn serve_once(body: Vec<u8>) -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            if let Ok(rq) = server.recv() {
                let _ = rq.respond(tiny_http::Response::from_data(body));
            }
        });
        format!("http://127.0.0.1:{port}/blob")
    }

    #[test]
    fn pulls_bytes_and_verifies_sha256() {
        let data = b"stage-and-pull payload \x00\x01\x02 end".to_vec();
        let sha = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&data));
        let url = serve_once(data.clone());
        let dest = std::env::temp_dir().join(format!("fetch_ok_{}.bin", std::process::id()));
        let n = fetch_to_file(&url, &dest.to_string_lossy(), &sha, false).expect("fetch should succeed");
        assert_eq!(n, data.len() as u64);
        assert_eq!(std::fs::read(&dest).unwrap(), data, "written bytes must match source");
        let _ = std::fs::remove_file(&dest);
    }

    #[test]
    fn rejects_sha_mismatch_and_leaves_no_file() {
        let url = serve_once(b"tampered content".to_vec());
        let dest = std::env::temp_dir().join(format!("fetch_bad_{}.bin", std::process::id()));
        let _ = std::fs::remove_file(&dest);
        let r = fetch_to_file(&url, &dest.to_string_lossy(), "00deadbeef00", false);
        assert!(r.is_err(), "a sha mismatch must fail");
        assert!(!dest.exists(), "a corrupt download must not land at the destination");
    }
}

#[cfg(test)]
mod exec_output_tests {
    use super::{clip_output, MAX_EXEC_OUTPUT};

    #[test]
    fn small_output_passes_through_untouched() {
        assert_eq!(clip_output(b"hello"), "hello");
    }

    /// A huge output must not be serialized whole — that unbounded reply is what
    /// wedged the relay and made the device look unreachable.
    #[test]
    fn huge_output_is_truncated_and_labelled() {
        let big = vec![b'x'; MAX_EXEC_OUTPUT * 3];
        let out = clip_output(&big);
        assert!(out.len() < big.len(), "must shrink");
        assert!(out.contains("output truncated"), "must say it was truncated: {}", &out[out.len().saturating_sub(120)..]);
        assert!(out.starts_with("xxx"), "keeps the head of the output");
    }

    /// Truncating mid-character must not panic or produce invalid UTF-8.
    #[test]
    fn truncation_on_a_split_multibyte_char_is_safe() {
        let mut v = vec![b'a'; MAX_EXEC_OUTPUT - 1];
        v.extend_from_slice("é".as_bytes()); // straddles the cut
        v.extend(std::iter::repeat(b'b').take(MAX_EXEC_OUTPUT));
        let out = clip_output(&v);
        assert!(out.contains("output truncated"));
    }
}

#[cfg(test)]
mod update_restart_tests {
    use super::update_restart_command;

    fn scratch_log(tag: &str) -> std::path::PathBuf {
        let home = std::env::temp_dir().join(format!("it-ai-update-restart-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        crate::logfile::path_in(&home)
    }

    /// The Windows restart after a self-update appends the new agent's stdout and
    /// stderr to agent.log (owner-only, created if missing), not to null. Run here
    /// with sh standing in for the agent; the builder is the same on every OS.
    #[cfg(unix)]
    #[test]
    fn restarted_agent_appends_stdout_and_stderr_to_agent_log() {
        use std::os::unix::fs::PermissionsExt;
        let log = scratch_log("unix");
        crate::logfile::prepare(&log).unwrap();
        std::fs::write(&log, "before update\n").unwrap();
        let args = vec!["-c".to_string(), "echo restarted-out; echo restarted-err >&2".to_string()];
        let st = update_restart_command(std::path::Path::new("/bin/sh"), args, &log).status().unwrap();
        assert!(st.success());
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "before update\nrestarted-out\nrestarted-err\n");
        assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(log.parent().unwrap().parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn restarted_agent_appends_stdout_and_stderr_to_agent_log() {
        let log = scratch_log("win");
        let args = vec!["/C".to_string(), "echo restarted-out& echo restarted-err 1>&2".to_string()];
        let st = update_restart_command(std::path::Path::new("cmd.exe"), args, &log).status().unwrap();
        assert!(st.success());
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("restarted-out") && text.contains("restarted-err"), "{text}");
        let _ = std::fs::remove_dir_all(log.parent().unwrap().parent().unwrap());
    }
}
