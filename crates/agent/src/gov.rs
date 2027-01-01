// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Strict governance on the device (docs/PQ-CHANNEL.md section 6; the rules are in it-ai-gov).
//
// The device fetches the hub-signed policy (`GET /relay/gov/policy`) at start, every five minutes,
// and whenever an end-to-end session says the hub is in strict mode; it keeps the newest version
// it accepted in `.it-ai/gov-policy.json` and refuses an older one. While the policy it holds is
// strict:
//
// - A privileged endpoint answers only end to end (E2E1): the hub relay and LAN-direct, where the
//   hub (or a hub-minted capability alone) decides, are refused with 403.
// - Each E2E1 request is classified here, from the policy: `read`/`change` run; `privileged` runs
//   only with an approver's signed approval of exactly this request (`X-IT-AI-Approval`), else
//   the answer is 428 with an approval request sealed to the approvers; `blocked` is refused.
// - Every one of them, and every refused plaintext request, gets an audit record: signed by this
//   device's E2E1 key, chained, its detail sealed to the org's audit key. The records are kept in
//   `.it-ai/gov-audit.jsonl` and sent to the hub (`POST /relay/gov/audit`).

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use it_ai_gov::approval::{self, Exact};
use it_ai_gov::audit::{Chain, Entry, Record};
use it_ai_gov::classify::{self, Tier};
use it_ai_gov::policy::{self, Policy, Signed, Update};

use crate::relay_redirect::{self, Body};
use crate::relaycred::{auth_query, RelayCred};

const POLICY_FILE: &str = "gov-policy.json";
const AUDIT_FILE: &str = "gov-audit.jsonl";
const SENT_FILE: &str = "gov-audit.sent";
const USED_FILE: &str = "gov-used.json";
/// The hub's ML-DSA-65 policy key, pinned on first successful fetch so a saved
/// strict policy still verifies after a restart when the hub is unreachable.
const KEY_FILE: &str = "gov-hubkey.bin";
const REFRESH: Duration = Duration::from_secs(300);
const PUSH_BATCH: usize = 200;

struct Held {
    policy: Policy,
    body: String,
}

struct State {
    dir: PathBuf,
    cred: Arc<RelayCred>,
    held: Mutex<Option<Held>>,
    chain: Mutex<Chain>,
    /// Serializes policy fetches.
    fetch: Mutex<()>,
    /// Wakes the audit sender.
    push: std::sync::Condvar,
    push_flag: Mutex<bool>,
    /// Set when a policy file is on disk whose (unverified) body is strict but which
    /// could not be verified. The device then fails closed — privileged work is
    /// refused in the clear and over E2E strict sessions — rather than silently
    /// dropping to ungoverned because a key was missing or the file was tampered with.
    unverified_strict: AtomicBool,
}

static STATE: OnceLock<State> = OnceLock::new();

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(tmp, path)
}

fn last_record(path: &Path) -> Option<Record> {
    let s = std::fs::read_to_string(path).ok()?;
    let line = s.lines().rev().find(|l| !l.trim().is_empty())?;
    Record::from_json(&serde_json::from_str(line).ok()?)
}

/// Start: load what is held, then fetch the policy and send the audit in the background. `dir`
/// is the agent's `.it-ai`.
pub fn start(dir: &Path, cred: Arc<RelayCred>) {
    let chain = Chain::after(last_record(&dir.join(AUDIT_FILE)).as_ref());
    let st = State {
        dir: dir.to_path_buf(),
        cred,
        held: Mutex::new(None),
        chain: Mutex::new(chain),
        fetch: Mutex::new(()),
        push: std::sync::Condvar::new(),
        push_flag: Mutex::new(false),
        unverified_strict: AtomicBool::new(false),
    };
    if STATE.set(st).is_err() {
        return;
    }
    load_held();
    pin_key();
    if let Some(p) = held() {
        println!("   gov: holding policy version {} ({})", p.version, p.e2e);
    }
    std::thread::Builder::new()
        .name("gov-policy".into())
        .spawn(|| loop {
            if let Err(e) = refresh() {
                eprintln!("gov: policy: {}", crate::relaycred::scrub(&e.to_string()));
            }
            std::thread::sleep(REFRESH);
        })
        .ok();
    std::thread::Builder::new()
        .name("gov-audit".into())
        .spawn(push_loop)
        .ok();
}

fn hub_keys() -> Vec<Vec<u8>> {
    // The key fetched from the hub this run. When present it is the source of truth;
    // pinning it (below) only helps a later run that cannot reach the hub.
    if let Some(k) = crate::http::hub_mldsa_key() {
        return vec![k];
    }
    // Hub not reached this run: fall back to the key pinned on an earlier successful
    // run, so a saved strict policy still verifies and stays enforced across an outage.
    STATE
        .get()
        .and_then(|st| std::fs::read(st.dir.join(KEY_FILE)).ok())
        .filter(|k| !k.is_empty())
        .into_iter()
        .collect()
}

/// Persist the hub's ML-DSA-65 key the first time we hold one, so verification
/// survives a restart while the hub is unreachable. Cheap and idempotent.
fn pin_key() {
    if let (Some(st), Some(k)) = (STATE.get(), crate::http::hub_mldsa_key()) {
        let p = st.dir.join(KEY_FILE);
        if std::fs::read(&p).map(|old| old != k).unwrap_or(true) {
            let _ = write_private(&p, &k);
        }
    }
}

/// Whether a strict policy is on disk that cannot currently be verified. The device
/// then fails closed rather than running ungoverned.
fn unverified_strict() -> bool {
    #[cfg(test)]
    {
        false
    }
    #[cfg(not(test))]
    {
        STATE.get().map(|st| st.unverified_strict.load(Ordering::Relaxed)).unwrap_or(false)
    }
}

fn load_held() {
    let Some(st) = STATE.get() else { return };
    let Ok(b) = std::fs::read(st.dir.join(POLICY_FILE)) else {
        return;
    };
    let Some(signed) = serde_json::from_slice(&b)
        .ok()
        .and_then(|v| Signed::from_json(&v).ok())
    else {
        return;
    };
    // Taken as held only if it still verifies: the file is this device's own, but a policy is
    // never used on trust.
    match signed.open(&hub_keys()) {
        Ok(p) => {
            st.unverified_strict.store(false, Ordering::Relaxed);
            *st.held.lock().unwrap_or_else(|e| e.into_inner()) = Some(Held {
                policy: p,
                body: signed.body,
            })
        }
        Err(e) => {
            // The saved file did not verify (no key yet, or it was tampered with). If
            // its unverified body is strict, stay strict (fail closed) until a signed
            // policy is re-fetched — do not drop to ungoverned.
            let looks_strict = Policy::from_body(&signed.body).map(|p| p.strict()).unwrap_or(false);
            st.unverified_strict.store(looks_strict, Ordering::Relaxed);
            eprintln!(
                "gov: the held policy does not verify ({e}); {}",
                if looks_strict { "holding strict (fail closed) and fetching it again" } else { "fetching it again" }
            );
        }
    }
}

/// The policy held now.
pub fn held() -> Option<Policy> {
    // Tests hold a policy per thread, so one test's strict policy does not reach the others.
    #[cfg(test)]
    {
        TEST_HELD.with(|h| h.borrow().clone())
    }
    #[cfg(not(test))]
    {
        STATE
            .get()?
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|h| h.policy.clone())
    }
}

#[cfg(test)]
thread_local! {
    static TEST_HELD: std::cell::RefCell<Option<Policy>> = const { std::cell::RefCell::new(None) };
}

/// Whether the held policy is strict.
pub fn strict() -> bool {
    held().map(|p| p.strict()).unwrap_or(false)
}

/// The held version, for the hello (0: none).
pub fn version() -> u64 {
    held().map(|p| p.version).unwrap_or(0)
}

/// Fetch the hub's policy and take it if the rules allow.
pub fn refresh() -> Result<(), String> {
    let st = STATE.get().ok_or("not started")?;
    let _g = st.fetch.lock().unwrap_or_else(|e| e.into_inner());
    let keys = hub_keys();
    if keys.is_empty() {
        return Err("no hub ML-DSA-65 key yet".into());
    }
    // We hold a key this run — pin it so a later run can verify the saved policy even
    // if the hub is unreachable then.
    pin_key();
    let url = format!(
        "{}/relay/gov/policy?{}",
        st.cred.base(),
        auth_query(st.cred.relay_id(), &st.cred.token())
    );
    let resp = match relay_redirect::get(&st.cred, &url, Some(Duration::from_secs(20))) {
        Ok(r) => r,
        // An older hub has no such endpoint: nothing to hold.
        Err(ureq::Error::Status(404, _)) => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    let v: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
    let Some(sv) = v.get("signed").filter(|s| !s.is_null()) else {
        // The hub has no signed policy. A device that holds one keeps it: only a signed newer
        // version replaces a policy.
        return Ok(());
    };
    let signed = Signed::from_json(sv).map_err(|e| e.to_string())?;
    let mut held = st.held.lock().unwrap_or_else(|e| e.into_inner());
    let decision = policy::accept(
        held.as_ref().map(|h| (&h.policy, h.body.as_str())),
        &signed,
        &keys,
    );
    match decision {
        Ok(Update::Same) => Ok(()),
        Ok(Update::Newer(p)) => {
            write_private(
                &st.dir.join(POLICY_FILE),
                signed.to_json().to_string().as_bytes(),
            )
            .map_err(|e| e.to_string())?;
            println!("gov: policy version {} ({}) from the hub", p.version, p.e2e);
            *held = Some(Held {
                policy: *p,
                body: signed.body,
            });
            Ok(())
        }
        Err(e) => {
            let held_v = held.as_ref().map(|h| h.policy.version).unwrap_or(0);
            drop(held);
            note(&format!("refused policy from the hub: {e}"), held_v);
            Err(e.to_string())
        }
    }
}

/// Say on the monitor and in the log that something was refused.
fn note(text: &str, v: u64) {
    eprintln!("gov: {text} (holding version {v})");
}

fn used_ids(st: &State) -> HashMap<String, u64> {
    std::fs::read(st.dir.join(USED_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Mark approval `id` used; false if it already was.
fn use_once(id: &str, expires: u64) -> bool {
    let Some(st) = STATE.get() else { return false };
    static L: Mutex<()> = Mutex::new(());
    let _g = L.lock().unwrap_or_else(|e| e.into_inner());
    let mut m = used_ids(st);
    let t = now();
    m.retain(|_, exp| *exp >= t);
    if m.contains_key(id) {
        return false;
    }
    m.insert(id.to_string(), expires);
    write_private(
        &st.dir.join(USED_FILE),
        serde_json::to_string(&m).unwrap_or_default().as_bytes(),
    )
    .is_ok()
}

/// What the device does with an end-to-end request.
pub enum Gate {
    /// Not governed (no strict policy): run it as before.
    Open,
    /// Run it, then `finish` with the response.
    Run(Pending),
    /// Answer this instead of running it.
    Answer(u16, Vec<(String, String)>, Vec<u8>),
}

/// A governed request that is running.
#[derive(Clone)]
pub struct Pending {
    op: String,
    tier: Tier,
    actor: String,
    ctl_fp: String,
    approval_id: String,
    method: String,
    path: String,
    detail: String,
    bytes_in: usize,
    policy_version: u64,
    /// `/shell/input`: the bytes typed, for the shell's audit lines.
    input: Vec<u8>,
    /// Under a live screen's lease (live.rs), or the lease itself: who holds it.
    live: Option<Live>,
}

#[derive(Clone)]
enum Live {
    /// The screen, the mouse or the keyboard.
    Use,
    /// Opened (who, its id), or ended.
    Open(String, String),
    End,
    Renew,
}

/// A shell opened end to end under strict governance (`/shell/open`, approved): only the
/// controller that opened it may read, type into, resize or close it, with no further approval.
/// Each line typed into it is an audit record of its own.
struct ShellGrant {
    ctl_fp: String,
    approval_id: String,
    /// What was typed since the last line break.
    line: Vec<u8>,
}

/// The longest partial line kept before it is audited anyway.
const SHELL_LINE_MAX: usize = 4096;

fn shells() -> &'static Mutex<HashMap<String, ShellGrant>> {
    static S: OnceLock<Mutex<HashMap<String, ShellGrant>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

fn sid_of(path: &str) -> String {
    path.split_once('?')
        .map(|(_, q)| q)
        .unwrap_or("")
        .split('&')
        .find_map(|kv| kv.strip_prefix("sid="))
        .unwrap_or("")
        .to_string()
}

/// A shell's own request (`/shell/read|input|resize|close`) under strict governance: run when this
/// controller opened that shell with an approval, else refused.
fn shell_gate(mut pend: Pending, body: &[u8]) -> Gate {
    let sid = sid_of(&pend.path);
    let approval_id = shells()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&sid)
        .filter(|g| !sid.is_empty() && g.ctl_fp == pend.ctl_fp)
        .map(|g| g.approval_id.clone());
    let Some(approval_id) = approval_id else {
        audit(&pend, "refused-not-owner", 403, b"");
        return json_answer(
            403,
            serde_json::json!({"ok": false, "error": "strict governance: this shell was not opened, with an approval, by this controller", "governance": "strict"}),
        );
    };
    pend.approval_id = approval_id;
    if pend.path.starts_with("/shell/input") {
        pend.input = body.to_vec();
    }
    Gate::Run(pend)
}

/// A live screen (live.rs): `None` when this is none. With an approval (empty: none was needed), it
/// may run without asking; without one, it is a lease to open, which is classified like the rest.
fn live_gate(method: &str, bare: &str, body: &[u8], who: &str, privileged: bool) -> Option<(Live, Option<String>)> {
    let ok = |a: &String| !privileged || !a.is_empty();
    if bare == "/screen/live" {
        let a = crate::live::ask(body)?;
        if a.end {
            return Some((Live::End, Some(String::new())));
        }
        return Some(match crate::live::held(who, &a.id, a.control).filter(ok) {
            Some(x) => (Live::Renew, Some(x)),
            None => (Live::Open(who.to_string(), a.id), None),
        });
    }
    crate::live::approval(who, method, bare).filter(ok).map(|a| (Live::Use, Some(a)))
}

/// Show typed bytes as text: control characters (an arrow key, Ctrl-C) escaped.
fn typed(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .chars()
        .flat_map(|c| if c.is_control() && c != '\t' { c.escape_default().collect::<Vec<_>>() } else { vec![c] })
        .collect()
}

/// Audit each complete line typed into a shell (`all`: and what is left, as the shell closes).
fn shell_lines(p: &Pending, sid: &str, all: bool) {
    let mut lines = Vec::new();
    {
        let mut m = shells().lock().unwrap_or_else(|e| e.into_inner());
        let Some(g) = m.get_mut(sid) else {
            return;
        };
        g.line.extend_from_slice(&p.input);
        while let Some(i) = g.line.iter().position(|b| *b == b'\r' || *b == b'\n') {
            let rest = g.line.split_off(i + 1);
            let mut l = std::mem::replace(&mut g.line, rest);
            l.pop();
            if !l.is_empty() {
                lines.push(l);
            }
        }
        if (all || g.line.len() >= SHELL_LINE_MAX) && !g.line.is_empty() {
            lines.push(std::mem::take(&mut g.line));
        }
    }
    for l in lines {
        let mut r = p.clone();
        r.detail = typed(&l);
        r.bytes_in = l.len();
        audit(&r, "shell-input", 200, b"");
    }
}

/// Screenshots and camera snapshots taken one after another (`itai screen`, `itai camera`): the
/// first is recorded as it runs; the ones within `VIEW_WINDOW` after a record are counted, and one
/// record (outcome `viewed`) says how many there were, so a viewer does not write a record a frame.
const VIEW_WINDOW: Duration = Duration::from_secs(30);

struct Viewing {
    /// The latest frame's request, for the summary record.
    last: Pending,
    /// Frames since the last record.
    count: u64,
    bytes_out: usize,
    recorded: std::time::Instant,
}

fn views() -> &'static Mutex<HashMap<(String, String), Viewing>> {
    static V: OnceLock<Mutex<HashMap<(String, String), Viewing>>> = OnceLock::new();
    V.get_or_init(Default::default)
}

fn view_record(v: &Viewing) {
    let mut r = v.last.clone();
    r.detail = format!("{} more {} in {}s", v.count, match v.last.op.as_str() {
        "camera" => "camera frames",
        "input" => "mouse and keyboard updates",
        _ => "screen frames",
    }, v.recorded.elapsed().as_secs());
    audit_bytes(&r, "viewed", 200, v.bytes_out);
}

/// A frame of a viewer: recorded, or counted toward the next summary.
fn view_frame(p: &Pending, status: u16, body: &[u8]) {
    let key = (p.ctl_fp.clone(), p.op.clone());
    let mut m = views().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = m.get_mut(&key) {
        if v.recorded.elapsed() < VIEW_WINDOW && (200..300).contains(&status) {
            v.count += 1;
            v.bytes_out += body.len();
            v.last = p.clone();
            return;
        }
        if v.count > 0 {
            view_record(v);
        }
    }
    m.insert(key, Viewing { last: p.clone(), count: 0, bytes_out: 0, recorded: std::time::Instant::now() });
    drop(m);
    audit(p, "ran", status, body);
}

/// Write the summaries that are due (from the audit sender, every `VIEW_WINDOW`).
fn flush_views(all: bool) {
    let mut m = views().lock().unwrap_or_else(|e| e.into_inner());
    m.retain(|_, v| {
        if v.count > 0 && (all || v.recorded.elapsed() >= VIEW_WINDOW) {
            view_record(v);
            v.count = 0;
            v.bytes_out = 0;
            v.recorded = std::time::Instant::now();
            return true;
        }
        v.recorded.elapsed() < VIEW_WINDOW * 4
    });
}

fn json_answer(code: u16, v: serde_json::Value) -> Gate {
    Gate::Answer(
        code,
        vec![("Content-Type".into(), "application/json".into())],
        v.to_string().into_bytes(),
    )
}

/// Decide on an E2E1 inner request. `mode`: the session's capability mode (a `strict` one makes
/// the device fetch the policy first if it holds no strict one).
pub fn gate_inner(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    ctl_fp: &str,
    token: &str,
    mode: &str,
) -> Gate {
    if mode == policy::STRICT && !strict() {
        let _ = refresh();
        if !strict() {
            // The session's capability says the hub is in strict mode, but this device
            // cannot produce a verified strict policy (key missing, file tampered, or
            // hub unreachable). Fail closed — refuse rather than run ungoverned.
            return json_answer(
                503,
                serde_json::json!({"ok": false, "error": "strict governance required but this device holds no verified policy", "governance": "strict"}),
            );
        }
    }
    let Some(p) = held().filter(|p| p.strict()) else {
        return Gate::Open;
    };
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    let actor = header("X-IT-AI-Actor").map(|a| it_ai_cap::actor_decode(&a)).unwrap_or_default();
    let op = classify::op_of(method, path, body);
    let mut class = classify::classify_as(&p, token, &op, std::env::consts::OS);
    // Several mouse and keyboard events at once: as careful as the one that needs it most.
    if path == "/input" {
        for ev in serde_json::from_slice::<Vec<serde_json::Value>>(body).unwrap_or_default() {
            let c = classify::classify_as(&p, token, &classify::op_of(method, path, ev.to_string().as_bytes()), std::env::consts::OS);
            if c.tier > class.tier {
                class = c;
            }
        }
    }
    let mut pend = Pending {
        op: op.action.to_string(),
        tier: class.tier,
        actor: actor.clone(),
        ctl_fp: ctl_fp.to_string(),
        approval_id: String::new(),
        method: method.to_string(),
        path: path.to_string(),
        detail: op.detail.clone(),
        bytes_in: body.len(),
        policy_version: p.version,
        input: Vec::new(),
        live: None,
    };
    let bare = path.split('?').next().unwrap_or("");
    if bare.starts_with("/shell/") && bare != "/shell/open" && class.tier != Tier::Blocked {
        return shell_gate(pend, body);
    }
    if class.tier != Tier::Blocked {
        if let Some((live, approval)) = live_gate(method, bare, body, &crate::live::who(ctl_fp, token), class.tier == Tier::Privileged) {
            pend.live = Some(live);
            if let Some(a) = approval {
                pend.approval_id = a;
                return Gate::Run(pend);
            }
        }
    }
    let exact = Exact { method, path, body };
    match class.tier {
        Tier::Read | Tier::Change => Gate::Run(pend),
        Tier::Blocked => {
            audit(&pend, "blocked", 403, b"");
            json_answer(
                403,
                serde_json::json!({"ok": false, "error": class.reason, "tier": "blocked", "governance": "strict"}),
            )
        }
        Tier::Privileged => {
            let (Some(st), Some(key), Some(dev_pub)) =
                (STATE.get(), crate::e2edev::key(), crate::e2edev::public())
            else {
                return json_answer(
                    503,
                    serde_json::json!({"ok": false, "error": "this device cannot check approvals (no E2E1 key)"}),
                );
            };
            let rid = st.cred.relay_id().to_string();
            if let Some(h) = header(approval::HEADER) {
                return match approval::check(
                    &h,
                    &p,
                    &dev_pub,
                    &rid,
                    ctl_fp,
                    op.action,
                    &exact,
                    now(),
                ) {
                    Ok(meta) if use_once(&meta.id, meta.expires) => {
                        pend.approval_id = meta.id;
                        Gate::Run(pend)
                    }
                    Ok(meta) => {
                        pend.approval_id = meta.id.clone();
                        audit(&pend, "approval-reused", 403, b"");
                        json_answer(
                            403,
                            serde_json::json!({"ok": false, "error": format!("approval {} was already used", meta.id), "governance": "strict"}),
                        )
                    }
                    Err(e) => {
                        audit(&pend, "approval-refused", 403, b"");
                        json_answer(
                            403,
                            serde_json::json!({"ok": false, "error": e, "governance": "strict"}),
                        )
                    }
                };
            }
            match approval::make(
                key,
                &p,
                &rid,
                &actor,
                ctl_fp,
                op.action,
                &exact,
                &op.detail,
                &class.reason,
                now(),
            ) {
                Ok((meta, req)) => {
                    pend.approval_id = meta.id.clone();
                    audit(&pend, "approval-required", 428, b"");
                    json_answer(
                        428,
                        serde_json::json!({
                            "ok": false, "approval_required": true, "governance": "strict", "tier": "privileged",
                            "error": format!("{}: an approver must approve it (itai approvals approve {})", class.reason, meta.id),
                            "request": req.to_json(),
                        }),
                    )
                }
                Err(e) => json_answer(
                    500,
                    serde_json::json!({"ok": false, "error": format!("approval request: {e}")}),
                ),
            }
        }
    }
}

/// Audit a governed request that ran.
pub fn finish(p: Pending, status: u16, body: &[u8]) {
    let bare = p.path.split('?').next().unwrap_or("").to_string();
    match bare.as_str() {
        "/shell/open" => {
            audit(&p, "ran", status, body);
            let sid = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("sid").and_then(|x| x.as_str()).map(String::from));
            if let (200, Some(sid)) = (status, sid) {
                let mut m = shells().lock().unwrap_or_else(|e| e.into_inner());
                m.retain(|k, _| crate::shell::exists(k));
                m.insert(sid, ShellGrant { ctl_fp: p.ctl_fp.clone(), approval_id: p.approval_id.clone(), line: Vec::new() });
            }
        }
        "/shell/input" => shell_lines(&p, &sid_of(&p.path), false),
        "/shell/close" => {
            let sid = sid_of(&p.path);
            shell_lines(&p, &sid, true);
            audit(&p, "shell-closed", status, b"");
            shells().lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
        }
        // Reading the screen and resizing it are part of the session the open approved.
        "/shell/read" | "/shell/resize" => {}
        "/frame" | "/camera" => view_frame(&p, status, body),
        "/screen" => view_frame(&p, status, body),
        "/input" if p.live.is_some() => view_frame(&p, status, body),
        "/screen/live" => match &p.live {
            Some(Live::Renew) if status == 200 => {}
            Some(Live::Open(who, id)) => {
                crate::live::approved(who, id, &p.approval_id);
                audit(&p, "ran", status, body);
            }
            Some(Live::End) => audit(&p, "live-ended", status, b""),
            _ => audit(&p, "ran", status, body),
        },
        _ => audit(&p, "ran", status, body),
    }
}

/// A privileged endpoint reached in the clear (the relay or LAN-direct) under a strict policy:
/// refused, and audited. `None` when it may go on.
pub fn refuse_plaintext(method: &str, path: &str, actor: &str, via: &str) -> Option<String> {
    let Some(p) = held().filter(|p| p.strict()) else {
        // No verified strict policy. If a strict policy is on disk that we cannot
        // verify, fail closed: refuse privileged work in the clear until a signed
        // policy returns, instead of letting it run ungoverned.
        if unverified_strict() {
            return Some(format!(
                "strict governance: the held policy cannot be verified, so {path} is refused through {via} until a signed policy is re-fetched"
            ));
        }
        return None;
    };
    let pend = Pending {
        op: classify::op_of(method, path, b"").action.to_string(),
        tier: Tier::Blocked,
        actor: actor.to_string(),
        ctl_fp: String::new(),
        approval_id: String::new(),
        method: method.to_string(),
        path: path.to_string(),
        detail: String::new(),
        bytes_in: 0,
        policy_version: p.version,
        input: Vec::new(),
        live: None,
    };
    audit(&pend, &format!("refused-{via}"), 403, b"");
    Some(format!("strict governance (policy version {}): {path} is accepted only end to end (E2E1), not through {via}", p.version))
}

fn audit(p: &Pending, outcome: &str, status: u16, body: &[u8]) {
    audit_with(p, outcome, status, body, body.len())
}

/// A record whose output is not at hand (a viewer's summary): its size only.
fn audit_bytes(p: &Pending, outcome: &str, status: u16, bytes_out: usize) {
    audit_with(p, outcome, status, b"", bytes_out)
}

fn audit_with(p: &Pending, outcome: &str, status: u16, body: &[u8], bytes_out: usize) {
    let (Some(st), Some(key)) = (STATE.get(), crate::e2edev::key()) else {
        return;
    };
    let audit_key = held().and_then(|h| h.audit_key);
    let exit_code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("code").and_then(|c| c.as_i64()));
    let sealed = serde_json::json!({
        "method": p.method, "path": p.path, "detail": p.detail, "status": status, "exit_code": exit_code,
        "output_sha256": it_ai_crypto::sha256_hex(body), "bytes_in": p.bytes_in, "bytes_out": bytes_out,
    });
    let rid = st.cred.relay_id().to_string();
    let e = Entry {
        ts: now(),
        device: &rid,
        actor: &p.actor,
        ctl_fp: &p.ctl_fp,
        op: &p.op,
        tier: p.tier.as_str(),
        outcome,
        approval_id: &p.approval_id,
        policy_version: p.policy_version,
    };
    let mut chain = st.chain.lock().unwrap_or_else(|e| e.into_inner());
    let rec = match chain.append(key, audit_key.as_deref(), &e, &sealed) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("gov: audit record: {e}");
            return;
        }
    };
    let line = format!("{}\n", rec.to_json());
    let ok = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(st.dir.join(AUDIT_FILE))
        .and_then(|mut f| f.write_all(line.as_bytes()).and_then(|_| f.sync_data()));
    if let Err(e) = ok {
        eprintln!("gov: audit write: {e}");
    }
    drop(chain);
    *st.push_flag.lock().unwrap_or_else(|e| e.into_inner()) = true;
    st.push.notify_one();
}

fn sent_seq(st: &State) -> u64 {
    std::fs::read_to_string(st.dir.join(SENT_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Send the records the hub does not have yet, oldest first.
fn push_once(st: &State) -> Result<bool, String> {
    let have = sent_seq(st);
    let Ok(all) = std::fs::read_to_string(st.dir.join(AUDIT_FILE)) else {
        return Ok(false);
    };
    let batch: Vec<serde_json::Value> = all
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| {
            Record::from_json(v)
                .map(|r| r.seq() > have)
                .unwrap_or(false)
        })
        .take(PUSH_BATCH)
        .collect();
    if batch.is_empty() {
        return Ok(false);
    }
    let more = batch.len() == PUSH_BATCH;
    let url = format!(
        "{}/relay/gov/audit?{}",
        st.cred.base(),
        auth_query(st.cred.relay_id(), &st.cred.token())
    );
    let payload = serde_json::json!({"records": batch}).to_string();
    let r = relay_redirect::post(
        &st.cred,
        &url,
        Body::Bytes(Some("application/json"), payload.as_bytes()),
        Some(Duration::from_secs(30)),
    )
    .map_err(|e| e.to_string())?;
    let v: serde_json::Value = r.into_json().map_err(|e| e.to_string())?;
    // The hub says how far it has the chain; it may already have had more than we sent.
    if let Some(h) = v.get("have").and_then(|x| x.as_u64()) {
        let _ = write_private(&st.dir.join(SENT_FILE), h.to_string().as_bytes());
        return Ok(more && h > have);
    }
    Err(v
        .get("error")
        .and_then(|x| x.as_str())
        .unwrap_or("the hub did not take the records")
        .to_string())
}

fn push_loop() {
    let Some(st) = STATE.get() else { return };
    loop {
        {
            let mut f = st.push_flag.lock().unwrap_or_else(|e| e.into_inner());
            if !*f {
                f = st
                    .push
                    .wait_timeout(f, VIEW_WINDOW)
                    .map(|(g, _)| g)
                    .unwrap_or_else(|e| e.into_inner().0);
            }
            *f = false;
        }
        flush_views(false);
        loop {
            match push_once(st) {
                Ok(true) => continue,
                Ok(false) => break,
                Err(e) => {
                    eprintln!("gov: audit send: {}", crate::relaycred::scrub(&e.to_string()));
                    std::thread::sleep(Duration::from_secs(30));
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn test_start(dir: &Path, cred: Arc<RelayCred>, policy: Option<(Policy, String)>) {
    start_for_test(dir, cred);
    TEST_HELD.with(|h| *h.borrow_mut() = policy.map(|(p, _)| p));
}

#[cfg(test)]
fn start_for_test(dir: &Path, cred: Arc<RelayCred>) {
    let _ = STATE.set(State {
        dir: dir.to_path_buf(),
        cred,
        held: Mutex::new(None),
        chain: Mutex::new(Chain::default()),
        fetch: Mutex::new(()),
        push: std::sync::Condvar::new(),
        push_flag: Mutex::new(false),
        unverified_strict: AtomicBool::new(false),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relaycred::Resolved;
    use it_ai_crypto::pq::{KemKey, SigningKey};
    use it_ai_gov::approval::Decision;
    use it_ai_gov::policy::Approver;

    #[test]
    fn a_strict_device_classifies_approves_once_and_audits() {
        let dir = std::env::temp_dir().join(format!(
            "gov-{}",
            it_ai_crypto::hex(&it_ai_crypto::random_bytes::<6>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        crate::e2edev::init(&dir, "hc-gov").unwrap();
        let cred = Arc::new(RelayCred::new(
            "http://127.0.0.1:9",
            "hc-gov",
            dir.join("relay.cred"),
            Resolved {
                token: "t".into(),
                is_device: true,
                supplied_enroll: None,
            },
        ));
        let a_sig = SigningKey::generate().unwrap();
        let a_kem = KemKey::generate().unwrap();
        let audit_key = KemKey::generate().unwrap();
        let p = Policy {
            version: 3,
            e2e: "strict".into(),
            approvers: vec![Approver {
                name: "alice".into(),
                sig_key: a_sig.public(),
                kem_key: a_kem.public().unwrap(),
            }],
            audit_key: Some(audit_key.public().unwrap()),
            ..Default::default()
        };
        test_start(&dir, cred, Some((p.clone(), p.to_body())));
        assert!(strict());
        let h = vec![("X-IT-AI-Actor".to_string(), "claude".to_string())];
        // A read-only command runs.
        let ok = br#"{"cmd":"uname -a"}"#;
        let Gate::Run(run) = gate_inner("POST", "/exec", &h, ok, "ctl", "", "strict") else {
            panic!("uname should run")
        };
        finish(run, 200, br#"{"ok":true,"code":0,"stdout":"Linux"}"#);
        // A privileged one is held for an approver, sealed to them.
        let body = br#"{"cmd":"reboot"}"#;
        let Gate::Answer(428, _, b) = gate_inner("POST", "/exec", &h, body, "ctl", "", "strict") else {
            panic!("reboot should need approval")
        };
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let req = approval::Request::from_json(&v["request"]).unwrap();
        let meta = approval::Meta::from_body(&req.meta).unwrap();
        assert!(
            approval::open(&req, &a_kem, &req.sealed[0].1)
                .unwrap()
                .detail
                == "reboot"
        );
        let d = Decision::sign(&a_sig, "alice", &meta, true, now()).unwrap();
        let mut h2 = h.clone();
        h2.push((
            approval::HEADER.to_string(),
            approval::grant_header(&req, &d),
        ));
        // From another controller key: refused. From this one: runs, once.
        assert!(matches!(
            gate_inner("POST", "/exec", &h2, body, "other", "", "strict"),
            Gate::Answer(403, ..)
        ));
        let Gate::Run(run) = gate_inner("POST", "/exec", &h2, body, "ctl", "", "strict") else {
            panic!("approved reboot should run")
        };
        assert_eq!(run.approval_id, meta.id);
        finish(run, 200, br#"{"ok":true,"code":0}"#);
        assert!(matches!(
            gate_inner("POST", "/exec", &h2, body, "ctl", "", "strict"),
            Gate::Answer(403, ..)
        ));
        // The relay is refused.
        assert!(
            refuse_plaintext("POST", "/exec", "dashboard", "the hub relay")
                .unwrap()
                .contains("end to end")
        );
        // A shell: its open is approved once; then only that controller may use it, and each line
        // typed is a record of its own.
        let Gate::Answer(428, _, b) = gate_inner("POST", "/shell/open", &h, b"", "ctl", "", "strict") else {
            panic!("a shell's open should need approval")
        };
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let req = approval::Request::from_json(&v["request"]).unwrap();
        let meta = approval::Meta::from_body(&req.meta).unwrap();
        let d = Decision::sign(&a_sig, "alice", &meta, true, now()).unwrap();
        let mut h3 = h.clone();
        h3.push((approval::HEADER.to_string(), approval::grant_header(&req, &d)));
        let Gate::Run(run) = gate_inner("POST", "/shell/open", &h3, b"", "ctl", "", "strict") else {
            panic!("the approved open should run")
        };
        finish(run, 200, br#"{"ok":true,"sid":"t9"}"#);
        assert!(matches!(gate_inner("GET", "/shell/read?sid=t9&from=0", &h, b"", "other", "", "strict"), Gate::Answer(403, ..)));
        let Gate::Run(run) = gate_inner("GET", "/shell/read?sid=t9&from=0", &h, b"", "ctl", "", "strict") else {
            panic!("the opener reads its shell")
        };
        assert_eq!(run.approval_id, meta.id);
        finish(run, 200, b"$ ");
        for typed in [&b"ls -l"[..], b"a\r", b"who\x03ami"] {
            let Gate::Run(run) = gate_inner("POST", "/shell/input?sid=t9", &h, typed, "ctl", "", "strict") else {
                panic!("the opener types into its shell")
            };
            finish(run, 204, b"");
        }
        let Gate::Run(run) = gate_inner("POST", "/shell/close?sid=t9", &h, b"", "ctl", "", "strict") else {
            panic!("the opener closes its shell")
        };
        finish(run, 200, b"closed");
        assert!(matches!(gate_inner("GET", "/shell/read?sid=t9&from=0", &h, b"", "ctl", "", "strict"), Gate::Answer(403, ..)));
        // A viewer: the first frame is a record, the next ones one summary.
        for _ in 0..3 {
            let Gate::Run(run) = gate_inner("GET", "/frame", &h, b"", "ctl", "", "strict") else {
                panic!("a screenshot is a read")
            };
            finish(run, 200, b"\xff\xd8jpeg");
        }
        flush_views(true);
        // The audit chain verifies, and holds every outcome; the commands are only in the sealed half.
        let recs: Vec<Record> = std::fs::read_to_string(dir.join(AUDIT_FILE))
            .unwrap()
            .lines()
            .map(|l| Record::from_json(&serde_json::from_str(l).unwrap()).unwrap())
            .collect();
        it_ai_gov::audit::verify(
            &recs,
            &crate::e2edev::public().unwrap(),
            "hc-gov",
            &Chain::default(),
        )
        .unwrap();
        let outcomes: Vec<String> = recs
            .iter()
            .map(|r| r.fields().unwrap()["outcome"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            outcomes,
            [
                "ran",
                "approval-required",
                "approval-refused",
                "ran",
                "approval-reused",
                "refused-the hub relay",
                "approval-required",
                "ran",
                "refused-not-owner",
                "shell-input",
                "shell-input",
                "shell-closed",
                "refused-not-owner",
                "ran",
                "viewed"
            ]
        );
        let viewed = recs[14].open(&audit_key).unwrap();
        assert!(viewed["detail"].as_str().unwrap().starts_with("2 more screen frames"), "{viewed}");
        assert_eq!(viewed["bytes_out"], 12);
        assert_eq!(recs[9].open(&audit_key).unwrap()["detail"], "ls -la");
        assert_eq!(recs[10].open(&audit_key).unwrap()["detail"], "who\\u{3}ami");
        assert!(!recs.iter().any(|r| r.plain.contains("ls -la")));
        assert!(!recs.iter().any(|r| r.plain.contains("reboot")));
        assert_eq!(recs[3].open(&audit_key).unwrap()["detail"], "reboot");
        assert_eq!(recs[0].open(&audit_key).unwrap()["exit_code"], 0);
    }
}
