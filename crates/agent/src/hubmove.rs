// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Move this agent to another hub (agent 3.44.0, hub 3.67.0): `POST /move {hub, token}`.
//!
//! The autostart entry (Run key, scheduled task, plist, unit, .desktop) keeps the `--relay`
//! it was installed with: rewriting it would need elevation on some systems and could not be
//! undone from here. `~/.it-ai/hub-move.json` says which hub that address stands for now, and
//! `apply` swaps it in at every start.
//!
//! 1. While still on the old hub, the agent checks the new one end to end: it is an IT-AI hub
//!    that serves an agent with this feature, it is not the same hub under another name, it
//!    takes the token, and it accepts the credential it then issues. Any failure is the answer
//!    to the request, and nothing has changed.
//! 2. It saves the new hub as a trial, with the way back, and restarts.
//! 3. The first poll the new hub answers ends the trial. The old hub's schedules and VPN exit
//!    are dropped, and the old hub is told (`POST /relay/moved`), so it removes the device.
//! 4. No answer in `TRIAL`, or `MAX_STARTS` starts without one: back to the old hub, which
//!    learns why from the next hello (`hub_move`).
//!
//! An install command run by hand with a token wins over a move (`apply`).
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::relay_redirect::{self, Body};
use crate::relaycred::{self, normalize_hub, CredFile, RelayCred, Resolved};

/// The first agent that reads `hub-move.json`. A hub serving an older one would replace this
/// agent with it, and that one would look for its credential under the old hub.
const MIN_SERVED: (u64, u64) = (3, 44);
const TRIAL: Duration = Duration::from_secs(300);
const MAX_STARTS: u32 = 5;
/// How long to keep trying to tell the old hub, and the way back's credential with it.
const TELL_FOR: u64 = 7 * 86400;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Failed {
    pub to: String,
    pub error: String,
    pub at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Move {
    /// The `--relay` this start-up entry names (normalized).
    pub argv: String,
    /// The hub to use in its place.
    pub to: String,
    pub trial: bool,
    #[serde(default)]
    pub starts: u32,
    pub at: u64,
    /// `to`'s credential, put in `relay.cred` when that file holds another hub's. Dropped once
    /// the trial ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cred: Option<CredFile>,
    /// The hub left behind, with the credential to go back or to say goodbye with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub back: Option<CredFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<Failed>,
}

struct Live {
    cred: std::sync::Arc<RelayCred>,
    name: String,
    sysinfo: Value,
    cap_key: Option<String>,
}

static LIVE: OnceLock<Live> = OnceLock::new();
static CONFIRMED: AtomicBool = AtomicBool::new(false);
static ON_TRIAL: AtomicBool = AtomicBool::new(false);
/// Serializes changes to the file by this process.
static FILE: Mutex<()> = Mutex::new(());

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn trial() -> Duration {
    std::env::var("IT_AI_MOVE_TRIAL_SECS").ok().and_then(|v| v.parse().ok()).map(Duration::from_secs).unwrap_or(TRIAL)
}

fn path_beside(cred: &Path) -> PathBuf {
    cred.with_file_name("hub-move.json")
}

fn path() -> PathBuf {
    path_beside(&relaycred::default_path())
}

fn load(p: &Path) -> Option<Move> {
    serde_json::from_slice(&std::fs::read(p).ok()?).ok()
}

fn save(p: &Path, m: &Move) -> std::io::Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    crate::gov::write_private(p, &serde_json::to_vec_pretty(m).map_err(std::io::Error::other)?)
}

/// Back to the hub `m` came from, for `error`. None when there is no way back.
fn reverted(m: &Move, error: &str) -> Option<Move> {
    let back = m.back.clone()?;
    Some(Move {
        argv: m.argv.clone(),
        to: back.hub.clone(),
        trial: false,
        starts: 0,
        at: now(),
        cred: Some(back),
        back: None,
        failed: Some(Failed { to: m.to.clone(), error: error.to_string(), at: now() }),
    })
}

/// What a start does with the file: the hub to use, or None to use `--relay` as given.
fn start_at(p: &Path, cred_path: &Path, relay: &str, by_hand: bool) -> Option<(String, bool)> {
    let mut m = load(p)?;
    if by_hand {
        println!("   hub: this install names its hub and token; an earlier move no longer applies");
        let _ = std::fs::remove_file(p);
        return None;
    }
    if m.argv != normalize_hub(relay) {
        return None;
    }
    if m.trial {
        m.starts += 1;
        if m.starts > MAX_STARTS {
            if let Some(r) = reverted(&m, &format!("the agent started {MAX_STARTS} times without reaching it")) {
                m = r;
            }
        }
        if let Err(e) = save(p, &m) {
            eprintln!("move: could not update {} ({e})", p.display());
        }
    }
    // The credential must be this hub's: a crash between the two writes, or the old hub's last
    // hello landing in between, can leave the other one's.
    if let Some(c) = m.cred.clone().filter(|_| relaycred::load(cred_path).map(|c| c.hub) != Some(m.to.clone())) {
        if let Err(e) = relaycred::save(cred_path, &c) {
            eprintln!("move: could not save the credential for {} ({e})", m.to);
        }
    }
    Some((m.to, m.trial))
}

/// Point `--relay` at the hub this agent was moved to. Called once, first thing in `main`.
/// `restart`: a self-restart, whose arguments and environment are the original start's.
pub fn apply(relay: &mut Option<String>, token: &mut Option<String>, restart: bool) {
    let Some(r) = relay.clone() else { return };
    let given = token.as_deref().is_some_and(|t| !t.is_empty()) || std::env::var(relaycred::ENV_TOKEN).is_ok_and(|t| !t.is_empty());
    let by_hand = given && !restart && std::env::var_os("HAIVE_DETACHED").is_none();
    if let Some((to, trial)) = start_at(&path(), &relaycred::default_path(), &r, by_hand) {
        if to != normalize_hub(&r) {
            println!("   hub: moved from {r} to {to}");
        }
        *relay = Some(to);
        // An enrollment token on this start is the hub's in `--relay`: never send it to another.
        *token = None;
        std::env::remove_var(relaycred::ENV_TOKEN);
        ON_TRIAL.store(trial, Ordering::Relaxed);
    }
}

/// The running relay agent, for `POST /move` and the end of a trial.
pub fn start(cred: std::sync::Arc<RelayCred>, name: String, sysinfo: Value, cap_key: Option<String>) {
    let _ = LIVE.set(Live { cred, name, sysinfo, cap_key });
    if ON_TRIAL.load(Ordering::Relaxed) {
        std::thread::spawn(|| {
            std::thread::sleep(trial());
            give_up(&format!("no answer from it in {} s after the switch", trial().as_secs()));
        });
    } else if load(&path()).is_some_and(|m| m.back.is_some()) {
        std::thread::spawn(tell_old_hub);
    }
}

/// The update lock belongs to the thread that takes it. An update holding it restarts the
/// agent itself, which does as well.
fn slot_when_free() -> crate::updatelock::UpdateSlot {
    loop {
        match crate::updatelock::try_begin() {
            Some(s) => return s,
            None => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

/// The trial ran out: back to the old hub, unless the new one answered meanwhile.
fn give_up(error: &str) {
    let _g = FILE.lock().unwrap_or_else(|e| e.into_inner());
    if CONFIRMED.load(Ordering::SeqCst) {
        return;
    }
    let p = path();
    let Some(r) = load(&p).filter(|m| m.trial).and_then(|m| reverted(&m, error)) else { return };
    eprintln!("move: {error}; going back to {}", r.to);
    if let Err(e) = save(&p, &r) {
        eprintln!("move: could not save the way back ({e}); staying");
        return;
    }
    if crate::http::restart_agent(slot_when_free()) {
        std::process::exit(0);
    }
}

/// The hub answered a poll. Ends a trial, once.
pub fn hub_answered() {
    crate::elevate::hub_answered();
    #[cfg(windows)]
    crate::winservice::hub_answered();
    if !ON_TRIAL.load(Ordering::Relaxed) || CONFIRMED.load(Ordering::Relaxed) {
        return;
    }
    {
        let _g = FILE.lock().unwrap_or_else(|e| e.into_inner());
        if CONFIRMED.swap(true, Ordering::SeqCst) {
            return;
        }
        let p = path();
        let Some(mut m) = load(&p).filter(|m| m.trial) else { return };
        m.trial = false;
        m.starts = 0;
        m.cred = None;
        m.at = now();
        println!("move: {} answered; the move is final", m.to);
        if let Err(e) = save(&p, &m) {
            eprintln!("move: could not record that ({e})");
        }
    }
    std::thread::spawn(|| {
        // What the old hub set up here and the new one cannot see.
        let n = crate::schedule::clear_for_move();
        if n > 0 {
            println!("move: dropped {n} schedule(s) of the old hub (kept in schedules.moved.json)");
        }
        if cfg!(target_os = "linux") && !it_ai_crypto::FIPS && crate::vpn::is_set_up() {
            let _ = crate::vpn::disable_ep();
            println!("move: turned off the old hub's VPN exit");
        }
        tell_old_hub();
    });
}

/// Tell the old hub this device is gone, so it drops it. Then forget its credential.
fn tell_old_hub() {
    let p = path();
    for i in 0u64.. {
        let Some(m) = load(&p).filter(|m| !m.trial) else { return };
        let Some(back) = m.back.clone() else { return };
        if said_goodbye(&back, &m.to) || now() > m.at + TELL_FOR {
            let _g = FILE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut cur) = load(&p).filter(|c| !c.trial && c.back.as_ref() == Some(&back)) {
                cur.back = None;
                let _ = if cur.to == cur.argv { std::fs::remove_file(&p) } else { save(&p, &cur) };
            }
            return;
        }
        std::thread::sleep(Duration::from_secs(if i < 10 { 60 } else { 3600 }));
    }
}

/// One attempt. True when there is nothing more to say to that hub.
fn said_goodbye(back: &CredFile, to: &str) -> bool {
    let Some(live) = LIVE.get() else { return false };
    let Some(tok) = back.device.clone().or_else(|| back.enroll.clone()) else { return true };
    let Ok((cred, _fwd)) = connect(&back.hub, live.cred.relay_id(), &tok, back.device.is_some(), &live.cred.file().with_file_name("relay.cred.old")) else { return false };
    let url = format!("{}/relay/moved?{}", cred.base(), relaycred::auth_query(cred.relay_id(), &tok));
    match relay_redirect::post(&cred, &url, Body::Bytes(Some("application/json"), json!({"to": to}).to_string().as_bytes()), Some(Duration::from_secs(10))) {
        Ok(_) => {
            println!("move: {} has removed this device", back.hub);
            true
        }
        // Already removed there, or a hub too old to be told.
        Err(ureq::Error::Status(401 | 403 | 404, _)) => true,
        Err(_) => false,
    }
}

/// A credential for `hub` beside the live one, through its post-quantum channel when it has one.
fn connect(hub: &str, rid: &str, token: &str, is_device: bool, file: &Path) -> Result<(RelayCred, Option<it_ai_hc1::Forwarder>), String> {
    let cred = RelayCred::new(hub, rid, file.to_path_buf(), Resolved { token: token.to_string(), is_device, supplied_enroll: None });
    let fwd = crate::pqhub::open(&cred)?;
    Ok((cred, fwd))
}

/// The hello's `hub_move`: the last move that did not work, for the hub it came back to.
pub fn report() -> Option<Value> {
    let m = load(&path())?;
    let f = m.failed?;
    Some(json!({"state": "failed", "to": f.to, "error": f.error, "at": f.at}))
}

/// The address to move to: a hub's base URL. Plain http only when the current hub is, or on
/// this machine.
fn check_hub(hub: &str, current: &str) -> Result<String, String> {
    let u = url::Url::parse(hub.trim()).map_err(|_| "the new hub's address must be a full URL, like https://hub.example.com".to_string())?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || u.host_str().is_none() {
        return Err("the new hub's address must be just its URL, like https://hub.example.com".into());
    }
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match u.scheme() {
        "https" => {}
        "http" if local || current.starts_with("http://") => {}
        _ => return Err("the new hub's address must start with https://".into()),
    }
    let h = normalize_hub(u.as_str());
    if h == normalize_hub(current) {
        return Err("this device is already on that hub".into());
    }
    Ok(h)
}

fn served_ok(v: &str) -> bool {
    let n: Vec<u64> = v.split('.').map(|p| p.parse().unwrap_or(0)).collect();
    (n.first().copied().unwrap_or(0), n.get(1).copied().unwrap_or(0)) >= MIN_SERVED
}

/// Why a call to the new hub failed. Never ureq's own text: it carries the URL and its token.
fn why(e: &ureq::Error, what: &str) -> String {
    match e {
        ureq::Error::Status(401, _) => "the new hub refused the enrollment token".into(),
        ureq::Error::Status(s, _) => format!("the new hub answered HTTP {s} to {what}"),
        ureq::Error::Transport(t) => format!("this device cannot reach the new hub ({})", t.kind()),
    }
}

/// Check `hub` from this device and enroll there. Returns the credential to use on it.
fn enroll(live: &Live, hub: &str, token: &str) -> Result<CredFile, String> {
    let t = Some(Duration::from_secs(10));
    let (cred, _fwd) = connect(hub, live.cred.relay_id(), token, false, &live.cred.file().with_file_name("relay.cred.next"))?;
    let v: Value = match relay_redirect::get(&cred, &format!("{hub}/bin/versions.json"), t) {
        Ok(r) => r.into_json().unwrap_or_default(),
        Err(ureq::Error::Status(..)) => Value::Null,
        Err(e) => return Err(why(&e, "the version check")),
    };
    let Some(agent) = v["agent"].as_str() else { return Err(format!("{hub} does not answer like an IT-AI hub")) };
    if !served_ok(agent) {
        return Err(format!("the new hub serves agent {agent}; update it to {}.{}.0 or later first", MIN_SERVED.0, MIN_SERVED.1));
    }
    // Before enrolling: on the same hub under another name, enrolling would replace the
    // credential in use, and the goodbye afterwards would delete the device.
    let rid = cred.relay_id().to_string();
    let theirs = relay_redirect::get(&cred, &crate::config::cap_key_url(&cred.base(), &rid, token), t).map_err(|e| why(&e, "the token check"))?;
    let theirs = theirs.into_string().unwrap_or_default().trim().to_string();
    let ours = live.cap_key.clone().or_else(|| crate::config::fetch_cap_key(&live.cred)).ok_or("could not read the current hub's key to compare; try again")?;
    if theirs.len() != 64 {
        return Err(format!("{hub} does not answer like an IT-AI hub"));
    }
    if theirs == ours {
        return Err("that address is the hub this device is already on".into());
    }
    let mut si = live.sysinfo.clone();
    if let Some(o) = si.as_object_mut() {
        // The old hub's: its LAN-direct token, its key algorithms, its owner.
        for k in ["direct", "cap_algs", "owner", "autostart_token"] {
            o.remove(k);
        }
    }
    let hello = crate::relay::hello_payload(&rid, &live.name, &si);
    let resp = match relay_redirect::post(&cred, &crate::relay::hello_url(&cred.base(), &rid, token), Body::Bytes(None, &hello), t) {
        Ok(r) => r,
        Err(ureq::Error::Status(403, r)) => {
            let s = r.into_string().unwrap_or_default();
            return Err(format!("the new hub refused this device: {}", s.chars().take(200).collect::<String>()));
        }
        Err(e) => return Err(why(&e, "the enrollment")),
    };
    let status = resp.status();
    let hub = normalize_hub(hub);
    let Some(secret) = relaycred::parse_issued(status, &resp.into_string().unwrap_or_default()) else {
        return Err("the new hub took the token but issued no credential for this device".into());
    };
    relay_redirect::get(&cred, &crate::config::config_url(&cred.base(), &rid, &secret), t).map_err(|e| why(&e, "a check with this device's new credential"))?;
    Ok(CredFile { hub, enroll: None, device: Some(secret) })
}

/// Record the trial. `argv`: the `--relay` this process was started with.
fn commit(p: &Path, cred_path: &Path, argv: &str, new: CredFile, back: CredFile) -> std::io::Result<()> {
    let _g = FILE.lock().unwrap_or_else(|e| e.into_inner());
    let m = Move { argv: normalize_hub(argv), to: new.hub.clone(), trial: true, starts: 0, at: now(), cred: Some(new.clone()), back: Some(back), failed: None };
    save(p, &m)?;
    relaycred::save(cred_path, &new)
}

/// The `--relay` of this process's own command line, before `apply`.
fn argv_relay() -> Option<String> {
    use clap::Parser;
    crate::Args::try_parse_from(std::env::args()).ok()?.relay
}

/// `POST /move {"hub","token"}`. Answers once the new hub has taken this device; the switch
/// follows.
pub fn move_ep(body: &str) -> (Value, u16) {
    let no = |e: String, code: u16| (json!({"ok": false, "error": e}), code);
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let (hub, token) = (v["hub"].as_str().unwrap_or(""), v["token"].as_str().unwrap_or("").trim());
    let Some(live) = LIVE.get() else { return no("this agent is not enrolled with a hub".into(), 409) };
    let Some(argv) = argv_relay() else { return no("this agent was started without --relay".into(), 409) };
    if crate::gov::strict() {
        return no("this device is under strict governance: turn that off for it first".into(), 403);
    }
    if !token.starts_with("htok_") {
        return no("give the new hub's enrollment token (htok_…)".into(), 400);
    }
    let current = load(&path()).filter(|m| m.argv == normalize_hub(&argv)).map(|m| m.to).unwrap_or_else(|| argv.clone());
    let hub = match check_hub(hub, &current) {
        Ok(h) => h,
        Err(e) => return no(e, 400),
    };
    if load(&path()).is_some_and(|m| m.trial) {
        return no("this device is still finishing another move".into(), 409);
    }
    // An update restarts the agent too: one at a time.
    let Some(slot) = crate::updatelock::try_begin() else { return no("the agent is updating; try again in a minute".into(), 409) };
    let new = match enroll(live, &hub, token) {
        Ok(c) => c,
        Err(e) => return no(e, 502),
    };
    let tok = live.cred.token();
    let back = match live.cred.is_device() {
        true => CredFile { hub: normalize_hub(&current), enroll: None, device: Some(tok) },
        false => CredFile { hub: normalize_hub(&current), enroll: Some(tok), device: None },
    };
    if let Err(e) = commit(&path(), live.cred.file(), &argv, new, back.clone()) {
        let _ = std::fs::remove_file(path());
        let _ = relaycred::save(live.cred.file(), &back);
        return no(format!("could not save the move on this device: {e}"), 500);
    }
    println!("move: enrolled with {hub}; switching to it");
    drop(slot);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(1500));
        if crate::http::restart_agent(slot_when_free()) {
            std::process::exit(0);
        }
        // Still running, still on the old hub: a later start must not surprise anyone.
        let _g = FILE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = load(&path()).and_then(|m| reverted(&m, "the agent could not restart")) {
            let _ = save(&path(), &r);
            let _ = relaycred::save(&relaycred::default_path(), &back);
        }
    });
    (json!({"ok": true, "to": hub, "trial_secs": trial().as_secs()}), 200)
}

#[cfg(test)]
mod tests;
