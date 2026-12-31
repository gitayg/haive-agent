// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What the hub can ask, the ticket, and the one picture that can be up.
use super::common::{Ask, Screen};
use super::desk::Desk;
use super::player::Player;
use super::{listen, net, setup};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The first port it tries; one of the next nine when another program has it.
pub(super) const PORT: u16 = 8768;
/// A ticket's life; the hub renews it while the token behind it is good.
const TICKET: u64 = 24 * 3600;

#[derive(Serialize, Deserialize, Default, Clone)]
pub(super) struct Kept {
    #[serde(default)]
    pub on: bool,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub ticket: Option<Ticket>,
    /// The mode to go back to, and the one that was set.
    #[serde(default)]
    pub before: Option<Before>,
    /// The picture that is up, so one that ended with the agent still gets its end in the audit.
    #[serde(default)]
    pub up: Option<Up>,
}

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Up {
    by: String,
    peer: String,
    since: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub(super) struct Ticket {
    /// SHA-256 of it.
    pub hash: String,
    pub until: u64,
    /// The hub token it was given to (its id).
    pub by: String,
    #[serde(default)]
    pub mode: String,
    /// The person at the screen ended the picture: only a new open starts one.
    #[serde(default)]
    pub ended: bool,
}

#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Before {
    connector: String,
    mode: String,
    scale: f64,
    set: String,
}

/// The picture that is up, shared with the connection that feeds it.
pub(super) struct Show {
    pub id: u64,
    pub by: String,
    pub peer: String,
    pub since: Instant,
    /// Why it has to end.
    pub stop: Mutex<Option<String>>,
    pub wake: Condvar,
    pub player: Mutex<Option<Player>>,
}

impl Show {
    pub fn end(&self, why: &str) {
        self.stop.lock().unwrap().get_or_insert_with(|| why.to_string());
        self.wake.notify_all();
    }
    pub fn ending(&self) -> Option<String> {
        self.stop.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct S {
    kept: Kept,
    loaded: bool,
    show: Option<Arc<Show>>,
    next: u64,
    port: Option<listen::Port>,
    installing: bool,
    trouble: String,
    events: VecDeque<Value>,
    seq: u64,
}

fn s() -> &'static Mutex<S> {
    static ST: OnceLock<Mutex<S>> = OnceLock::new();
    ST.get_or_init(Default::default)
}

/// One change of the monitor's mode at a time.
fn mode_lock() -> &'static Mutex<()> {
    static L: Mutex<()> = Mutex::new(());
    &L
}

pub(super) fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn file() -> std::path::PathBuf {
    super::dir().join("extra-screen.json")
}

/// Written whole, readable by this account only.
pub(super) fn write_private(p: &std::path::Path, b: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = p.with_extension("new");
    let _ = std::fs::create_dir_all(super::dir());
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)
    };
    #[cfg(windows)]
    let f = super::setup::create_private(&tmp);
    f.and_then(|mut f| f.write_all(b).and_then(|_| f.sync_all())).and_then(|_| std::fs::rename(&tmp, p)).map_err(|e| format!("{}: {e}", p.display()))
}

impl S {
    fn save(&self) -> Result<(), String> {
        write_private(&file(), &serde_json::to_vec_pretty(&self.kept).unwrap_or_default())
    }
    fn load(&mut self) {
        if !self.loaded {
            self.loaded = true;
            // Numbers go on from an earlier agent's: the hub remembers the last one it read.
            self.seq = now() * 1000;
            self.kept = std::fs::read(file()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        }
    }
    fn event(&mut self, mut e: Value) {
        self.seq += 1;
        e["seq"] = json!(self.seq);
        e["at"] = json!(now());
        self.events.push_back(e);
        while self.events.len() > 100 {
            self.events.pop_front();
        }
    }
}

fn lock() -> std::sync::MutexGuard<'static, S> {
    let mut g = s().lock().unwrap();
    g.load();
    g
}

/// At the agent's start: the port again if the owner has this on, and the monitor as it was if the
/// last agent ended with a picture up.
pub fn start() {
    let (on, before) = {
        let mut g = lock();
        if let Some(u) = g.kept.up.take() {
            g.event(json!({"event": "stop", "by": u.by, "peer": u.peer, "why": "restart", "seconds": now().saturating_sub(u.since)}));
            let _ = g.save();
        }
        (g.kept.on, g.kept.before.is_some())
    };
    if on {
        if let Err(e) = listen_now() {
            eprintln!("extra screen: {e}");
        }
    }
    if before {
        std::thread::spawn(|| {
            // The Mac connects again by itself when only the agent restarted.
            std::thread::sleep(Duration::from_secs(12));
            if lock().show.is_none() {
                restore();
            }
        });
    }
}

/// The agent is being removed from this computer.
pub fn off() {
    let on = lock().kept.on;
    if on {
        disable();
    }
}

fn listen_now() -> Result<(), String> {
    if lock().port.is_none() {
        setup::before_the_port();
    }
    let mut g = lock();
    if g.port.is_some() {
        return Ok(());
    }
    let want = if g.kept.port == 0 { PORT } else { g.kept.port };
    let p = listen::open(want)?;
    let changed = g.kept.port != p.port;
    g.kept.port = p.port;
    g.port = Some(p);
    if changed {
        g.save()?;
    }
    Ok(())
}

fn enable() -> Result<(), String> {
    let first = {
        let mut g = lock();
        let first = !g.kept.on;
        g.kept.on = true;
        g.trouble.clear();
        g.save()?;
        first
    };
    if let Err(e) = listen_now() {
        let mut g = lock();
        if first {
            g.kept.on = false;
            let _ = g.save();
        }
        return Err(e);
    }
    let mut g = lock();
    if g.installing {
        return Ok(());
    }
    g.installing = true;
    let port = g.kept.port;
    drop(g);
    std::thread::spawn(move || {
        let r = setup::firewall(port, true).and(setup::ensure_player());
        let mut g = lock();
        g.installing = false;
        g.trouble = r.err().unwrap_or_default();
        // Turned off meanwhile.
        if !g.kept.on {
            drop(g);
            let _ = setup::firewall(port, false);
        }
    });
    Ok(())
}

fn disable() {
    let (show, port) = {
        let mut g = lock();
        g.kept.on = false;
        g.kept.ticket = None;
        g.port = None;
        let _ = g.save();
        (g.show.clone(), g.kept.port)
    };
    if let Some(s) = show {
        s.end("disabled");
        wait_gone(s.id);
    }
    if port != 0 {
        if let Err(e) = setup::firewall(port, false) {
            eprintln!("extra screen: the firewall: {e}");
        }
    }
}

/// Until picture `id` is down and the monitor is back, for at most 8 seconds.
fn wait_gone(id: u64) {
    let end = Instant::now() + Duration::from_secs(8);
    while Instant::now() < end && lock().show.as_ref().is_some_and(|s| s.id == id) {
        std::thread::sleep(Duration::from_millis(30));
    }
}

struct Look {
    desk: Option<Desk>,
    screen: Option<Screen>,
    missing: Vec<String>,
}

fn look() -> Look {
    let mut missing = vec![];
    let (on, installing, trouble, port) = {
        let g = lock();
        (g.kept.on, g.installing, g.trouble.clone(), g.port.is_some())
    };
    if !on {
        missing.push("it is not turned on for this device: its owner does that in the dashboard".to_string());
    } else if !port {
        missing.push("the agent could not open its port for the picture".into());
    }
    missing.extend(setup::missing(on, installing, &trouble));
    let desk = Desk::find();
    let mut screen = None;
    match &desk {
        None => missing.push("nobody is signed in at the screen".into()),
        Some(d) if !d.has_display() => missing.push("no desktop was found for the person signed in".into()),
        Some(d) => match d.display(&Ask::Read) {
            Ok(s) => screen = Some(s),
            Err(e) => missing.push(e),
        },
    }
    Look { desk, screen, missing }
}

fn status() -> Value {
    let l = look();
    let g = lock();
    let port = g.kept.port;
    let addresses: Vec<Value> = net::own().iter().map(|o| json!({"address": o.ip.to_string(), "wifi": o.wifi, "port": port})).collect();
    let ended = g.kept.ticket.as_ref().is_some_and(|t| t.ended);
    json!({
        "ok": true,
        "supported": true,
        "name": crate::hostname(),
        "enabled": g.kept.on,
        "ready": l.missing.is_empty(),
        "missing": l.missing,
        "setting_up": g.installing,
        "addresses": if g.port.is_some() { addresses } else { vec![] },
        "modes": l.screen.as_ref().map(|s| json!(s.modes)).unwrap_or(json!([])),
        "current_mode": l.screen.as_ref().map(|s| s.current.clone()).unwrap_or_default(),
        "scale": l.screen.as_ref().map(|s| s.scale),
        "locked": l.desk.as_ref().is_some_and(|d| d.locked()),
        "showing": g.show.is_some(),
        "ended_at_device": ended,
    })
}

fn no(st: u16, e: impl Into<String>) -> (u16, Value) {
    (st, json!({"ok": false, "error": e.into()}))
}

/// `POST /extra-screen`.
pub fn call(v: &Value) -> (u16, Value) {
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let (mode, by) = (text("mode"), text("by"));
    match text("op").as_str() {
        "status" => (200, status()),
        "open" => open(&mode, &by, v.get("until").and_then(|x| x.as_u64()), v.get("reconnect") == Some(&json!(true))),
        "rate" => rate(&mode),
        "close" => {
            let why = match text("why").as_str() {
                w @ ("revoked" | "expired" | "owner") => w.to_string(),
                _ => "mac".into(),
            };
            let show = {
                let mut g = lock();
                g.kept.ticket = None;
                let _ = g.save();
                g.show.clone()
            };
            let was = show.is_some();
            if let Some(s) = show {
                s.end(&why);
                wait_gone(s.id);
            }
            (200, json!({"ok": true, "closed": was}))
        }
        "enable" => match enable() {
            Ok(()) => (200, status()),
            Err(e) => no(409, e),
        },
        "disable" => {
            disable();
            (200, status())
        }
        // The hub's round: what happened since `since`, and the ticket renewed until `until`.
        "poll" => {
            let since = v.get("since").and_then(|x| x.as_u64()).unwrap_or(0);
            let mut g = lock();
            if let (Some(u), Some(t)) = (v.get("until").and_then(|x| x.as_u64()), g.kept.ticket.as_mut()) {
                if t.by == by && !t.ended {
                    let until = u.min(now() + TICKET);
                    // Not a write to the disk at every round.
                    if until.abs_diff(t.until) > 600 {
                        t.until = until;
                        let _ = g.save();
                    }
                }
            }
            let ev: Vec<&Value> = g.events.iter().filter(|e| e["seq"].as_u64() > Some(since)).collect();
            (200, json!({"ok": true, "events": ev, "seq": g.seq, "showing": g.show.is_some(), "ticket": g.kept.ticket.as_ref().is_some_and(|t| !t.ended && t.until > now()), "by": g.kept.ticket.as_ref().map(|t| t.by.clone())}))
        }
        _ => no(400, "op: status, open, rate or close"),
    }
}

fn open(mode: &str, by: &str, until: Option<u64>, reconnect: bool) -> (u16, Value) {
    if reconnect && lock().kept.ticket.as_ref().is_some_and(|t| t.ended && t.by == by) {
        return (409, json!({"ok": false, "ended_at_device": true, "error": "someone at the device ended it: connect again by hand"}));
    }
    let seq = lock().seq;
    let l = look();
    if !l.missing.is_empty() {
        return (409, json!({"ok": false, "ready": false, "missing": l.missing, "error": format!("not ready: {}", l.missing.join("; "))}));
    }
    let known = |m: &str| l.screen.as_ref().is_some_and(|s| s.modes.iter().any(|x| x.id == m));
    if !mode.is_empty() && !known(mode) {
        return no(400, "the monitor has no such mode: take an id from modes");
    }
    let ticket = match it_ai_crypto::random_bytes::<32>() {
        Ok(b) => it_ai_crypto::hex(&b),
        Err(e) => return no(500, e),
    };
    let until = until.unwrap_or(u64::MAX).min(now() + TICKET);
    let fingerprint = match listen::fingerprint() {
        Ok(f) => f,
        Err(e) => return no(500, e),
    };
    let other = {
        let mut g = lock();
        if !g.kept.on {
            return no(409, "it was turned off meanwhile");
        }
        g.kept.ticket = Some(Ticket { hash: it_ai_crypto::sha256_hex(ticket.as_bytes()), until, by: by.into(), mode: mode.into(), ended: false });
        if let Err(e) = g.save() {
            return no(500, e);
        }
        // The same Mac's own picture stays until it connects again; anyone else's goes now.
        g.show.clone().filter(|s| s.by != by)
    };
    if let Some(s) = other {
        s.end("replaced");
        wait_gone(s.id);
    } else if !mode.is_empty() && lock().show.is_some() {
        let _ = set_mode(mode);
    }
    let mut v = status();
    v["fingerprint"] = json!(fingerprint);
    v["ticket"] = json!(ticket);
    v["ticket_expires"] = json!(until);
    // For the hub: the events from here on are this picture's.
    v["seq"] = json!(seq);
    (200, v)
}

fn rate(mode: &str) -> (u16, Value) {
    let up = {
        let g = lock();
        if !g.kept.ticket.as_ref().is_some_and(|t| !t.ended && t.until > now()) {
            return no(409, "no picture is open: open it first");
        }
        g.show.is_some()
    };
    if up {
        if let Err(e) = set_mode(mode) {
            return no(409, e);
        }
    } else {
        let l = look();
        if !l.screen.is_some_and(|s| s.modes.iter().any(|m| m.id == mode)) {
            return no(400, "the monitor has no such mode: take an id from modes");
        }
    }
    {
        let mut g = lock();
        if let Some(t) = g.kept.ticket.as_mut() {
            t.mode = mode.into();
        }
        let _ = g.save();
    }
    (200, json!({"ok": true, "current_mode": if up { mode } else { "" }, "mode": mode}))
}

/// The monitor in `mode`, and what it was before kept for the end.
pub(super) fn set_mode(mode: &str) -> Result<(), String> {
    let _one = mode_lock().lock().unwrap();
    let d = Desk::find().filter(|d| d.has_display()).ok_or("nobody is signed in at the screen")?;
    let s = d.display(&Ask::Read)?;
    let want = if mode.is_empty() { s.current.clone() } else { mode.to_string() };
    if !s.modes.iter().any(|m| m.id == want) {
        return Err("the monitor has no such mode: take an id from modes".into());
    }
    if want != s.current {
        let mut g = lock();
        // Set before the change, so an agent that ends in between still puts it back.
        let was = g.kept.before.take().filter(|b| b.connector == s.connector && b.set == s.current);
        let (was, scale) = was.map(|b| (b.mode, b.scale)).unwrap_or((s.current.clone(), s.scale));
        g.kept.before = Some(Before { connector: s.connector.clone(), mode: was, scale, set: want.clone() });
        g.save()?;
    }
    // Also when nothing changes: a blanked monitor comes on.
    let r = d.display(&Ask::Set { connector: s.connector, mode: want, scale: None });
    r.map(|_| ())
}

/// The monitor as it was before the picture, unless someone has changed it since.
fn restore() {
    let _one = mode_lock().lock().unwrap();
    let Some(b) = lock().kept.before.clone() else { return };
    let mut tries = 0;
    let done = loop {
        let Some(d) = Desk::find().filter(|d| d.has_display()) else { break true };
        match d.display(&Ask::Read) {
            Ok(s) if s.connector != b.connector || s.current != b.set || s.current == b.mode => break true,
            Ok(_) if d.display(&Ask::Set { connector: b.connector.clone(), mode: b.mode.clone(), scale: Some(b.scale) }).is_ok() => break true,
            r => {
                tries += 1;
                if tries == 3 {
                    eprintln!("extra screen: the monitor could not be put back to {}: {:?}", b.mode, r.err());
                    break false;
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        }
    };
    #[cfg(windows)]
    super::desk::let_go();
    if done {
        let mut g = lock();
        g.kept.before = None;
        let _ = g.save();
    }
}

/// Why a connection is refused: `reason` is for the Mac's program, `error` for its person.
pub(super) fn refusal(reason: &str) -> Value {
    let e = match reason {
        "device" => "someone at the device ended it: connect again by hand",
        "expired" => "the ticket has expired: open it again",
        _ => "this ticket is not good (any more): open it again",
    };
    json!({"ok": false, "reason": reason, "error": e})
}

/// The ticket a connection sent: who it was given to and the mode to use.
pub(super) fn check(ticket: &str) -> Result<Ticket, Value> {
    let hash = it_ai_crypto::sha256_hex(ticket.as_bytes());
    let g = lock();
    match &g.kept.ticket {
        // Hashes are compared, so the time it takes says nothing about the ticket.
        Some(t) if g.kept.on && t.hash == hash => match (t.ended, t.until > now()) {
            (true, _) => Err(refusal("device")),
            (_, false) => Err(refusal("expired")),
            _ => Ok(t.clone()),
        },
        _ => Err(refusal("ticket")),
    }
}

/// How long the running picture's ticket is still good for.
pub(super) fn good_until() -> u64 {
    lock().kept.ticket.as_ref().map(|t| t.until).unwrap_or(0)
}

/// Takes the monitor for a new picture; the player of the one it replaces comes with it, to stay up
/// until the new one shows.
pub(super) fn begin(t: &Ticket, peer: &str) -> Result<(Arc<Show>, Option<Player>), Value> {
    let (show, old) = {
        let mut g = lock();
        // Closed or opened again since it was checked.
        if g.kept.ticket.as_ref().is_none_or(|k| k.hash != t.hash || k.ended) || !g.kept.on {
            return Err(refusal("ticket"));
        }
        g.next += 1;
        let show = Arc::new(Show { id: g.next, by: t.by.clone(), peer: peer.into(), since: Instant::now(), stop: Mutex::default(), wake: Condvar::new(), player: Mutex::default() });
        let old = g.show.replace(show.clone());
        g.kept.up = Some(Up { by: t.by.clone(), peer: peer.into(), since: now() });
        let _ = g.save();
        g.event(json!({"event": "start", "by": t.by, "peer": peer, "mode": t.mode}));
        (show, old)
    };
    let before = old.and_then(|o| {
        o.end("replaced");
        let p = o.player.lock().unwrap().take();
        p
    });
    Ok((show, before))
}

/// The end of a picture. The monitor goes back unless another picture has taken over.
pub(super) fn finish(show: &Arc<Show>, why: &str) {
    let by_person = why == "device";
    {
        let mut g = lock();
        let mine = g.show.as_ref().is_some_and(|s| s.id == show.id);
        if by_person && mine {
            if let Some(t) = g.kept.ticket.as_mut() {
                t.ended = true;
            }
            let _ = g.save();
        }
    }
    // The player first: the desktop is not seen changing its mode behind it.
    let dropped = show.player.lock().unwrap().take().map(|p| p.dropped());
    let mine = lock().show.as_ref().is_some_and(|s| s.id == show.id);
    if mine {
        restore();
    }
    let mut g = lock();
    if g.show.as_ref().is_some_and(|s| s.id == show.id) {
        g.show = None;
        g.kept.up = None;
        let _ = g.save();
    }
    g.event(json!({"event": "stop", "by": show.by, "peer": show.peer, "why": why, "seconds": show.since.elapsed().as_secs(), "dropped_frames": dropped}));
}
