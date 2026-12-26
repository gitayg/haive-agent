// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Monitor mode (agent 3.26.0): the device's own screen shows, full screen, what AI agents are
//! doing to it, for whoever is standing at the machine. Left: every action as it arrives, with
//! the agent that sent it (each its own colour, so several agents working on one device stay
//! apart), the command, its output and exit code; and the notes agents post to say what they are
//! doing. Right: CPU, RAM and network, every 2 s.
//!
//! Switched on and off from the hub (`POST /monitor?on=1|0`, the MCP `monitor` tool). The page is
//! served on the loopback server behind a random per-switch-on key, so another local user cannot
//! read the log from 127.0.0.1 without it. Shown in a kiosk browser window this module starts and
//! kills (Edge on Windows; Chrome, Edge, Chromium, Brave or Firefox elsewhere); with none found,
//! the default browser, which turning the mode off cannot close (the page then says it is off).
//! It needs a desktop: a Windows agent running as the session-0 service refuses.
//! `IT_AI_MONITOR_BROWSER` names a browser to use instead (Chromium flags: `--kiosk --app=URL`).
//!
//! The person at the device can close it (the Close button, or Esc): that turns the mode off,
//! and an agent's next note is told the person closed it.
//!
//! A screen saver (agent 3.34.0, screenguard.rs): once the window has been in front, the display
//! stays on and the session does not lock while it stays in front; leaving it in any way (Esc,
//! Close, switching to another window, closing or killing the browser, an agent turning the mode
//! off) locks the device with the OS lock screen, so the desktop takes the login password. Each line says how its agent reached
//! the device (through the hub relay, or LAN-direct from an address), and the top bar names the
//! hub and when the device last heard from it.
//!
//! Who acted comes from `X-IT-AI-Actor`, set by the relay from the hub's `a` field (the MCP
//! token's name) or by a LAN-direct caller; it only labels the display, it authorizes nothing.

mod hw;

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Events kept for the page (a page opened late still shows the recent past).
const KEEP: usize = 400;
/// Output kept per event, from its end (where errors are).
const OUT_MAX: usize = 4000;
/// The header that names who acted.
pub const ACTOR_HEADER: &str = "X-IT-AI-Actor";
/// Set by the relay on its local call, so a line can say the agent came through the hub.
pub const VIA_HEADER: &str = "X-IT-AI-Via";

thread_local! {
    /// How the request this thread is serving arrived (http::handle sets it per request).
    static VIA: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// How the current request reached this agent: `hub relay`, `LAN-direct from <ip>`, or `this
/// machine` (a local program). A label only.
pub fn set_via(via: String) {
    VIA.with(|v| *v.borrow_mut() = via);
}

/// Leaving the window locks the device (off only in this module's tests, which must not
/// lock the machine running them).
static LOCK_ON_EXIT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(!cfg!(test));

/// The hub this agent works for, and when it last answered (ms since the epoch; 0 = not yet).
static HUB: Mutex<String> = Mutex::new(String::new());
static HUB_CONTACT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn set_hub(hub: &str) {
    *HUB.lock().unwrap_or_else(|e| e.into_inner()) = hub.to_string();
}

/// The hub answered a poll or a hello.
pub fn hub_contact() {
    HUB_CONTACT_MS.store(now_ms(), std::sync::atomic::Ordering::Relaxed);
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    /// How the actor reached the device (see `set_via`).
    pub via: String,
    /// run | job | note | file | screen | input | shell | agent | other
    pub kind: &'static str,
    pub text: String,
    pub out: String,
    pub code: Option<i64>,
    /// Set when `text` is a command decoded from base64 for the display: what it was wrapped in.
    pub decoded: &'static str,
}

#[derive(Default)]
struct State {
    on: bool,
    key: String,
    seq: u64,
    events: VecDeque<Event>,
    /// (actor, kind) → when it was last recorded, for repeating actions (screen polls, input).
    last: HashMap<(String, &'static str), Instant>,
    child: Option<std::process::Child>,
    load: serde_json::Value,
    /// The person at the device closed it; cleared when an agent turns it on again.
    closed_by_person: bool,
    /// When the window last fetched events: proof the page is up and drawing.
    seen: Option<Instant>,
    /// The window has been in front (focused and visible) since the mode went on: from then
    /// on, leaving it locks the device.
    armed: bool,
    /// The window is not in front, since then (cleared when it is again).
    away: Option<Instant>,
    /// The page holds a browser screen wake lock.
    wake_lock: bool,
    /// A system prompt or dialog has the focus (screenguard::prompt_in_front): leaving the
    /// window for it does not lock.
    prompt: Option<String>,
    /// Bumped each time the mode goes on, so an old watchdog stops.
    gen: u64,
    /// The page's address (with its key), to open the window again.
    url: String,
    /// When the window was reopened after closing with nobody at the device (3.35.3).
    reopens: Vec<Instant>,
    /// This away spell was put down to a system window (said once per spell).
    away_excused: bool,
}

/// The agent version the hub serves, when it is newer than this one (checked while the mode
/// is on, from the hub's /bin/versions.json), and whether an update is under way.
static UPDATE: Mutex<(Option<String>, bool)> = Mutex::new((None, false));

/// While monitor mode is on: ask the hub every 10 minutes which agent version it serves.
fn update_check(gen: u64) {
    loop {
        if !with(|s| s.on && s.gen == gen) {
            return;
        }
        let hub = HUB.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if hub.starts_with("https://") {
            let served = crate::http::download_bytes(&format!("{}/bin/versions.json", hub.trim_end_matches('/')))
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| v.get("agent").and_then(|x| x.as_str()).map(String::from));
            if let Some(v) = served {
                let newer = is_newer(&v, env!("CARGO_PKG_VERSION")).then_some(v);
                UPDATE.lock().unwrap_or_else(|e| e.into_inner()).0 = newer;
            }
        }
        for _ in 0..600 {
            if !with(|s| s.on && s.gen == gen) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

/// Whether `served` is a later dotted version than `running` (anything after `-` or `+`
/// ignored; unparseable is never newer).
pub fn is_newer(served: &str, running: &str) -> bool {
    let parts = |v: &str| -> Option<Vec<u64>> { v.trim().trim_start_matches('v').split(['-', '+']).next()?.split('.').map(|p| p.parse().ok()).collect() };
    matches!((parts(served), parts(running)), (Some(a), Some(b)) if a > b)
}

/// The Update button on the monitor page: the person at the device installs the build the hub
/// serves (signature-checked, as the hub's own update). The agent restarts and, as monitor mode
/// survives a restart, the monitor comes back on the new version.
pub fn update_by_person(key: &str) -> Result<String, (u16, String)> {
    if !with(|s| s.on && !s.key.is_empty() && ct_eq(key, &s.key)) {
        return Err((403, "not this monitor".into()));
    }
    let to = {
        let mut u = UPDATE.lock().unwrap_or_else(|e| e.into_inner());
        if u.1 {
            return Err((409, "an update is already under way".into()));
        }
        let Some(v) = u.0.clone() else { return Err((409, "no newer agent is offered by the hub".into())) };
        u.1 = true;
        v
    };
    let hub = HUB.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let url = format!("{}/bin/{}", hub.trim_end_matches('/'), crate::asset::agent_asset());
    let t = format!("started an update to {to} from the monitor");
    log(&format!("the person at this device {t}"));
    record("the person at this device", "agent", &t, "", None, Duration::ZERO);
    std::thread::spawn(move || {
        // Give the page a poll to show the line before the download starts.
        std::thread::sleep(Duration::from_millis(1500));
        let r = crate::http::update_from(&url);
        // Here only when it did not restart: say why on the page.
        let code = r.status_code().0;
        let mut body = String::new();
        let _ = std::io::Read::read_to_string(&mut r.into_reader(), &mut body);
        log(&format!("update from the monitor ended with {code}: {body}"));
        record("this device", "agent", &format!("the update did not install: {body}"), "", Some(code as i64), Duration::ZERO);
        UPDATE.lock().unwrap_or_else(|e| e.into_inner()).1 = false;
    });
    Ok(format!("updating to {to}; the agent restarts and the monitor comes back"))
}

/// The approvals waiting for this device on the hub (polled while the mode is on), shown on the
/// monitor with Allow and Block; and why the hub will not take a decision here, if it will not.
static APPROVALS: Mutex<(Vec<serde_json::Value>, Option<String>)> = Mutex::new((Vec::new(), None));

/// While monitor mode is on: ask the hub every 3 s which approvals wait for this device.
fn approvals_poll(gen: u64) {
    let mut quiet = 0u32;
    while with(|s| s.on && s.gen == gen) {
        match crate::http::hub_relay_json(false, "device-approvals", "") {
            Ok(v) => {
                // The hub answered: while the monitor is up this keeps its "live" pill a few
                // seconds fresh (the relay's own long poll may be quiet for 35 s).
                hub_contact();
                let list = v.get("pending").and_then(|p| p.as_array()).cloned().unwrap_or_default();
                let list: Vec<serde_json::Value> = list.into_iter().map(with_decoded).collect();
                let off = (v.get("ok").and_then(|o| o.as_bool()) != Some(true)).then(|| v.get("error").and_then(|e| e.as_str()).unwrap_or("").to_string());
                *APPROVALS.lock().unwrap_or_else(|e| e.into_inner()) = (list, off);
                quiet = 0;
            }
            // Not in relay mode, or an older hub without the route: back off, keep what we had.
            Err(_) => quiet = (quiet + 1).min(10),
        }
        let wait = 3 + quiet as u64 * 3;
        for _ in 0..wait {
            if !with(|s| s.on && s.gen == gen) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }
    *APPROVALS.lock().unwrap_or_else(|e| e.into_inner()) = (Vec::new(), None);
}

/// An approval as the page shows it: its command decoded when it is base64 (as in the log).
fn with_decoded(mut a: serde_json::Value) -> serde_json::Value {
    let d = a.get("detail").and_then(|d| d.as_str()).and_then(decode_command);
    if let (Some((text, how)), Some(o)) = (d, a.as_object_mut()) {
        o.insert("decoded".into(), serde_json::json!(text));
        o.insert("decoded_how".into(), serde_json::json!(how));
    }
    a
}

/// Allow or Block, pressed on the monitor by the person at the device. The hub checks that the
/// approval is this device's and records the decision as made on the device.
pub fn decide_by_person(key: &str, aid: &str, decision: &str) -> Result<String, (u16, String)> {
    if !with(|s| s.on && !s.key.is_empty() && ct_eq(key, &s.key)) {
        return Err((403, "not this monitor".into()));
    }
    let (verb, past) = match decision {
        "allow" => ("allow", "allowed"),
        "block" => ("block", "blocked"),
        _ => return Err((400, "decision must be allow or block".into())),
    };
    if aid.is_empty() || !aid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
        return Err((400, "bad approval id".into()));
    }
    let what = {
        let g = APPROVALS.lock().unwrap_or_else(|e| e.into_inner());
        let Some(a) = g.0.iter().find(|a| a.get("id").and_then(|i| i.as_str()) == Some(aid)) else {
            return Err((404, "that approval is no longer waiting".into()));
        };
        let f = |k: &str| a.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let by = if f("token_name").is_empty() { f("actor_type") } else { f("token_name") };
        format!("{} {} (requested by {by})", f("action"), f("detail").chars().take(300).collect::<String>())
    };
    let v = crate::http::hub_relay_json(true, "device-approvals/decide", &format!("aid={aid}&decision={verb}")).map_err(|e| (502, e))?;
    if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
        let e = v.get("error").and_then(|e| e.as_str()).unwrap_or("the hub refused").to_string();
        return Err((409, e));
    }
    APPROVALS.lock().unwrap_or_else(|e| e.into_inner()).0.retain(|a| a.get("id").and_then(|i| i.as_str()) != Some(aid));
    let t = format!("{past} on the device: {what}");
    log(&format!("the person at this device {t}"));
    record("the person at this device", "agent", &t, "", None, Duration::ZERO);
    Ok(past.into())
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> T {
    let mut g = STATE.lock().unwrap_or_else(|e| e.into_inner());
    f(g.get_or_insert_with(State::default))
}

pub fn on() -> bool {
    with(|s| s.on)
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// `ms` since the epoch as `YYYY-MM-DD HH:MM:SS` UTC.
pub fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// One line in agent.log, with the time (3.35.3: the log had none, so a monitor that went
/// off could only be traced through the system journal).
fn log(msg: &str) {
    eprintln!("[{} UTC] monitor: {msg}", utc(now_ms()));
}

/// While monitor mode is on, ~/.it-ai/monitor.on says so, with the kiosk browser's pid, so a
/// restarted agent (a reboot, an update) turns it back on. Gone after any turn off.
fn flag_path() -> std::path::PathBuf {
    std::path::Path::new(&crate::persistence::home()).join(".it-ai").join("monitor.on")
}

fn write_flag(pid: Option<u32>) {
    if cfg!(test) {
        return;
    }
    let v = serde_json::json!({"pid": pid.unwrap_or(0), "since_ms": now_ms()});
    let _ = std::fs::write(flag_path(), v.to_string());
}

fn clear_flag() {
    if !cfg!(test) {
        let _ = std::fs::remove_file(flag_path());
    }
}

/// The browser pid in a flag file's text, when there is one.
pub fn flag_pid(text: &str) -> Option<u32> {
    serde_json::from_str::<serde_json::Value>(text).ok()?.get("pid")?.as_u64().filter(|p| *p > 0).map(|p| p as u32)
}

/// At agent start: monitor mode was on when the agent last ran, so turn it on again once the
/// loopback server is up and a desktop takes the window (tries for ~10 minutes: at boot the
/// agent can start before the desktop does).
pub fn restore_later() {
    let Ok(text) = std::fs::read_to_string(flag_path()) else { return };
    std::thread::spawn(move || {
        // The window the last agent opened polls a key that no longer exists: close it, or the
        // new kiosk cannot take the same browser profile.
        #[cfg(unix)]
        if let Some(pid) = flag_pid(&text) {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
            if cmd.contains("/monitor/view") || cfg!(target_os = "macos") {
                unsafe {
                    libc::kill(pid as i32, libc::SIGTERM);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        }
        #[cfg(not(unix))]
        let _ = &text;
        // The loopback server comes up within moments of start.
        for _ in 0..60 {
            if crate::http::loopback_port() != 0 {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        for attempt in 0..40 {
            if crate::http::loopback_port() != 0 {
                match set(true, "this device (monitor mode was on before the agent restarted)") {
                    Ok(m) => {
                        log(&format!("restored after an agent restart: {m}"));
                        return;
                    }
                    Err(e) if attempt % 8 == 0 => log(&format!("could not restore yet: {e}")),
                    Err(_) => {}
                }
            }
            std::thread::sleep(Duration::from_secs(15));
        }
        log("gave up restoring monitor mode after an agent restart (no desktop took the window)");
    });
}

/// Whether a person's own input explains the window going: input (key, pointer) at most a
/// few seconds before it went, or since. Unknown idle time counts as a person (the safe side:
/// the device locks, as before 3.35.3).
pub fn person_did_it(idle_ms: Option<u64>, since: Duration) -> bool {
    idle_ms.is_none_or(|i| i <= since.as_millis() as u64 + 3000)
}

/// What the watchdog does when the window went (`why`, `since` ago) and the last input was
/// `idle_ms` ago.
#[derive(Debug, PartialEq)]
pub enum Act {
    /// A system window took the focus with nobody there: the monitor stays on.
    Wait,
    /// The window closed or hung with nobody there: open it again.
    Reopen,
    /// A person did it (or it cannot be told): off, and the device locks.
    End,
}

pub fn act(why: &str, idle_ms: Option<u64>, since: Duration) -> Act {
    if person_did_it(idle_ms, since) {
        Act::End
    } else if why == AWAY {
        Act::Wait
    } else {
        Act::Reopen
    }
}

/// Whether one more reopen fits in the window of `REOPEN_SPAN` (records it when it does).
fn may_reopen(reopens: &mut Vec<Instant>) -> bool {
    reopens.retain(|t| t.elapsed() < REOPEN_SPAN);
    if reopens.len() >= REOPEN_MAX {
        return false;
    }
    reopens.push(Instant::now());
    true
}

/// What can take a watched screen away with nobody there (3.35.3), for the hub's device
/// report: `monitor_on`, `reboot_pending` (Linux /run/reboot-required; Windows Update's or
/// servicing's RebootRequired/RebootPending) and `update_popups` (desktop programs that
/// put update notices on screen: Ubuntu's update-notifier, GNOME Software). Checked at most
/// every 5 minutes; a field this system cannot tell is left out.
pub fn upkeep_json() -> serde_json::Value {
    static CACHE: Mutex<Option<(Instant, serde_json::Value)>> = Mutex::new(None);
    let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let fresh = g.as_ref().filter(|(t, _)| t.elapsed() < Duration::from_secs(300)).map(|(_, v)| v.clone());
    let mut v = fresh.unwrap_or_else(|| {
        let v = upkeep_now();
        *g = Some((Instant::now(), v.clone()));
        v
    });
    v["monitor_on"] = serde_json::Value::Bool(on());
    v
}

fn upkeep_now() -> serde_json::Value {
    #[allow(unused_mut)]
    let mut v = serde_json::json!({});
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let p = std::path::Path::new;
        v["reboot_pending"] = (p("/run/reboot-required").exists() || p("/var/run/reboot-required").exists()).into();
        let home = crate::persistence::home();
        let mut pops = Vec::new();
        for (file, name, exe) in [("update-notifier.desktop", "update-notifier", "/usr/bin/update-notifier"), ("org.gnome.Software.desktop", "GNOME Software", "/usr/bin/gnome-software")] {
            let sys = std::fs::read_to_string(format!("/etc/xdg/autostart/{file}")).ok();
            let user = std::fs::read_to_string(format!("{home}/.config/autostart/{file}")).ok();
            if autostarts(sys.as_deref(), user.as_deref()) && p(exe).exists() {
                pops.push(name);
            }
        }
        v["update_popups"] = pops.into();
    }
    #[cfg(windows)]
    {
        let key = |k: &str| {
            std::process::Command::new("reg")
                .args(["query", k])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        v["reboot_pending"] = (key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
            || key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"))
        .into();
    }
    v
}

/// Whether a desktop autostart entry runs: the system's file exists and is not hidden, and
/// the user's copy (which overrides it) does not hide it.
pub fn autostarts(system: Option<&str>, user: Option<&str>) -> bool {
    let hidden = |t: &str| t.lines().any(|l| matches!(l.replace(' ', "").to_ascii_lowercase().as_str(), "hidden=true" | "x-gnome-autostart-enabled=false"));
    match (system, user) {
        (_, Some(u)) => !hidden(u),
        (Some(s), None) => !hidden(s),
        (None, None) => false,
    }
}

/// How many times the window may be reopened in `REOPEN_SPAN` before it counts as a person.
const REOPEN_MAX: usize = 5;
const REOPEN_SPAN: Duration = Duration::from_secs(600);

/// The end of `s`, at most `OUT_MAX` bytes, cut on a char boundary.
fn tail(s: &str) -> String {
    if s.len() <= OUT_MAX {
        return s.to_string();
    }
    let mut i = s.len() - OUT_MAX;
    while !s.is_char_boundary(i) {
        i += 1;
    }
    format!("…{}", &s[i..])
}

/// Record one event, when the mode is on. `every` > 0 records an (actor, kind) at most that
/// often (screen polls, input, shell typing).
pub fn record(actor: &str, kind: &'static str, text: &str, out: &str, code: Option<i64>, every: Duration) {
    with(|s| {
        if !s.on {
            return;
        }
        let actor = if actor.trim().is_empty() { "hub".to_string() } else { actor.trim().chars().take(80).collect() };
        if !every.is_zero() {
            let k = (actor.clone(), kind);
            if s.last.get(&k).is_some_and(|t| t.elapsed() < every) {
                return;
            }
            s.last.insert(k, Instant::now());
        }
        s.seq += 1;
        let via = VIA.with(|v| v.borrow().clone());
        let e = Event { seq: s.seq, ts_ms: now_ms(), actor, via, kind, text: text.chars().take(2000).collect(), out: tail(out), code, decoded: "" };
        s.events.push_back(e);
        while s.events.len() > KEEP {
            s.events.pop_front();
        }
    });
}

/// What a request to this agent was, for the display: (kind, text, repeat window). `None` for
/// requests that are not actions (pages, the monitor itself, status polls, transfer parts).
pub fn describe(method: &str, path: &str, query: &str, body: &str) -> Option<(&'static str, String, Duration)> {
    let q = |k: &str| {
        query.split('&').find_map(|kv| kv.split_once('=').filter(|(a, _)| *a == k).map(|(_, v)| pct_decode(v))).unwrap_or_default()
    };
    let bj = || serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
    let bs = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let none = Duration::ZERO;
    let d = match (method, path) {
        // /exec and /jobs/start are recorded with their result by the caller.
        ("POST", "/exec") | ("POST", "/jobs/start") => return None,
        ("GET", "/frame" | "/screen" | "/stream") => ("screen", "is viewing the screen".into(), Duration::from_secs(60)),
        ("GET", "/camera" | "/camstream") => ("screen", "took a camera picture".into(), Duration::from_secs(60)),
        ("POST", "/input") => ("input", "is using the mouse / keyboard".into(), Duration::from_secs(15)),
        ("POST", "/sas") => ("input", "pressed Ctrl+Alt+Del".into(), none),
        ("GET", "/download") => ("file", format!("read file {}", q("path")), none),
        ("GET", "/list") => ("file", format!("listed folder {}", q("path")), Duration::from_secs(5)),
        ("GET", "/stat") => ("file", format!("looked up {}", q("path")), Duration::from_secs(5)),
        ("GET", "/hash") => ("file", format!("hashed {}", q("path")), none),
        ("POST", "/upload") => ("file", format!("wrote a file{}", opt(&q("dir"), " into ")), none),
        ("POST", "/fetch-file") => ("file", "is downloading a file from the web".into(), none),
        ("POST", "/xfer-start") => {
            let v = bj();
            ("file", format!("is sending a file{}", opt(&bs(&v, "dest"), " to ")), none)
        }
        ("POST", "/jobs/stop") => ("job", "stopped a background job".into(), none),
        ("POST", "/socks/open") => ("shell", "opened a network proxy through this device (itai socks)".into(), none),
        ("POST", "/shell/open") => ("shell", "opened an interactive shell".into(), none),
        ("POST", "/shell/input") => ("shell", "is typing in the interactive shell".into(), Duration::from_secs(20)),
        ("POST", "/shell/close") => ("shell", "closed the interactive shell".into(), none),
        ("POST", "/update") => ("agent", "is updating this agent".into(), none),
        ("POST", "/restart") => ("agent", "is restarting this agent".into(), none),
        ("POST", "/dissolve") => ("agent", "is removing this agent".into(), none),
        ("POST", "/move") => ("agent", format!("is moving this agent to {}", bs(&bj(), "hub")), none),
        ("POST", "/elevate") => ("agent", "is making this agent the root service".into(), none),
        ("POST", "/persist") => ("agent", "turned on autostart".into(), none),
        ("GET", "/wol") => ("other", format!("sent Wake-on-LAN to {}", q("mac")), none),
        ("POST", "/schedule/add") => ("job", "scheduled a task".into(), none),
        ("POST", "/schedule/del") => ("job", "removed a scheduled task".into(), none),
        (_, p) if p.starts_with("/vpn/") => ("other", format!("VPN: {}", &p[5..]), none),
        _ => return None,
    };
    Some(d)
}

fn opt(v: &str, pre: &str) -> String {
    if v.is_empty() {
        String::new()
    } else {
        format!("{pre}{v}")
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                Ok(v) => {
                    out.push(v);
                    i += 2;
                }
                Err(_) => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A finished command (`/exec` or `/jobs/start`), from its request and JSON response.
pub fn record_run(actor: &str, kind: &'static str, req_body: &str, resp_body: &[u8]) {
    if !on() {
        return;
    }
    let req: serde_json::Value = serde_json::from_str(req_body).unwrap_or_default();
    let cmd = req.get("cmd").or_else(|| req.get("command")).and_then(|c| c.as_str()).unwrap_or("").trim().to_string();
    let v: serde_json::Value = serde_json::from_slice(resp_body).unwrap_or_default();
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let mut out = s("stdout");
    let err = s("stderr");
    if !err.is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&err);
    }
    if out.is_empty() {
        out = s("error");
    }
    if v.get("detached").and_then(|x| x.as_bool()) == Some(true) {
        out = format!("started in the background (pid {})", v.get("pid").map(|p| p.to_string()).unwrap_or_default());
    }
    if kind == "job" && !s("id").is_empty() {
        out = format!("background job {} started; its output goes to the job log", s("id"));
    }
    let code = v.get("code").and_then(|c| c.as_i64()).or_else(|| (v.get("ok").and_then(|x| x.as_bool()) == Some(false)).then_some(-1));
    match decode_command(&cmd) {
        Some((shown, how)) => {
            let n = with(|s| s.seq);
            record(actor, kind, &shown, &out, code, Duration::ZERO);
            with(|s| {
                if let Some(e) = s.events.back_mut().filter(|e| e.seq > n) {
                    e.decoded = how;
                }
            });
        }
        None => record(actor, kind, &cmd, &out, code, Duration::ZERO),
    }
}

/// A command sent base64-encoded, decoded so the person watching sees what runs: PowerShell's
/// `-EncodedCommand` (UTF-16LE; any of its accepted spellings: -e, -ec, -enc, …), or a base64
/// payload the command decodes itself (`echo … | base64 -d | sh`, `[Convert]::FromBase64String`).
/// None when there is nothing to decode, or it does not decode to text. Display only: what runs
/// is the command as sent.
pub fn decode_command(cmd: &str) -> Option<(String, &'static str)> {
    use base64::Engine;
    let b64 = |t: &str| base64::engine::general_purpose::STANDARD.decode(t.trim_matches(|c| c == '"' || c == '\'')).ok();
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let ps = words.iter().position(|w| {
        let l = w.to_ascii_lowercase();
        let l = l.trim_matches(|c| c == '"' || c == '\'' || c == '&');
        l.ends_with("powershell") || l.ends_with("powershell.exe") || l.ends_with("pwsh") || l.ends_with("pwsh.exe")
    });
    if let Some(i) = ps {
        for (j, w) in words.iter().enumerate().skip(i + 1) {
            let flag = w.to_ascii_lowercase();
            let Some(name) = flag.strip_prefix('-').or_else(|| flag.strip_prefix('/')) else { continue };
            // PowerShell takes any prefix of -EncodedCommand that is not another parameter's
            // (-en is -Environment's), and -ec as an alias.
            if name != "ec" && (name.is_empty() || !"encodedcommand".starts_with(name) || name == "en") {
                continue;
            }
            let Some(bytes) = words.get(j + 1).and_then(|t| b64(t)) else { continue };
            if let Some(text) = utf16le(&bytes).filter(|t| readable(t)) {
                return Some((text, "PowerShell -EncodedCommand"));
            }
        }
    }
    let lower = cmd.to_ascii_lowercase();
    if !lower.contains("base64") {
        return None;
    }
    // UTF-16 only when the command says so ([Text.Encoding]::Unicode): random bytes too often
    // read as UTF-16 text.
    let unicode = lower.contains("unicode");
    // The longest run of base64 characters that decodes to readable text.
    let mut best: Option<String> = None;
    for run in cmd.split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')) {
        if run.len() < 16 || run.chars().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let Some(bytes) = b64(run) else { continue };
        let text = if unicode { utf16le(&bytes) } else { String::from_utf8(bytes).ok() };
        if let Some(t) = text.filter(|t| readable(t)) {
            if best.as_ref().is_none_or(|b| t.len() > b.len()) {
                best = Some(t);
            }
        }
    }
    best.map(|t| (t, "base64"))
}

fn utf16le(b: &[u8]) -> Option<String> {
    if b.is_empty() || !b.len().is_multiple_of(2) {
        return None;
    }
    let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16(&u).ok()
}

/// Text a person can read: no NULs, and almost all printable.
fn readable(t: &str) -> bool {
    let t = t.trim();
    if t.is_empty() || t.contains('\0') {
        return false;
    }
    let n = t.chars().count();
    let ok = t.chars().filter(|c| !c.is_control() || c.is_whitespace()).count();
    ok * 100 >= n * 97
}

/// An agent's note to whoever is watching. `Err` says why it was not shown.
pub fn note(actor: &str, text: &str) -> Result<(), &'static str> {
    let t = text.trim();
    if t.is_empty() {
        return Err("empty note");
    }
    match with(|s| (s.on, s.closed_by_person)) {
        (true, _) => {}
        (false, true) => return Err("the person at this device closed the monitor"),
        (false, false) => return Err("monitor mode is off on this device"),
    }
    record(actor, "note", t, "", None, Duration::ZERO);
    Ok(())
}

/// The Close button (or Esc) on the monitor page: the person at the device turns it off.
pub fn close_by_person(key: &str) -> bool {
    let ok = with(|s| s.on && !s.key.is_empty() && ct_eq(key, &s.key));
    if ok {
        with(|s| s.closed_by_person = true);
        let _ = set(false, "the person at this device");
    }
    ok
}

/// How long the window may be out of front before the device locks (a blur that comes
/// straight back, such as a notification taking focus for a moment, does not lock).
const AWAY_GRACE: Duration = Duration::from_millis(1500);
/// How long the page may go without polling (it polls every second) before the device locks:
/// the browser closed, was killed, or hung.
const SILENT_GRACE: Duration = Duration::from_secs(8);

/// The page says whether it is in front (focused and visible), on each poll and at once on a
/// blur (`/monitor/away`). Ignored without the key.
pub fn front(key: &str, front: bool, wake_lock: Option<bool>) -> bool {
    with(|s| {
        if !s.on || s.key.is_empty() || !ct_eq(key, &s.key) {
            return false;
        }
        if front {
            s.armed = true;
            s.away = None;
            s.away_excused = false;
        } else if s.armed && s.away.is_none() {
            s.away = Some(Instant::now());
        }
        if let Some(w) = wake_lock {
            s.wake_lock = w;
        }
        true
    })
}

const WINDOW_CLOSED: &str = "the monitor window was closed";
const AWAY: &str = "someone switched away from the monitor";
/// With the browser process gone, how long without a poll from the page counts as closed.
const CLOSED_GRACE: Duration = Duration::from_millis(2500);
/// A page that polled this recently is up, whatever became of the process that opened it.
const PAGE_UP: Duration = Duration::from_secs(10);

/// Why the watchdog should lock now, if it should.
fn lock_reason(s: &mut State) -> Option<&'static str> {
    if !s.on || !s.armed {
        return None;
    }
    // The browser we started has exited AND the page has stopped polling (it polls every
    // second). A launcher that hands the window to another process and exits (Ubuntu's snap
    // Firefox, a browser already running) leaves the page polling: that is not a close.
    if s.child.as_mut().is_some_and(|c| !matches!(c.try_wait(), Ok(None))) && s.seen.is_none_or(|t| t.elapsed() >= CLOSED_GRACE) {
        return Some(WINDOW_CLOSED);
    }
    if s.away.is_some_and(|t| t.elapsed() >= AWAY_GRACE) {
        return Some(AWAY);
    }
    if s.seen.is_some_and(|t| t.elapsed() >= SILENT_GRACE) {
        return Some("the monitor window stopped responding");
    }
    None
}

/// While the mode is on: hold the display on while the window is in front, keep dialogs above
/// it, and lock the device when someone leaves it for anything but a prompt.
fn watchdog(gen: u64) {
    let mut hold = crate::screenguard::Hold::new();
    let mut prompts = crate::screenguard::Prompts::new();
    loop {
        let (live, want, reason) = with(|s| {
            let live = s.on && s.gen == gen;
            let reason = if live { lock_reason(s) } else { None };
            if s.away.is_none() {
                s.prompt = None;
            }
            (live, live && s.armed && s.away.is_none(), reason)
        });
        if !live {
            return;
        }
        // Leaving the window for an elevation prompt or a dialog is not leaving the device:
        // it waits for the person to answer it, and the grace starts again after.
        if reason.is_some_and(|w| w != WINDOW_CLOSED) {
            if let Some(p) = crate::screenguard::prompt_in_front() {
                with(|s| {
                    s.away = s.away.map(|_| Instant::now());
                    s.seen = s.seen.map(|_| Instant::now());
                    if s.prompt.as_deref() != Some(p.as_str()) {
                        s.prompt = Some(p.clone());
                    }
                });
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
        }
        if let Some(why) = reason {
            // What went, and when: the page's last poll for a closed or hung window, the
            // moment it left the front for a switch.
            let (since, code) = with(|s| {
                let at = if why == AWAY { s.away } else { s.seen };
                let code = s.child.as_mut().and_then(|c| c.try_wait().ok().flatten()).map(|st| st.code().map_or("a signal".to_string(), |c| format!("code {c}")));
                (at.map(|t| t.elapsed()).unwrap_or_default(), code)
            });
            let idle = crate::screenguard::idle_ms();
            let what = match &code {
                Some(c) => format!("{why}; the browser exited with {c}"),
                None => why.to_string(),
            };
            let a = act(why, idle, since);
            if a != Act::End {
                if a == Act::Wait {
                    // A system window (an update notice, a portal dialog) took the focus and
                    // nobody touched the device: wait for the monitor to come back to the front.
                    // Input from here on counts as a person.
                    let first = with(|s| {
                        s.away = Some(Instant::now());
                        !std::mem::replace(&mut s.away_excused, true)
                    });
                    if first {
                        let t = "another window took the focus with nobody at the device; the monitor stays on";
                        log(&format!("{t} (idle {} s)", idle.unwrap_or(0) / 1000));
                        record("this device", "other", t, "", None, Duration::ZERO);
                    }
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                if let Some(how) = reopen(gen) {
                    let t = format!("the monitor window closed with nobody at the device ({what}); reopened it ({how})");
                    log(&t);
                    record("this device", "other", &t, "", None, Duration::ZERO);
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
            }
            log(&format!("ending monitor mode: {what} (last input {})", idle.map_or("unknown".to_string(), |i| format!("{} s ago", i / 1000))));
            with(|s| s.closed_by_person = true);
            hold.set(false);
            let _ = set(false, &format!("the person at this device ({why})"));
            return;
        }
        for t in prompts.tick() {
            record("this device", "other", &format!("a dialog opened: {t} (shown above the monitor)"), "", None, Duration::ZERO);
        }
        hold.set(want);
        hold.tick();
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Open the window again on the same page (same key), when it has not been reopened
/// `REOPEN_MAX` times in `REOPEN_SPAN`. Some(how) once it is open again.
fn reopen(gen: u64) -> Option<&'static str> {
    let (url, old) = with(|s| {
        if !s.on || s.gen != gen || s.url.is_empty() || !may_reopen(&mut s.reopens) {
            return (None, None);
        }
        (Some(s.url.clone()), s.child.take())
    });
    let url = url?;
    if let Some(mut c) = old {
        let _ = c.kill();
        let _ = c.wait();
    }
    let (child, how) = if cfg!(test) { (None, "test") } else { open_window(&url).ok()? };
    let pid = child.as_ref().map(|c| c.id());
    with(|s| {
        s.child = child;
        // Armed again only once the new window has been in front.
        s.armed = false;
        s.away = None;
        s.away_excused = false;
        s.seen = None;
    });
    write_flag(pid);
    Some(how)
}

/// Lock the device and say so on the record.
fn lock_now(actor: &str) {
    let (text, code) = match crate::screenguard::lock() {
        Ok(how) => (format!("locked the device ({how})"), None),
        Err(e) => (format!("could not lock the device: {e}"), Some(-1)),
    };
    log(&text);
    with(|s| {
        s.seq += 1;
        let e = Event { seq: s.seq, ts_ms: now_ms(), actor: actor.into(), via: String::new(), kind: "agent", text, out: String::new(), code, decoded: "" };
        s.events.push_back(e);
    });
}

/// The page's poll: events after `after`, whether the mode is still on, and the load.
pub fn events_json(key: &str, after: u64) -> Option<serde_json::Value> {
    with(|s| {
        if s.key.is_empty() || !ct_eq(key, &s.key) {
            return None;
        }
        s.seen = Some(Instant::now());
        let ev: Vec<serde_json::Value> = s
            .events
            .iter()
            .filter(|e| e.seq > after)
            .map(|e| serde_json::json!({"seq": e.seq, "ts": e.ts_ms, "actor": e.actor, "via": e.via, "kind": e.kind, "text": e.text, "out": e.out, "code": e.code, "decoded": e.decoded}))
            .collect();
        let hub = HUB.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let contact = HUB_CONTACT_MS.load(std::sync::atomic::Ordering::Relaxed);
        Some(serde_json::json!({
            "on": s.on, "closed_by_person": s.closed_by_person, "events": ev, "load": s.load, "device": crate::hostname(),
            "hub": hub, "hub_contact_ms": contact, "update": UPDATE.lock().unwrap_or_else(|e| e.into_inner()).clone().0, "updating": UPDATE.lock().unwrap_or_else(|e| e.into_inner()).1, "version": env!("CARGO_PKG_VERSION"), "now_ms": now_ms(), "approvals": APPROVALS.lock().unwrap_or_else(|e| e.into_inner()).0.clone(), "approvals_off": APPROVALS.lock().unwrap_or_else(|e| e.into_inner()).1.clone(), "armed": s.armed, "wake_lock": s.wake_lock, "prompt": s.prompt,
            "locks": s.armed && LOCK_ON_EXIT.load(std::sync::atomic::Ordering::Relaxed) && crate::screenguard::can_lock(),
        }))
    })
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Turn the mode on or off. On: a new key, the load sampler, and the window. Returns a line
/// for the hub.
pub fn set(enable: bool, actor: &str) -> Result<String, String> {
    if !enable {
        let (child, lock) = with(|s| {
            let was = s.on;
            let lock = was && s.armed;
            s.armed = false;
            s.away = None;
            if was {
                s.seq += 1;
                let via = VIA.with(|v| v.borrow().clone());
                let e = Event { seq: s.seq, ts_ms: now_ms(), actor: actor.into(), via, kind: "agent", text: "turned monitor mode off".into(), out: String::new(), code: None, decoded: "" };
                s.events.push_back(e);
            }
            s.on = false;
            (s.child.take(), lock)
        });
        clear_flag();
        log(&format!("off: {actor}"));
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
        if lock && LOCK_ON_EXIT.load(std::sync::atomic::Ordering::Relaxed) {
            lock_now(actor);
            return Ok("monitor mode off; the device is locked".into());
        }
        return Ok("monitor mode off".into());
    }
    #[cfg(windows)]
    if crate::winsession::is_session0() {
        return Err("monitor mode needs the agent in the signed-in user's session (installed with --persist), not as the boot service".into());
    }
    let port = crate::http::loopback_port();
    if port == 0 {
        return Err("agent loopback server not ready".into());
    }
    // Already on: the browser we started still runs, or the page is still polling (the
    // browser handed the window to another process and its launcher exited).
    let already = with(|s| s.on && (s.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None))) || s.seen.is_some_and(|t| t.elapsed() < PAGE_UP)));
    if already {
        record(actor, "agent", "is also watching (monitor mode was already on)", "", None, Duration::ZERO);
        let (seen, armed) = with(|s| (s.seen.map(|t| t.elapsed()), s.armed));
        let front = if armed { "; it has been in front, so leaving it locks the device" } else { "; nobody has brought it to the front yet, so the screen may still lock on its own" };
        return Ok(format!("monitor mode already on; {}{front}", window_status(seen)));
    }
    let key = it_ai_crypto::random_bytes::<16>().map_err(|e| e.to_string())?.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let url = format!("http://127.0.0.1:{port}/monitor/view?k={key}");
    let (start_sampler, gen) = with(|s| {
        let was = s.on;
        s.on = true;
        s.closed_by_person = false;
        s.key = key.clone();
        s.seen = None;
        s.armed = false;
        s.away = None;
        s.wake_lock = false;
        s.url = url.clone();
        s.reopens.clear();
        s.away_excused = false;
        s.gen += 1;
        (!was, s.gen)
    });
    if start_sampler {
        std::thread::spawn(sample_load);
    }
    std::thread::spawn(move || watchdog(gen));
    std::thread::spawn(move || update_check(gen));
    std::thread::spawn(move || approvals_poll(gen));
    record(actor, "agent", "turned monitor mode on", "", None, Duration::ZERO);
    match open_window(&url) {
        Ok((child, how)) => {
            write_flag(child.as_ref().map(|c| c.id()));
            log(&format!("on ({how}): {actor}"));
            with(|s| s.child = child);
            let lock = if crate::screenguard::can_lock() {
                "while its window is in front the screen stays on and does not lock; leaving it (Esc, Close, switching away) locks the device"
            } else {
                "this desktop has no lock command the agent can use (loginctl, GNOME/freedesktop screen saver), so leaving the window will not lock it"
            };
            Ok(format!("monitor mode on ({how}); {lock}"))
        }
        Err(e) => {
            with(|s| s.on = false);
            Err(e)
        }
    }
}

/// What the agent knows of the window, for an agent that asks again: the page polls
/// every second or so, so a recent poll means it is up; none means the browser is
/// blocked (a dialog in front of it) or not drawing. The browser's own output is in
/// ~/.it-ai/monitor-browser.log.
pub fn window_status(seen: Option<Duration>) -> String {
    match seen {
        Some(d) if d < Duration::from_secs(10) => "the window is showing it".into(),
        Some(d) => format!("the window stopped refreshing {}s ago (closed, or the browser hung)", d.as_secs()),
        None => "the window has not loaded the page (a dialog may be in front of the browser, or it is not drawing; see ~/.it-ai/monitor-browser.log)".into(),
    }
}

/// CPU (overall and per core), RAM and network (overall and per card) every 2 s while the
/// mode is on.
fn sample_load() {
    use sysinfo::{Components, Disks, Networks, System};
    let mut sys = System::new();
    let mut nets = Networks::new_with_refreshed_list();
    let mut disks = Disks::new_with_refreshed_list();
    let mut comps = Components::new_with_refreshed_list();
    let mut prev: Option<(u64, u64, Instant)> = None;
    let mut last_list = Instant::now();
    while on() {
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        // A card plugged in or a VPN brought up shows within ~30 s.
        let relist = last_list.elapsed() >= Duration::from_secs(30);
        if relist {
            last_list = Instant::now();
        }
        nets.refresh(relist);
        disks.refresh(relist);
        comps.refresh(relist);
        let (rx, tx) = nets.iter().fold((0u64, 0u64), |(r, t), (_, d)| (r + d.total_received(), t + d.total_transmitted()));
        let now = Instant::now();
        let secs = prev.map(|(_, _, at)| now.duration_since(at).as_secs_f64().max(0.1));
        let (rxs, txs) = match prev {
            Some((r0, t0, _)) => {
                let secs = secs.unwrap_or(1.0);
                ((rx.saturating_sub(r0) as f64 / secs) as u64, (tx.saturating_sub(t0) as f64 / secs) as u64)
            }
            None => (0, 0),
        };
        prev = Some((rx, tx, now));
        let cores: Vec<f32> = sys.cpus().iter().map(|c| c.cpu_usage().round()).collect();
        let mut nics: Vec<Nic> = nets
            .iter()
            .filter(|(name, _)| !is_loopback(name))
            .map(|(name, d)| {
                let rate = |n: u64| secs.map(|s| (n as f64 / s) as u64).unwrap_or(0);
                let ips: Vec<String> = d.ip_networks().iter().map(|n| format!("{}/{}", n.addr, n.prefix)).collect();
                Nic {
                    name: name.clone(),
                    state: nic_state(name, !ips.is_empty()),
                    speed_mbps: nic_speed(name),
                    mac: d.mac_address().to_string(),
                    mtu: d.mtu(),
                    ips,
                    rx_bps: rate(d.received()),
                    tx_bps: rate(d.transmitted()),
                    rx_total: d.total_received(),
                    tx_total: d.total_transmitted(),
                }
            })
            .collect();
        sort_nics(&mut nics);
        let load = serde_json::json!({
            "cpu": sys.global_cpu_usage().round(),
            "cores": cores,
            "mem_used": sys.used_memory(),
            "mem_total": sys.total_memory(),
            "rx_bps": rxs,
            "tx_bps": txs,
            "nics": nics.iter().map(Nic::json).collect::<Vec<_>>(),
            "disks": hw::drives(&disks, secs).iter().map(hw::Drive::json).collect::<Vec<_>>(),
            "temps": hw::temps(&comps).iter().map(hw::Temp::json).collect::<Vec<_>>(),
        });
        with(|s| s.load = load);
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// One network card on the monitor's side panel.
#[derive(Debug, Clone, PartialEq)]
struct Nic {
    name: String,
    /// up | down | dormant | no address | … (Linux: the kernel's operstate)
    state: String,
    speed_mbps: Option<u64>,
    mac: String,
    mtu: u64,
    ips: Vec<String>,
    rx_bps: u64,
    tx_bps: u64,
    rx_total: u64,
    tx_total: u64,
}

impl Nic {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name, "state": self.state, "speed_mbps": self.speed_mbps, "mac": self.mac, "mtu": self.mtu,
            "ips": self.ips, "rx_bps": self.rx_bps, "tx_bps": self.tx_bps, "rx_total": self.rx_total, "tx_total": self.tx_total,
        })
    }
}

fn is_loopback(name: &str) -> bool {
    name == "lo" || name == "lo0" || name.to_ascii_lowercase().contains("loopback")
}

/// Cards that are up first (busiest first), then the rest by name.
fn sort_nics(nics: &mut [Nic]) {
    nics.sort_by(|a, b| {
        let up = |n: &Nic| n.state != "up";
        up(a).cmp(&up(b)).then((b.rx_bps + b.tx_bps).cmp(&(a.rx_bps + a.tx_bps))).then(a.name.cmp(&b.name))
    });
}

/// The card's link state: the kernel's on Linux; elsewhere, whether it has an address.
fn nic_state(name: &str, has_ip: bool) -> String {
    #[cfg(target_os = "linux")]
    if let Ok(s) = std::fs::read_to_string(format!("/sys/class/net/{name}/operstate")) {
        let s = s.trim();
        // "unknown" is what many virtual and tunnel interfaces report while working.
        if s != "unknown" {
            return s.to_string();
        }
    }
    let _ = name;
    if has_ip { "up" } else { "no address" }.to_string()
}

/// Link speed in Mb/s (Linux only; none for a link that is down or virtual).
fn nic_speed(name: &str) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let v: i64 = std::fs::read_to_string(format!("/sys/class/net/{name}/speed")).ok()?.trim().parse().ok()?;
        (v > 0).then_some(v as u64)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
        None
    }
}

/// Kiosk browsers to try, by platform: (program, args before the URL, whether the URL needs
/// `--app=`).
fn kiosk_candidates() -> Vec<(String, Vec<String>)> {
    let profile = std::path::Path::new(&crate::persistence::home()).join(".it-ai").join("monitor-profile");
    let prof = format!("--user-data-dir={}", profile.display());
    // --password-store=basic: the monitor profile is new, and on Linux a Chromium browser
    // starting a new profile asks GNOME/KDE to unlock the login keyring; that prompt then
    // sits in front of the kiosk window (seen on Ubuntu 24.04). The page stores no passwords.
    // --disable-gpu (Linux): on Ubuntu 24.04 Wayland the kiosk Chrome opened as a blank
    // white window with its GPU process up; the monitor is a text page, so software
    // drawing costs nothing and avoids the driver path.
    let chromium = |exe: String| {
        let mut a = vec!["--kiosk".to_string(), "--no-first-run".into(), "--no-default-browser-check".into(), "--password-store=basic".into()];
        if cfg!(all(unix, not(target_os = "macos"))) {
            a.push("--disable-gpu".into());
        }
        a.extend([prof.clone(), "--app=".into()]);
        (exe, a)
    };
    let mut v = Vec::new();
    // A chosen browser first (any Chromium-family program, or anything that takes `--app=URL`).
    if let Some(exe) = std::env::var("IT_AI_MONITOR_BROWSER").ok().filter(|s| !s.trim().is_empty()) {
        v.push(chromium(exe));
    }
    #[cfg(windows)]
    {
        for base in [std::env::var("ProgramFiles(x86)").unwrap_or_default(), std::env::var("ProgramFiles").unwrap_or_default()] {
            if !base.is_empty() {
                let edge = format!("{base}\\Microsoft\\Edge\\Application\\msedge.exe");
                v.push((edge, vec!["--kiosk".into(), "--edge-kiosk-type=fullscreen".into(), "--no-first-run".into(), prof.clone(), String::new()]));
                v.push(chromium(format!("{base}\\Google\\Chrome\\Application\\chrome.exe")));
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for app in ["Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser"] {
            v.push(chromium(format!("/Applications/{app}.app/Contents/MacOS/{app}")));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Firefox first: it is what Ubuntu, Debian, Fedora and most desktops ship, so the
        // monitor never needs a browser installed. A Chromium browser only when no Firefox.
        let home = crate::persistence::home();
        let ff = firefox_profile(&home, std::path::Path::new("/snap/firefox").is_dir());
        for dir in ["/usr/bin", "/usr/local/bin", "/snap/bin"] {
            v.push((format!("{dir}/firefox"), vec!["--kiosk".into(), "--no-remote".into(), "--profile".into(), ff.clone(), String::new()]));
        }
        for dir in ["/usr/bin", "/usr/local/bin", "/snap/bin"] {
            for exe in ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge", "brave-browser"] {
                v.push(chromium(format!("{dir}/{exe}")));
            }
        }
    }
    v
}

/// Where the kiosk Firefox keeps its profile. Ubuntu ships Firefox as a snap (even
/// /usr/bin/firefox only starts the snap), and snap confinement denies hidden folders
/// in home such as ~/.it-ai: Firefox then cannot load the profile and no window opens.
/// The snap may write ~/snap/firefox/common, so the profile goes there.
pub fn firefox_profile(home: &str, snap: bool) -> String {
    let h = std::path::Path::new(home);
    let p = if snap { h.join("snap").join("firefox").join("common").join("it-ai-monitor") } else { h.join(".it-ai").join("monitor-firefox") };
    p.display().to_string()
}

/// The kiosk Firefox profile's settings: open straight to the monitor page, with no
/// welcome or privacy-notice tab, default-browser question or crash-restore prompt.
pub const FIREFOX_PREFS: &str = r#"user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("startup.homepage_welcome_url", "");
user_pref("startup.homepage_welcome_url.additional", "");
user_pref("browser.aboutwelcome.enabled", false);
user_pref("trailhead.firstrun.didSeeAboutWelcome", true);
user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("browser.tabs.warnOnClose", false);
"#;

/// The argv for one candidate: the last arg is the URL's prefix (`--app=` or empty).
pub fn kiosk_args(base: &[String], url: &str) -> Vec<String> {
    let mut a = base.to_vec();
    let last = a.pop().unwrap_or_default();
    a.push(format!("{last}{url}"));
    a
}

/// True when `c` ended with a failure within ~3 s of starting. A launcher that hands
/// off to a running browser and exits 0 is not a failure.
fn exited_early(c: &mut std::process::Child) -> bool {
    for _ in 0..30 {
        match c.try_wait() {
            Ok(Some(st)) => return !st.success(),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => return false,
        }
    }
    false
}

fn open_window(url: &str) -> Result<(Option<std::process::Child>, &'static str), String> {
    for (exe, base) in kiosk_candidates() {
        if !std::path::Path::new(&exe).is_file() {
            continue;
        }
        if exe.ends_with("firefox") {
            if let Some(dir) = base.get(3) {
                let _ = std::fs::create_dir_all(dir);
                let _ = std::fs::write(std::path::Path::new(dir).join("user.js"), FIREFOX_PREFS);
            }
        }
        // The browser's own output, for when the window does not show (one launch per file).
        let log = std::fs::File::create(std::path::Path::new(&crate::persistence::home()).join(".it-ai").join("monitor-browser.log"))
            .map(std::process::Stdio::from)
            .unwrap_or_else(|_| std::process::Stdio::null());
        if let Ok(mut c) = std::process::Command::new(&exe).args(kiosk_args(&base, url)).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(log).spawn() {
            // A browser that cannot open (no display, a profile it may not use) exits
            // within moments: try the next one instead of reporting a window nobody sees.
            if exited_early(&mut c) {
                continue;
            }
            return Ok((Some(c), "full screen"));
        }
    }
    // No kiosk-capable browser: the default one, in a normal window.
    #[cfg(windows)]
    let r = std::process::Command::new("cmd").args(["/c", "start", "", url]).status();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).status();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).status();
    match r {
        Ok(s) if s.success() => Ok((None, "default browser, not full screen: no Edge/Chrome/Chromium/Brave/Firefox found")),
        _ => Err("no browser could be opened on this device's screen (is anyone signed in to a desktop?)".into()),
    }
}

pub const PAGE: &str = r##"<!doctype html><html><head><meta charset="utf-8"><title>IT-AI monitor</title>
<style>
*{box-sizing:border-box}html,body{margin:0;height:100%;background:#0b0e14;color:#d7dce6;font:14px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
#top{display:flex;align-items:center;gap:16px;padding:10px 16px;border-bottom:1px solid #1f2533;background:#0f131c}
#top b{font:600 15px system-ui,sans-serif;color:#fff;white-space:nowrap}#dev{color:#8a93a6}#agents{display:flex;gap:8px;flex-wrap:wrap;margin-left:auto}
.ag{padding:2px 9px;border-radius:10px;font:12px system-ui,sans-serif;color:#0b0e14}
#main{display:flex;height:calc(100% - 46px)}#log{flex:4;overflow:auto;padding:12px 16px}#side{flex:1.3;min-width:280px;max-width:460px;border-left:1px solid #1f2533;padding:14px;font:13px system-ui,sans-serif;overflow-y:auto}
.ev{margin:0 0 12px}.hd{display:flex;gap:8px;align-items:baseline}.t{color:#5fd0e0}.who{font-weight:600}
.cmd{white-space:pre-wrap;word-break:break-all;margin:2px 0 0 18px;color:#fff}.cmd:before{content:"$ ";color:#8a93a6}
.out{white-space:pre-wrap;word-break:break-all;margin:2px 0 0 18px;color:#aab2c0;max-height:18em;overflow:auto}
.ex{margin:2px 0 0 18px;color:#5c6577}.bad{color:#ff7b72}.act{color:#cdd3de}.note{margin:2px 0 0 18px;padding:6px 10px;border-left:3px solid;background:#141a26;color:#fff;font:15px system-ui,sans-serif;white-space:pre-wrap}
.k{font:600 11px system-ui;color:#8a93a6;letter-spacing:.06em;margin:16px 0 4px}.k:first-child{margin-top:0}.big{font:600 26px system-ui;color:#fff}
.bar{height:8px;background:#1f2533;border-radius:4px;overflow:hidden;margin-top:4px}.bar i{display:block;height:100%;background:#5fd0e0}
#live{display:inline-flex;align-items:center;gap:7px;font:600 12.5px system-ui,sans-serif;padding:4px 11px;border-radius:14px;white-space:nowrap}
#live i{width:9px;height:9px;border-radius:50%;background:currentColor;flex:none}
#live.ok{color:#6fcf97;background:rgba(79,176,106,.14);border:1px solid rgba(79,176,106,.4)}#live.ok i{animation:lvp 1.6s ease-in-out infinite}
#live.wait{color:#f2c94c;background:rgba(242,201,76,.12);border:1px solid rgba(242,201,76,.4)}
#live.bad{color:#ff7b72;background:rgba(255,123,114,.12);border:1px solid rgba(255,123,114,.45)}
@keyframes lvp{0%,100%{box-shadow:0 0 0 0 rgba(111,207,151,.6)}50%{box-shadow:0 0 0 5px rgba(111,207,151,0)}}
#clk{font:600 15px ui-monospace,SFMono-Regular,Menlo,monospace;color:#e6e9f2;letter-spacing:.02em;font-variant-numeric:tabular-nums}
#hub{font:12px system-ui,sans-serif;color:#8a93a6;white-space:nowrap}#hub .ok{color:#6fcf97}#hub .stale{color:#ff7b72}
#close{margin-left:12px;background:#1f2533;color:#fff;border:1px solid #2b3346;border-radius:6px;padding:6px 12px;font:13px system-ui,sans-serif;cursor:pointer}#close:hover{background:#2b3346}
.via{font:11px system-ui,sans-serif;color:#8a93a6;border:1px solid #2b3346;border-radius:8px;padding:0 6px}
#off{display:none;position:fixed;inset:0;background:#0b0e14ee;color:#fff;font:600 28px system-ui;align-items:center;justify-content:center;text-align:center}
#empty{color:#5c6577;font:15px system-ui;margin-top:30px}
.cores{display:grid;grid-template-columns:repeat(2,1fr);gap:3px 12px;margin-top:10px}.core{display:flex;align-items:center;gap:6px;font:11px ui-monospace,monospace;color:#5c6577}
.core .bar{flex:1;margin:0;height:6px}.core .ci{width:18px;text-align:right}
#side{scrollbar-width:thin;scrollbar-color:#3a4358 #0f131c}#side::-webkit-scrollbar{width:9px}#side::-webkit-scrollbar-track{background:#0f131c}#side::-webkit-scrollbar-thumb{background:#3a4358;border-radius:5px}.core b{width:32px;text-align:right;color:#d7dce6;font-weight:500}.bar i.hi{background:#ff7b72}.bar i.mid{background:#f2c94c}
.nic{border:1px solid #1f2533;border-radius:6px;padding:7px 9px;margin-top:8px}.nic .nm{display:flex;align-items:center;gap:6px;font-weight:600;color:#fff;word-break:break-all}
.st{font:11px system-ui;padding:0 7px;border-radius:8px;font-weight:500;white-space:nowrap}.st.up{background:#163a26;color:#6fcf97}.st.dn{background:#2a1c1c;color:#ff7b72}
.temps{display:grid;grid-template-columns:1fr;gap:2px}.tp{display:flex;justify-content:space-between;gap:10px;font-size:12px;color:#8a93a6}.tp b{color:#d7dce6;font-weight:500}.tp b.warm{color:#f2c94c}.tp b.hot{color:#ff7b72}
.nic .bar{margin-top:5px}.nic .d{color:#8a93a6;font-size:12px;word-break:break-all;margin-top:2px}.nic .r{display:flex;gap:14px;margin-top:3px;color:#d7dce6;font-size:12px}#lk{font:12px system-ui,sans-serif;color:#f2c94c}
#upd button{background:#2f6fed;color:#fff;border:0;border-radius:6px;padding:6px 12px;font:600 13px system-ui,sans-serif;cursor:pointer}#upd button:disabled{opacity:.6;cursor:default}.updmsg{color:#f5b942;font:13px system-ui,sans-serif}
#appr{position:fixed;top:58px;left:16px;width:min(720px,calc(100% - 32px));z-index:5;display:flex;flex-direction:column;gap:10px}
.ap{background:#141a26;border:2px solid #f2c94c;border-radius:10px;padding:14px 16px;box-shadow:0 8px 30px #000a;font:14px system-ui,sans-serif;color:#d7dce6}
.ap h3{margin:0 0 8px;font:700 16px system-ui;color:#f2c94c;display:flex;align-items:center;gap:8px}.ap h3 .tr{font:600 11px system-ui;background:#3a2f12;color:#f2c94c;border-radius:8px;padding:1px 8px}
.ap .rows{display:grid;grid-template-columns:auto 1fr;gap:3px 14px;margin:8px 0;font-size:13px}.ap .rows span{color:#8a93a6}
.ap pre{margin:6px 0;background:#0b0e14;border:1px solid #2b3346;border-radius:6px;padding:8px 10px;white-space:pre-wrap;word-break:break-all;color:#fff;font:13px ui-monospace,monospace;max-height:14em;overflow:auto}
.ap .btns{display:flex;gap:10px;margin-top:10px}.ap button{border:0;border-radius:7px;padding:9px 22px;font:700 15px system-ui;cursor:pointer;color:#fff}.ap .al{background:#2e9e5b}.ap .bl{background:#c94141}.ap button:disabled{opacity:.5;cursor:default}
.ap .msg{margin-top:6px;color:#ff7b72;font-size:13px}
</style></head><body>
<div id="top"><b>IT-AI monitor</b><span id="dev"></span><span id="live" class="lv wait" title="Whether this device can reach the hub right now"><i></i><span id="livet">Connecting to the hub…</span></span><span id="clk" title="This device clock: it ticks every second while the monitor is running"></span><span id="hub"></span><span id="lk"></span><span id="upd"></span><div id="agents"></div><button id="close" onclick="closeMon()" title="Close the monitor and lock the device (Esc)">Close ✕</button></div>
<div id="appr"></div>
<div id="main"><div id="log"><div id="empty">Waiting for the first action…</div></div>
<div id="side"><div class="k">CPU</div><div class="big" id="cpu">–</div><div class="bar"><i id="cpub" style="width:0"></i></div><div class="cores" id="cores"></div>
<div class="k">RAM</div><div class="big" id="ram">–</div><div id="ramt" style="color:#8a93a6"></div><div class="bar"><i id="ramb" style="width:0"></i></div>
<div class="k">NETWORK</div><div>↓ <span id="rx">–</span> &nbsp; ↑ <span id="tx">–</span></div><div id="nics"></div>
<div class="k">DISKS</div><div id="disks"></div>
<div class="k">TEMPERATURE</div><div id="temps"><span style="color:#5c6577">–</span></div>
<div class="k">AGENTS (last 10 min)</div><div id="who"></div></div></div>
<div id="off"><span id="offmsg">Monitor mode is off.</span><br><span style="font:16px system-ui;color:#8a93a6">You can close this window.</span></div>
<script>
var K=new URLSearchParams(location.search).get('k')||'',AFTER=0,WL=null,LOCKS=false,SEEN={},VIA={},COL={},PAL=['#5fd0e0','#f2c94c','#9b8cff','#6fcf97','#ff9f6b','#f78fb3','#7cb7ff','#d4e157'];
function col(a){if(!COL[a])COL[a]=PAL[Object.keys(COL).length%PAL.length];return COL[a];}
function esc(s){return String(s).replace(/[&<>"]/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c];});}
function hm(ts){var d=new Date(ts);return d.toTimeString().slice(0,8);}
function bps(n){if(n<1024)return n+' B/s';if(n<1048576)return (n/1024).toFixed(1)+' KB/s';return (n/1048576).toFixed(1)+' MB/s';}
function gb(n){return (n/1073741824).toFixed(1);}
function tot(n){if(n<1048576)return (n/1024).toFixed(0)+' KB';if(n<1073741824)return (n/1048576).toFixed(1)+' MB';return (n/1073741824).toFixed(2)+' GB';}
function lvl(p){return p>=85?'hi':p>=60?'mid':'';}
function cores(c){document.getElementById('cores').innerHTML=(c||[]).map(function(p,i){return '<div class="core"><span class="ci">'+i+'</span><div class="bar"><i class="'+lvl(p)+'" style="width:'+Math.min(100,p)+'%"></i></div><b>'+p+'%</b></div>';}).join('');}
function disks(l){document.getElementById('disks').innerHTML=(l||[]).map(function(d){var used=d.total?Math.round((d.total-d.avail)*100/d.total):0;
 return '<div class="nic"><div class="nm">'+esc(d.mount)+'<span style="color:#8a93a6;font-weight:400;font-size:12px">'+esc([d.kind,d.fs,d.removable?'removable':''].filter(Boolean).join(' · '))+'</span></div>'+
 '<div class="bar"><i class="'+lvl(used)+'" style="width:'+used+'%"></i></div><div class="d">'+used+'% used · '+tot(d.avail)+' free of '+tot(d.total)+(d.name&&d.name!==d.mount?' · '+esc(d.name):'')+'</div>'+
 '<div class="r"><span>read '+bps(d.read_bps)+'</span><span>write '+bps(d.write_bps)+'</span></div></div>';}).join('')||'<span style="color:#5c6577">none found</span>';}
function temps(l){document.getElementById('temps').innerHTML=(l&&l.length)?'<div class="temps">'+l.map(function(t){var hot=t.critical?t.c>=t.critical-10:t.c>=85,warm=t.critical?t.c>=t.critical-25:t.c>=70;
 return '<div class="tp"><span>'+esc(t.label)+'</span><b class="'+(hot?'hot':warm?'warm':'')+'">'+t.c+' °C</b></div>';}).join('')+'</div>':'<span style="color:#5c6577">no sensors this agent can read</span>';}
function nics(l){document.getElementById('nics').innerHTML=(l||[]).map(function(n){var up=n.state==='up';var sp=n.speed_mbps?(n.speed_mbps>=1000?(n.speed_mbps/1000)+' Gb/s':n.speed_mbps+' Mb/s'):'';
 return '<div class="nic"><div class="nm"><span class="st '+(up?'up':'dn')+'">'+esc(n.state)+'</span>'+esc(n.name)+(sp?'<span style="color:#8a93a6;font-weight:400;font-size:12px">'+sp+'</span>':'')+'</div>'+
 (n.ips&&n.ips.length?'<div class="d">'+n.ips.map(esc).join('<br>')+'</div>':'')+
 '<div class="d">'+esc(n.mac||'')+(n.mtu?' · MTU '+n.mtu:'')+'</div>'+
 '<div class="r"><span>↓ '+bps(n.rx_bps)+'</span><span>↑ '+bps(n.tx_bps)+'</span><span style="color:#5c6577">'+tot(n.rx_total)+' / '+tot(n.tx_total)+'</span></div></div>';}).join('');}
function add(e){var log=document.getElementById('log');var em=document.getElementById('empty');if(em)em.remove();
 var near=log.scrollHeight-log.scrollTop-log.clientHeight<80;SEEN[e.actor]=e.ts;if(e.via)VIA[e.actor]=e.via;var c=col(e.actor);
 var h='<div class="ev"><div class="hd"><span class="t">['+hm(e.ts)+']</span><span class="who" style="color:'+c+'">'+esc(e.actor)+'</span>'+(e.via?'<span class="via">'+esc(e.via)+'</span>':'');
 if(e.kind==='run'||e.kind==='job'){h+='<span class="act">'+(e.kind==='job'?'started a job':'runs')+':</span>'+(e.decoded?'<span class="via" title="sent encoded; shown decoded">decoded from '+esc(e.decoded)+'</span>':'')+'</div><div class="cmd">'+esc(e.text)+'</div>';if(e.out)h+='<div class="out">'+esc(e.out)+'</div>';if(e.code!==null&&e.code!==undefined)h+='<div class="ex'+(e.code?' bad':'')+'">[exit '+e.code+']</div>';}
 else if(e.kind==='note'){h+='<span class="act">says:</span></div><div class="note" style="border-color:'+c+'">'+esc(e.text)+'</div>';}
 else{h+='<span class="act">'+esc(e.text)+'</span></div>';}
 h+='</div>';log.insertAdjacentHTML('beforeend',h);while(log.children.length>400)log.removeChild(log.firstChild);if(near)log.scrollTop=log.scrollHeight;}
function legend(){var now=Date.now(),h='',t='';Object.keys(SEEN).forEach(function(a){if(now-SEEN[a]<600000){h+='<span class="ag" style="background:'+col(a)+'">'+esc(a)+'</span>';t+='<div style="margin-bottom:6px"><span style="color:'+col(a)+'">●</span> '+esc(a)+'<div style="color:#5c6577;margin-left:16px">'+esc(VIA[a]||'')+' · '+hm(SEEN[a])+'</div></div>';}});document.getElementById('agents').innerHTML=h;document.getElementById('who').innerHTML=t||'<span style="color:#5c6577">none yet</span>';}
function front(){return document.hasFocus()&&document.visibilityState==='visible'?1:0;}
function wl(){if(!navigator.wakeLock||document.visibilityState!=='visible'||(WL&&!WL.released))return;navigator.wakeLock.request('screen').then(function(l){WL=l;}).catch(function(){});}
function away(){if(!front())navigator.sendBeacon('/monitor/away?k='+encodeURIComponent(K));}
var LIVE={hub:'',contact:0,skew:0,page:0};
function two(n){return (n<10?'0':'')+n;}
function liveTick(){var now=Date.now(),t=new Date(now);document.getElementById('clk').textContent=two(t.getHours())+':'+two(t.getMinutes())+':'+two(t.getSeconds());
 var el=document.getElementById('live'),tx=document.getElementById('livet'),pg=LIVE.page?Math.round((now-LIVE.page)/1000):-1,st,msg;
 if(pg>8){st='bad';msg='Agent not responding ('+pg+' s)';}
 else if(!LIVE.contact){st='wait';msg='Connecting to the hub…';}
 else{var ago=Math.max(0,Math.round((now+LIVE.skew-LIVE.contact)/1000));if(ago<=12){st='ok';msg='Live · hub connected';}else if(ago<=60){st='wait';msg='Reconnecting… hub last reached '+ago+' s ago';}else{st='bad';msg='Not connected · hub last reached '+(ago<120?ago+' s':Math.round(ago/60)+' min')+' ago';}}
 if(el.className!=='lv '+st)el.className='lv '+st;if(tx.textContent!==msg)tx.textContent=msg;}
setInterval(liveTick,1000);
function poll(){wl();fetch('/monitor/events?k='+encodeURIComponent(K)+'&after='+AFTER+'&front='+front()+'&wl='+(WL&&!WL.released?1:0)).then(function(r){if(!r.ok)throw 0;return r.json();}).then(function(d){
 LIVE.page=Date.now();LIVE.contact=d.hub_contact_ms||0;LIVE.skew=d.now_ms?(d.now_ms-Date.now()):0;liveTick();
 var up=document.getElementById('upd');if(d.updating){up.innerHTML='<span class="updmsg">Updating the agent… the monitor comes back in a moment</span>';}else if(d.update){if(!up.dataset.v||up.dataset.v!==d.update){up.dataset.v=d.update;up.innerHTML='<button id="updbtn" onclick="updateAgent()" title="Install IT-AI agent '+esc(d.update)+' from the hub (signed), then restart: the monitor comes back on its own">⬆ Update agent to '+esc(d.update)+'</button>';}}else{up.innerHTML='';up.dataset.v='';}
 approvals(d.approvals,d.now_ms||Date.now());
 document.getElementById('dev').textContent=d.device||'';
 if(d.hub){document.getElementById('hub').innerHTML='Hub <b style="color:#d7dce6" title="'+esc(d.hub)+'">'+esc(String(d.hub).replace(/^https?:\/\//,'').replace(/\/+$/,''))+'</b>';}(d.events||[]).forEach(function(e){add(e);AFTER=e.seq;});legend();
 var l=d.load||{};if(l.cpu!==undefined){document.getElementById('cpu').textContent=l.cpu+'%';document.getElementById('cpub').style.width=Math.min(100,l.cpu)+'%';
 var p=l.mem_total?Math.round(l.mem_used*100/l.mem_total):0;document.getElementById('ram').textContent=p+'%';document.getElementById('ramt').textContent=gb(l.mem_used)+' / '+gb(l.mem_total)+' GB';document.getElementById('ramb').style.width=p+'%';
 document.getElementById('rx').textContent=bps(l.rx_bps);document.getElementById('tx').textContent=bps(l.tx_bps);cores(l.cores);nics(l.nics);disks(l.disks);temps(l.temps);}
 LOCKS=!!d.locks;document.getElementById('lk').textContent=d.prompt?('⚠ Waiting for you to answer: '+d.prompt):d.locks?'🔒 Closing or leaving this screen locks the device':'';
 if(!d.on){if(d.closed_by_person)document.getElementById('offmsg').textContent=LOCKS?'Monitor closed. The device is locked.':'Monitor closed.';document.getElementById('off').style.display='flex';setTimeout(function(){window.close();},3000);return;}
 setTimeout(poll,1000);}).catch(function(){setTimeout(poll,3000);});}
var APIDS='';
function ago(ms){var s=Math.round(ms/1000);return s<60?s+' s':s<3600?Math.round(s/60)+' min':Math.round(s/3600)+' h';}
function approvals(l,now){var box=document.getElementById('appr');l=l||[];var ids=l.map(function(a){return a.id;}).join(',');
 if(ids===APIDS){l.forEach(function(a){var e=document.getElementById('exp_'+a.id);if(e&&a.expires)e.textContent=a.expires*1000>now?'in '+ago(a.expires*1000-now):'expired';});return;}APIDS=ids;
 box.innerHTML=l.map(function(a){var who=a.token_name||a.actor_type||'an agent';
  return '<div class="ap" id="ap_'+esc(a.id)+'"><h3>⚠ Approval needed on this device<span class="tr">'+esc(a.tier||'')+'</span></h3>'+
  '<div class="rows"><span>Action</span><b>'+esc(a.action||'')+'</b><span>Requested by</span><b>'+esc(who)+(a.actor_type&&a.token_name?' <span>('+esc(a.actor_type)+')</span>':'')+'</b>'+
  (a.source?'<span>Via</span><div>'+esc(a.source)+'</div>':'')+(a.reason?'<span>Why held</span><div>'+esc(a.reason)+'</div>':'')+
  '<span>Asked</span><div>'+(a.created?hm(a.created*1000)+' ('+ago(now-a.created*1000)+' ago)':'')+'</div>'+
  '<span>Expires</span><div id="exp_'+esc(a.id)+'">'+(a.expires?(a.expires*1000>now?'in '+ago(a.expires*1000-now):'expired'):'')+'</div><span>Approval</span><div>'+esc(a.id)+'</div></div>'+
  (a.detail?'<pre>'+esc(a.detail)+'</pre>':'')+(a.decoded?'<div style="color:#8a93a6;font-size:12px">decoded ('+esc(a.decoded_how||'')+'):</div><pre>'+esc(a.decoded)+'</pre>':'')+
  '<div class="btns"><button class="al" onclick="decide(\''+esc(a.id)+'\',\'allow\',this)">✓ Allow</button><button class="bl" onclick="decide(\''+esc(a.id)+'\',\'block\',this)">✕ Block</button></div><div class="msg"></div></div>';}).join('');}
function decide(id,d,b){var c=document.getElementById('ap_'+id);c.querySelectorAll('button').forEach(function(x){x.disabled=true;});
 fetch('/monitor/approval?k='+encodeURIComponent(K)+'&aid='+encodeURIComponent(id)+'&decision='+d,{method:'POST'}).then(function(r){return r.json();}).then(function(j){
  if(j.ok){c.remove();APIDS=APIDS.split(',').filter(function(x){return x!==id;}).join(',');}else{c.querySelectorAll('button').forEach(function(x){x.disabled=false;});c.querySelector('.msg').textContent=j.error||'failed';}}).catch(function(){c.querySelectorAll('button').forEach(function(x){x.disabled=false;});});}
function updateAgent(){var b=document.getElementById('updbtn');if(b){b.disabled=true;b.textContent='Updating…';}fetch('/monitor/update?k='+encodeURIComponent(K),{method:'POST'}).then(function(r){return r.json();}).then(function(j){if(!j.ok&&b){b.disabled=false;b.textContent='Update failed: '+(j.error||'');}}).catch(function(){});}
function closeMon(){document.getElementById('offmsg').textContent=LOCKS?'Locking the device…':'Monitor closed.';document.getElementById('off').style.display='flex';fetch('/monitor/close?k='+encodeURIComponent(K),{method:'POST'}).finally(function(){document.getElementById('offmsg').textContent=LOCKS?'Monitor closed. The device is locked.':'Monitor closed.';document.getElementById('off').style.display='flex';setTimeout(function(){window.close();},1500);});}
document.addEventListener('keydown',function(e){if(e.key==='Escape')closeMon();});
window.addEventListener('blur',function(){setTimeout(away,50);});
document.addEventListener('visibilitychange',function(){if(document.visibilityState==='visible')wl();else away();});
window.addEventListener('focus',wl);
poll();
</script></body></html>"##;

#[cfg(test)]
mod tests {
    use super::*;

    fn reset(on: bool) {
        with(|s| {
            *s = State::default();
            s.on = on;
            s.key = "k1".into();
        });
    }

    // One test owns the global state, so the steps run in order.
    #[test]
    fn records_only_while_on_with_actor_output_and_exit() {
        reset(false);
        record("claude-a", "run", "ls", "x", Some(0), Duration::ZERO);
        assert!(events_json("k1", 0).unwrap()["events"].as_array().unwrap().is_empty());

        reset(true);
        record_run("claude-a", "run", r#"{"cmd":"ls /tmp"}"#, br#"{"ok":true,"code":2,"stdout":"a\n","stderr":"no such file"}"#);
        set_via("hub relay".into());
        assert!(note("claude-b", "running the backend suite for PR 673").is_ok());
        assert_eq!(note("claude-b", "   "), Err("empty note"));
        // A repeating action within its window is recorded once per agent.
        record("claude-a", "screen", "is viewing the screen", "", None, Duration::from_secs(60));
        record("claude-a", "screen", "is viewing the screen", "", None, Duration::from_secs(60));
        record("claude-b", "screen", "is viewing the screen", "", None, Duration::from_secs(60));
        record("", "file", "read file /etc/hosts", "", None, Duration::ZERO);

        let v = events_json("k1", 0).unwrap();
        let ev = v["events"].as_array().unwrap();
        assert_eq!(ev.len(), 5, "{v}");
        assert_eq!(ev[0]["actor"], "claude-a");
        assert_eq!(ev[0]["text"], "ls /tmp");
        assert_eq!(ev[0]["out"], "a\nno such file");
        assert_eq!(ev[0]["code"], 2);
        assert_eq!(ev[1]["kind"], "note");
        assert_eq!(ev[1]["via"], "hub relay");
        assert_eq!(ev[0]["via"], "");
        assert_eq!(ev[1]["actor"], "claude-b");
        assert_eq!(ev[4]["actor"], "hub");
        // Only what came after `after`, and nothing without the key.
        assert_eq!(events_json("k1", 4).unwrap()["events"].as_array().unwrap().len(), 1);
        assert!(events_json("wrong", 0).is_none());
        assert!(events_json("", 0).is_none());

        // The log keeps the last KEEP events, and long output keeps its end.
        for i in 0..(KEEP + 10) {
            record("a", "run", &i.to_string(), &"y".repeat(OUT_MAX + 50), Some(0), Duration::ZERO);
        }
        let v = events_json("k1", 0).unwrap();
        let ev = v["events"].as_array().unwrap();
        assert_eq!(ev.len(), KEEP);
        assert_eq!(ev.last().unwrap()["text"], (KEEP + 9).to_string());
        assert!(ev[0]["out"].as_str().unwrap().starts_with('…'));

        // Off: the page is told, and nothing more is recorded.
        let _ = set(false, "claude-a");
        let v = events_json("k1", 0).unwrap();
        assert_eq!(v["on"], false);
        assert_eq!(v["events"].as_array().unwrap().last().unwrap()["text"], "turned monitor mode off");
        let n = v["events"].as_array().unwrap().len();
        record("a", "run", "late", "", Some(0), Duration::ZERO);
        assert_eq!(events_json("k1", 0).unwrap()["events"].as_array().unwrap().len(), n);
        assert_eq!(note("a", "x"), Err("monitor mode is off on this device"));

        // The person at the device closes it: only with the page's key, and agents are told.
        with(|s| s.on = true);
        assert!(!close_by_person("wrong"));
        assert!(on());
        assert!(close_by_person("k1"));
        assert!(!on());
        assert_eq!(note("a", "x"), Err("the person at this device closed the monitor"));
        let v = events_json("k1", 0).unwrap();
        assert_eq!(v["closed_by_person"], true);
        assert_eq!(v["events"].as_array().unwrap().last().unwrap()["actor"], "the person at this device");

        // The screen saver: the window counts as in front only with the key; it is armed once
        // it has been in front, and leaving it after that starts the clock.
        reset(true);
        assert!(!front("wrong", true, None));
        assert!(front("k1", false, Some(true)));
        assert!(with(|s| !s.armed && s.away.is_none() && s.wake_lock), "away before ever in front must not arm");
        assert!(front("k1", true, None));
        assert!(front("k1", false, None));
        assert!(with(|s| s.armed && s.away.is_some()));
        assert!(front("k1", true, Some(false)));
        assert!(with(|s| s.armed && s.away.is_none() && !s.wake_lock));
        assert_eq!(events_json("k1", 0).unwrap()["armed"], true);

        // Switching away past the grace ends the mode (and, outside tests, locks the device).
        let gen = with(|s| {
            s.gen += 1;
            s.gen
        });
        assert!(front("k1", false, None));
        let w = std::thread::spawn(move || watchdog(gen));
        w.join().unwrap();
        assert!(!on());
        let v = events_json("k1", 0).unwrap();
        assert_eq!(v["closed_by_person"], true);
        let last = v["events"].as_array().unwrap().last().unwrap().clone();
        assert!(last["actor"].as_str().unwrap().contains("switched away"), "{last}");
        assert!(with(|s| !s.armed));

        // A base64 command shows decoded, marked as decoded.
        reset(true);
        let ps = "Get-Date";
        let u16: Vec<u8> = ps.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let enc = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(&u16)
        };
        record_run("a", "run", &serde_json::json!({"cmd": format!("powershell -enc {enc}")}).to_string(), br#"{"ok":true,"code":0,"stdout":"x"}"#);
        let v = events_json("k1", 0).unwrap();
        let last = v["events"].as_array().unwrap().last().unwrap().clone();
        assert_eq!(last["text"], ps);
        assert_eq!(last["decoded"], "PowerShell -EncodedCommand");
        record_run("a", "run", r#"{"cmd":"ls"}"#, br#"{"ok":true,"code":0}"#);
        assert_eq!(events_json("k1", 0).unwrap()["events"].as_array().unwrap().last().unwrap()["decoded"], "");
        set_via(String::new());
    }

    #[test]
    fn only_a_person_ends_the_monitor() {
        let s = Duration::from_secs;
        // Input after the window went, or within 3 s before: a person.
        assert_eq!(act(AWAY, Some(500), s(2)), Act::End);
        assert_eq!(act(WINDOW_CLOSED, Some(4_000), s(2)), Act::End);
        // Nobody touched the device for a minute: an update notice took the focus, or the
        // browser was closed by the system (barak, 9 Dec).
        assert_eq!(act(AWAY, Some(60_000), s(2)), Act::Wait);
        assert_eq!(act(WINDOW_CLOSED, Some(60_000), s(3)), Act::Reopen);
        assert_eq!(act("the monitor window stopped responding", Some(60_000), s(8)), Act::Reopen);
        // No idle time from this desktop: the old, safe behaviour.
        assert_eq!(act(AWAY, None, s(2)), Act::End);
        assert_eq!(act(WINDOW_CLOSED, None, s(2)), Act::End);
    }

    #[test]
    fn an_update_notifier_the_user_hid_does_not_count() {
        let sys = "[Desktop Entry]\nName=Update Notifier\nExec=update-notifier\n";
        assert!(autostarts(Some(sys), None));
        assert!(!autostarts(Some(sys), Some("[Desktop Entry]\nHidden=true\n")), "barak's fix: hidden in ~/.config/autostart");
        assert!(!autostarts(Some(sys), Some("[Desktop Entry]\nX-GNOME-Autostart-enabled=false\n")));
        assert!(!autostarts(Some("[Desktop Entry]\nHidden=true\n"), None));
        assert!(!autostarts(None, None));
        let v = upkeep_json();
        assert!(v["monitor_on"].is_boolean());
    }

    #[test]
    fn an_on_device_decision_needs_this_monitors_key_and_a_waiting_approval() {
        assert_eq!(decide_by_person("nope", "apr_1", "allow").unwrap_err().0, 403);
        with(|s| {
            s.on = true;
            s.key = "k-test-appr".into();
        });
        assert_eq!(decide_by_person("k-test-appr", "apr_1", "maybe").unwrap_err().0, 400);
        assert_eq!(decide_by_person("k-test-appr", "apr_1&decision=allow", "block").unwrap_err().0, 400);
        assert_eq!(decide_by_person("k-test-appr", "apr_not_listed", "allow").unwrap_err().0, 404);
        let a = with_decoded(serde_json::json!({"id": "apr_2", "detail": "powershell -EncodedCommand ZABpAHIA"}));
        assert_eq!(a["decoded"], "dir");
        with(|s| {
            s.on = false;
            s.key.clear();
        });
    }

    #[test]
    fn the_update_button_offers_only_a_newer_agent() {
        assert!(is_newer("3.35.4", "3.35.3"));
        assert!(is_newer("3.36.0", "3.35.10"));
        assert!(!is_newer("3.35.3", "3.35.3"));
        assert!(!is_newer("3.35.2", "3.35.3"), "a hub serving an older build offers no update");
        assert!(!is_newer("", "3.35.3"));
        assert!(update_by_person("wrong key").is_err());
    }

    #[test]
    fn the_window_is_reopened_at_most_five_times_in_ten_minutes() {
        let mut r = Vec::new();
        for _ in 0..REOPEN_MAX {
            assert!(may_reopen(&mut r));
        }
        assert!(!may_reopen(&mut r), "a sixth close in ten minutes counts as a person");
        r[0] -= REOPEN_SPAN;
        assert!(may_reopen(&mut r), "an old reopen no longer counts");
    }

    #[test]
    fn log_lines_carry_the_time_and_the_flag_its_browser() {
        assert_eq!(utc(0), "1970-01-01 00:00:00");
        assert_eq!(utc(1_796_869_612_000), "2026-12-10 02:26:52");
        assert_eq!(utc(951_782_400_000), "2000-02-29 00:00:00");
        assert_eq!(flag_pid(r#"{"pid":10614,"since_ms":1}"#), Some(10614));
        assert_eq!(flag_pid(r#"{"pid":0}"#), None);
        assert_eq!(flag_pid("garbage"), None);
        assert_eq!(crate::screenguard::parse_gdbus_u64("(uint64 61234,)\n"), Some(61234));
        assert_eq!(crate::screenguard::parse_gdbus_u64("()"), None);
        assert_eq!(crate::screenguard::parse_hid_idle("    | |   \"HIDIdleTime\" = 5000000000\n"), Some(5000));
    }

    #[test]
    fn lock_reasons() {
        let mut s = State { on: true, ..Default::default() };
        // Not armed: nothing locks, however long the page is away or silent.
        s.away = Some(Instant::now() - Duration::from_secs(60));
        s.seen = Some(Instant::now() - Duration::from_secs(60));
        assert_eq!(lock_reason(&mut s), None);
        s.armed = true;
        s.seen = Some(Instant::now());
        s.away = Some(Instant::now());
        assert_eq!(lock_reason(&mut s), None, "a blur within the grace does not lock");
        s.away = Some(Instant::now() - AWAY_GRACE);
        assert_eq!(lock_reason(&mut s), Some("someone switched away from the monitor"));
        s.away = None;
        s.seen = Some(Instant::now() - SILENT_GRACE);
        assert_eq!(lock_reason(&mut s), Some("the monitor window stopped responding"));
        s.seen = Some(Instant::now());
        assert_eq!(lock_reason(&mut s), None);
        #[cfg(unix)]
        {
            let mut c = std::process::Command::new("true").spawn().unwrap();
            let _ = c.wait();
            s.child = Some(c);
            // The launcher exited but the page still polls (snap Firefox hands the window on).
            assert_eq!(lock_reason(&mut s), None, "an exited launcher with a live page must not lock");
            s.seen = Some(Instant::now() - CLOSED_GRACE);
            assert_eq!(lock_reason(&mut s), Some("the monitor window was closed"));
            s.seen = None;
            assert_eq!(lock_reason(&mut s), Some("the monitor window was closed"));
        }
        s.on = false;
        assert_eq!(lock_reason(&mut s), None);
    }

    #[test]
    fn base64_commands_are_shown_decoded() {
        use base64::Engine;
        let e = base64::engine::general_purpose::STANDARD;
        let ps = "Get-Service | Where-Object { $_.Status -eq 'Running' }";
        let u16: Vec<u8> = ps.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let enc = e.encode(&u16);
        for flag in ["-EncodedCommand", "-enc", "-e", "-ec", "/encodedcommand", "-ENC"] {
            for exe in ["powershell", "powershell.exe", "pwsh", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"] {
                let cmd = format!("{exe} -NoProfile -NonInteractive {flag} {enc}");
                assert_eq!(decode_command(&cmd), Some((ps.to_string(), "PowerShell -EncodedCommand")), "{cmd}");
            }
        }
        let sh = "apt-get update && apt-get install -y docker.io git";
        let cmd = format!("echo {} | base64 -d | sudo sh", e.encode(sh));
        assert_eq!(decode_command(&cmd), Some((sh.to_string(), "base64")));
        let cmd = format!("powershell -c \"iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{}')))\"", e.encode("Write-Output hi there friend"));
        assert_eq!(decode_command(&cmd).map(|x| x.0), Some("Write-Output hi there friend".to_string()));
        let cmd = format!("powershell -c \"iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{enc}')))\"");
        assert_eq!(decode_command(&cmd).map(|x| x.0), Some(ps.to_string()));
        // Nothing to decode, or not text: shown as sent.
        assert_eq!(decode_command("ls -la /tmp"), None);
        assert_eq!(decode_command("powershell -NoProfile -Command Get-Date"), None);
        assert_eq!(decode_command(&format!("echo {} | base64 -d > blob.bin", e.encode([0u8, 1, 2, 3, 255, 254, 0, 9, 8, 7, 6, 5, 4, 3, 2, 1]))), None);
        assert_eq!(decode_command("sha256sum file.iso | base64"), None);
    }

    #[test]
    fn network_cards_sort_up_and_busy_first_and_skip_loopback() {
        let n = |name: &str, state: &str, bps: u64| Nic { name: name.into(), state: state.into(), speed_mbps: None, mac: String::new(), mtu: 1500, ips: vec![], rx_bps: bps, tx_bps: 0, rx_total: 0, tx_total: 0 };
        let mut v = vec![n("wlan0", "down", 0), n("eth1", "up", 10), n("docker0", "no address", 0), n("eth0", "up", 900), n("tun0", "up", 10)];
        sort_nics(&mut v);
        let names: Vec<&str> = v.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, ["eth0", "eth1", "tun0", "docker0", "wlan0"]);
        assert!(is_loopback("lo") && is_loopback("lo0") && is_loopback("Loopback Pseudo-Interface 1"));
        assert!(!is_loopback("eth0") && !is_loopback("wlo1"));
        assert_eq!(nic_state("it-ai-no-such-if", true), "up");
        assert_eq!(nic_state("it-ai-no-such-if", false), "no address");
        assert_eq!(nic_speed("it-ai-no-such-if"), None);
        let j = v[0].json();
        assert_eq!(j["name"], "eth0");
        assert_eq!(j["rx_bps"], 900);
    }

    #[test]
    fn the_side_panel_scrolls_and_lists_cores_and_cards() {
        assert!(PAGE.contains("overflow-y:auto"));
        for needle in ["id=\"cores\"", "id=\"nics\"", "cores(l.cores)", "nics(l.nics)", "id=\"disks\"", "disks(l.disks)", "id=\"temps\"", "temps(l.temps)"] {
            assert!(PAGE.contains(needle), "{needle}");
        }
    }

    #[test]
    fn the_page_reports_front_and_leaving_it() {
        for needle in ["document.hasFocus()", "navigator.wakeLock.request('screen')", "/monitor/away", "&front=", "visibilitychange", "locks the device"] {
            assert!(PAGE.contains(needle), "{needle}");
        }
    }

    #[test]
    fn describes_actions_not_polls() {
        let d = |m, p, q, b| describe(m, p, q, b).map(|(k, t, _)| (k, t));
        assert_eq!(d("GET", "/download", "path=C%3A%5Clogs%5Ca+b.txt", ""), Some(("file", "read file C:\\logs\\a b.txt".into())));
        assert_eq!(d("POST", "/xfer-start", "", r#"{"dest":"/opt/x.bin"}"#), Some(("file", "is sending a file to /opt/x.bin".into())));
        assert_eq!(d("POST", "/sas", "", ""), Some(("input", "pressed Ctrl+Alt+Del".into())));
        assert_eq!(d("POST", "/vpn/up", "", ""), Some(("other", "VPN: up".into())));
        for (m, p) in [("POST", "/exec"), ("POST", "/jobs/start"), ("GET", "/"), ("GET", "/jobs/logs"), ("PUT", "/xfer-part"), ("GET", "/xfer-status"), ("POST", "/monitor"), ("GET", "/shell/read")] {
            assert_eq!(d(m, p, "", ""), None, "{m} {p}");
        }
        assert_eq!(pct_decode("a%2"), "a%2");
        assert_eq!(pct_decode("%zz%41"), "%zzA");
    }

    #[test]
    fn kiosk_urls() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(kiosk_args(&a(&["--kiosk", "--app="]), "http://127.0.0.1:5/monitor/view?k=1"), a(&["--kiosk", "--app=http://127.0.0.1:5/monitor/view?k=1"]));
        assert_eq!(kiosk_args(&a(&["--kiosk", ""]), "http://x"), a(&["--kiosk", "http://x"]));
    }

    #[test]
    fn window_status_says_whether_the_page_is_up() {
        assert!(window_status(Some(Duration::from_secs(1))).contains("showing"));
        assert!(window_status(Some(Duration::from_secs(40))).contains("40s"));
        assert!(window_status(None).contains("has not loaded"));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_prefers_firefox() {
        let c = kiosk_candidates();
        let first_ff = c.iter().position(|(e, _)| e.ends_with("/firefox")).unwrap();
        let first_chromium = c.iter().position(|(_, a)| a.iter().any(|x| x == "--app=")).unwrap();
        // IT_AI_MONITOR_BROWSER, when set, still comes first; it is unset in tests.
        assert!(first_ff < first_chromium, "{c:?}");
    }

    #[test]
    fn snap_firefox_profile_is_not_hidden() {
        assert_eq!(firefox_profile("/home/u", true), "/home/u/snap/firefox/common/it-ai-monitor");
        assert_eq!(firefox_profile("/home/u", false), "/home/u/.it-ai/monitor-firefox");
    }

    #[cfg(unix)]
    #[test]
    fn a_browser_that_fails_at_once_is_skipped() {
        let mut bad = std::process::Command::new("sh").args(["-c", "exit 1"]).spawn().unwrap();
        assert!(exited_early(&mut bad));
        let mut ok = std::process::Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
        assert!(!exited_early(&mut ok));
    }

    #[test]
    fn chromium_kiosk_skips_the_keyring() {
        for (exe, args) in kiosk_candidates() {
            if args.iter().any(|x| x == "--app=") {
                assert!(args.iter().any(|x| x == "--password-store=basic"), "{exe}: {args:?}");
            }
        }
    }
}
