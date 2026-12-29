// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Remote control over the LAN (agent 3.58.0, hub 3.87.0): the live screen and the mouse and
//! keyboard on a WebRTC data channel, instead of a request through the hub per frame and click.
//!
//! The hub checks every request it carries: whose device it is, the person's role, the deny-list.
//! A channel would escape that after its first check, so it runs on a lease: the hub says at the
//! offer whether the viewer may use the mouse and keyboard, and has to say it again within
//! `LEASE`, or the device closes the channel. The page asks the hub to renew; it cannot do so
//! itself, because only the hub reaches `POST /screen/rtc`.
//!
//! On the channel (docs/SCREEN-PROTOCOL.md, "Over the LAN"):
//! - browser → device, text: `{"id":N,"q":"<the /screen query>"}` or `{"ev":{…}}` (an /input body).
//! - device → browser, binary, one byte stream: per answer `id` u32, `status` u16, `len` u32
//!   (little-endian), then `len` bytes: what `GET /screen` would have answered.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::screen::Reply;

/// How long the hub's word holds. The page has it renewed every 10 s.
pub const LEASE: Duration = Duration::from_secs(30);
/// Channels open at once, as many as `/screen` keeps sessions.
const MAX: usize = 8;
/// How long a closed channel's input count stays for the hub to fetch: the page's `end` goes
/// through the hub and arrives after the channel is gone.
const KEEP: Duration = Duration::from_secs(60);
/// Longest text message taken from the page.
const TEXT_MAX: usize = 2048;

/// What the channel drives: the same functions `GET /screen` and `POST /input` call.
#[derive(Clone)]
pub struct Desk {
    pub screen: Arc<dyn Fn(&str) -> Reply + Send + Sync>,
    pub input: Arc<dyn Fn(&str) + Send + Sync>,
}

/// The hub's permission for one channel.
pub struct Grant {
    pub key: String,
    actor: String,
    input: AtomicBool,
    until: Mutex<Instant>,
    closed: AtomicBool,
    /// Input events taken since the last renewal, for the hub's audit.
    events: AtomicU64,
}

impl Grant {
    pub fn live(&self) -> bool {
        !self.closed.load(Ordering::Relaxed) && Instant::now() < self.until() && !crate::gov::strict()
    }
    fn until(&self) -> Instant {
        *self.until.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn grants() -> &'static Mutex<HashMap<String, Arc<Grant>>> {
    static G: OnceLock<Mutex<HashMap<String, Arc<Grant>>>> = OnceLock::new();
    G.get_or_init(Default::default)
}

pub fn grant(input: bool, actor: &str) -> Result<Arc<Grant>, (u16, String)> {
    let mut g = grants().lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, v| v.live() || v.until().elapsed() < KEEP);
    if g.values().filter(|v| v.live()).count() >= MAX {
        return Err((429, "too many viewers are connected over the LAN".into()));
    }
    let key: String = it_ai_crypto::random_bytes::<16>().map_err(|e| (500, e))?.iter().map(|b| format!("{b:02x}")).collect();
    let v = Arc::new(Grant {
        key: key.clone(),
        actor: actor.to_string(),
        input: AtomicBool::new(input),
        closed: AtomicBool::new(false),
        until: Mutex::new(Instant::now() + LEASE),
        events: AtomicU64::new(0),
    });
    g.insert(key, v.clone());
    Ok(v)
}

/// The hub renews `key`, saying again whether input is allowed: the input events since the last
/// time. None when there is no such channel any more.
pub fn renew(key: &str, input: bool) -> Option<u64> {
    let g = grants().lock().unwrap_or_else(|e| e.into_inner()).get(key).filter(|g| g.live()).cloned()?;
    g.input.store(input, Ordering::Relaxed);
    *g.until.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now() + LEASE;
    Some(g.events.swap(0, Ordering::Relaxed))
}

/// End `key` now, or say how one that has just closed ended: the input events since the last renewal.
pub fn end(key: &str) -> Option<u64> {
    let g = grants().lock().unwrap_or_else(|e| e.into_inner()).remove(key)?;
    g.closed.store(true, Ordering::Relaxed);
    Some(g.events.swap(0, Ordering::Relaxed))
}

/// Where a channel's messages go: one thread takes frames (each may wait a second for the screen
/// to change) and one takes input, so a click never waits for a frame. Both end with this.
pub struct Work {
    pub grant: Arc<Grant>,
    frames: SyncSender<(u32, String)>,
    inputs: SyncSender<String>,
}

impl Drop for Work {
    fn drop(&mut self) {
        self.grant.closed.store(true, Ordering::Relaxed);
    }
}

/// `out` is given each answer's bytes, in order; false = the channel is gone.
pub fn work(grant: Arc<Grant>, desk: Desk, out: impl Fn(Vec<u8>) -> bool + Send + 'static) -> Work {
    // The page has one frame request in flight; more than a few waiting is not our page.
    let (frames, frx) = std::sync::mpsc::sync_channel::<(u32, String)>(2);
    let (inputs, irx) = std::sync::mpsc::sync_channel::<String>(1024);
    let (g, d) = (grant.clone(), desk.clone());
    let _ = std::thread::Builder::new().name("webrtc-screen".into()).spawn(move || {
        for (id, q) in frx {
            if !g.live() {
                return;
            }
            note(&g, "GET", "/screen");
            if !out(frame(id, &(d.screen)(&q))) {
                return;
            }
        }
    });
    let g = grant.clone();
    let _ = std::thread::Builder::new().name("webrtc-input".into()).spawn(move || inject(&g, irx, &*desk.input));
    Work { grant, frames, inputs }
}

fn note(g: &Grant, method: &str, path: &str) {
    crate::monitor::set_via("the LAN (WebRTC)".into());
    if let Some((kind, text, every)) = crate::monitor::describe(method, path, "", "") {
        crate::monitor::record(&g.actor, kind, &text, "", None, every);
    }
}

fn is_move(ev: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(ev).is_ok_and(|v| v["type"] == "move")
}

/// Inject in order. Of several moves waiting in a row only the last counts: a slow desktop must
/// not replay a trail of old positions.
fn inject(g: &Grant, rx: Receiver<String>, input: &dyn Fn(&str)) {
    let mut held: Option<String> = None;
    loop {
        let Some(mut ev) = held.take().or_else(|| rx.recv().ok()) else { return };
        while is_move(&ev) {
            match rx.try_recv() {
                Ok(next) if is_move(&next) => ev = next,
                Ok(next) => {
                    held = Some(next);
                    break;
                }
                Err(_) => break,
            }
        }
        // Checked here, not only on arrival: the hub may have taken it back meanwhile.
        if g.live() && g.input.load(Ordering::Relaxed) {
            g.events.fetch_add(1, Ordering::Relaxed);
            note(g, "POST", "/input");
            input(&ev);
        }
    }
}

/// The `/screen` parameters a viewer may set: what the hub forwards, too.
fn screen_query(q: &str) -> String {
    q.split('&').filter(|kv| matches!(kv.split('=').next(), Some("sid" | "ack" | "codec" | "q" | "w"))).collect::<Vec<_>>().join("&")
}

/// One text message from the page. False = it is not keeping to the protocol: drop the channel.
pub fn message(w: &Work, text: &[u8]) -> bool {
    if text.len() > TEXT_MAX {
        return false;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(text) else { return false };
    if let (Some(id), Some(q)) = (v["id"].as_u64().and_then(|n| u32::try_from(n).ok()), v["q"].as_str()) {
        return w.frames.try_send((id, screen_query(q))).is_ok();
    }
    if v["ev"].is_object() {
        if !w.grant.input.load(Ordering::Relaxed) {
            return true;
        }
        return !matches!(w.inputs.try_send(v["ev"].to_string()), Err(TrySendError::Disconnected(_)));
    }
    true
}

fn frame(id: u32, r: &Reply) -> Vec<u8> {
    let mut b = Vec::with_capacity(10 + r.body.len());
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&r.status.to_le_bytes());
    b.extend_from_slice(&(r.body.len() as u32).to_le_bytes());
    b.extend_from_slice(&r.body);
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    fn desk() -> (Desk, Receiver<String>) {
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let d = Desk {
            screen: Arc::new(|q| Reply { status: 200, ctype: "x", body: q.as_bytes().to_vec() }),
            input: Arc::new(move |e| tx.lock().unwrap().send(e.to_string()).unwrap()),
        };
        (d, rx)
    }
    const S: Duration = Duration::from_secs(5);
    const NONE: Duration = Duration::from_millis(200);

    #[test]
    fn a_frame_request_is_answered_with_only_the_screen_parameters() {
        let (d, _in) = desk();
        let (tx, rx) = channel();
        let w = work(grant(false, "t").unwrap(), d, move |b| tx.send(b).is_ok());
        assert!(message(&w, br#"{"id":7,"q":"sid=a&display=3&ack=2&w=800"}"#));
        let b = rx.recv_timeout(S).unwrap();
        assert_eq!((&b[..4], &b[4..6], &b[6..10]), (&7u32.to_le_bytes()[..], &200u16.to_le_bytes()[..], &17u32.to_le_bytes()[..]));
        assert_eq!(&b[10..], b"sid=a&ack=2&w=800");
        assert!(!message(&w, b"not json") && !message(&w, &[b' '; TEXT_MAX + 1]));
    }

    #[test]
    fn input_needs_the_hubs_permission_and_loses_it_with_it() {
        let (d, got) = desk();
        let w = work(grant(false, "t").unwrap(), d, |_| true);
        let ev = br#"{"ev":{"type":"down","button":0}}"#;
        assert!(message(&w, ev));
        assert!(got.recv_timeout(NONE).is_err(), "a view-only channel clicked");
        assert_eq!(renew(&w.grant.key, true), Some(0));
        assert!(message(&w, ev));
        assert!(got.recv_timeout(S).unwrap().contains("down"));
        assert_eq!(renew(&w.grant.key, false), Some(1), "the hub is told how much input there was");
        assert!(message(&w, ev));
        assert!(got.recv_timeout(NONE).is_err(), "input after it was taken back");
    }

    #[test]
    fn a_lease_that_is_not_renewed_ends_everything() {
        let (d, got) = desk();
        let (tx, rx) = channel();
        let w = work(grant(true, "t").unwrap(), d, move |b| tx.send(b).is_ok());
        *w.grant.until.lock().unwrap() = Instant::now();
        message(&w, br#"{"ev":{"type":"down"}}"#);
        message(&w, br#"{"id":1,"q":"sid=a"}"#);
        assert!(got.recv_timeout(NONE).is_err() && rx.recv_timeout(NONE).is_err());
        assert_eq!(renew(&w.grant.key, true), None, "an ended channel came back to life");
        assert_eq!(renew("no-such-key", true), None);
        let w = work(grant(true, "t").unwrap(), desk().0, |_| true);
        assert_eq!(end(&w.grant.key), Some(0));
        assert!(!w.grant.live());
    }

    #[test]
    fn a_closed_channel_still_tells_how_much_input_there_was() {
        let (d, got) = desk();
        let w = work(grant(true, "t").unwrap(), d, |_| true);
        let key = w.grant.key.clone();
        message(&w, br#"{"ev":{"type":"down"}}"#);
        got.recv_timeout(S).unwrap();
        drop(w);
        assert_eq!(renew(&key, true), None);
        assert_eq!((end(&key), end(&key)), (Some(1), None));
    }

    #[test]
    fn waiting_moves_collapse_but_clicks_keep_their_place() {
        let (tx, rx) = channel();
        for e in [r#"{"type":"move","x":1}"#, r#"{"type":"move","x":2}"#, r#"{"type":"down"}"#, r#"{"type":"move","x":3}"#, r#"{"type":"move","x":4}"#, r#"{"type":"up"}"#] {
            tx.send(e.to_string()).unwrap();
        }
        drop(tx);
        let seen = Mutex::new(Vec::new());
        inject(&grant(true, "t").unwrap(), rx, &|e| seen.lock().unwrap().push(e.to_string()));
        assert_eq!(*seen.lock().unwrap(), [r#"{"type":"move","x":2}"#, r#"{"type":"down"}"#, r#"{"type":"move","x":4}"#, r#"{"type":"up"}"#]);
    }
}
