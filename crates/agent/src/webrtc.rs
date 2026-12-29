// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The dashboard shell over the LAN (agent 3.36.0, hub 3.56.0).
//!
//! The dashboard is a web page: it cannot reach the agent's TLS port (its certificate chains to the
//! hub's private CA, which no browser trusts), so its shell went through the hub for every key and
//! every byte of output, even with the browser and the device on one switch. WebRTC is how a page
//! talks to a peer directly: the browser offers a data channel, the hub carries the offer to the
//! device and the device's answer back (the only part the hub sees: addresses and the DTLS
//! fingerprints), and then the two connect over UDP on the LAN, DTLS-encrypted end to end.
//!
//! The device is an ICE-lite peer that offers only its private LAN addresses, on UDP at its LAN
//! port (the Windows firewall rule allows it from the local subnet, as it does the TCP port). A
//! browser on another network never gets through, and keeps the hub route, as before.
//!
//! What crosses the channel is one existing shell session (`shell.rs`), opened as before through
//! the hub (so the hub's checks and audit of the open are unchanged):
//! - browser → device: binary = keys typed; text `{"from":N}` = send output from byte N (first
//!   message), `{"cols":C,"rows":R}` = resize.
//! - device → browser: binary = output, in order from N; text `{"ended":true}` = the shell exited.
//!
//! Remote control (agent 3.58.0) uses the same loop with a channel of its own: `screen.rs`.
//!
//! Under strict governance the device takes no shell over WebRTC: its shells are bound to the
//! controller an approver approved, and audited line by line through that route.
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use str0m::change::SdpOffer;
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

/// Output queued for the channel but not yet taken by it, past which the pump waits.
const QUEUE_MAX: usize = 512 * 1024;
/// SCTP's own buffer, past which output waits in our queue.
const SCTP_MAX: usize = 256 * 1024;
/// One data-channel message.
const CHUNK: usize = 16 * 1024;
/// A peer that has not connected by now is dropped (the browser has kept the hub route).
const CONNECT_BY: Duration = Duration::from_secs(20);

pub mod screen;

/// What a peer's channel carries.
enum Use {
    Shell(String),
    Screen(screen::Work),
}

enum Msg {
    Peer(Box<Peer>),
    Out(u64, Vec<u8>),
    Ended(u64),
    /// A datagram: contents, from, and the local address it arrived at (ICE matches on it).
    Packet(Vec<u8>, SocketAddr, SocketAddr),
}

struct Peer {
    id: u64,
    rtc: Rtc,
    what: Use,
    cid: Option<ChannelId>,
    created: Instant,
    connected: bool,
    queue: VecDeque<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    pump: bool,
    ended: bool,
}

/// The loop's inbox, and one UDP socket per LAN address, each with a thread handing what it
/// receives to the loop.
struct Loop {
    tx: Sender<Msg>,
    by_ip: HashMap<Ipv4Addr, SocketAddr>,
}

static LOOP: OnceLock<Mutex<Option<Loop>>> = OnceLock::new();
static PORT: OnceLock<u16> = OnceLock::new();

fn socks() -> &'static Mutex<HashMap<SocketAddr, Arc<UdpSocket>>> {
    static S: OnceLock<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// The LAN port the agent listens on: WebRTC uses the same number over UDP.
pub fn set_port(port: u16) {
    let _ = PORT.set(port);
}

/// Whether `ip` may be offered: a private IPv4 address (10/8, 172.16/12, 192.168/16).
pub fn offerable(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_private())
}

/// This machine's private IPv4 addresses: the only candidates offered, so the channel is
/// LAN-only by construction.
pub fn lan_addrs() -> Vec<Ipv4Addr> {
    let nets = sysinfo::Networks::new_with_refreshed_list();
    let mut v: Vec<Ipv4Addr> = nets
        .values()
        .flat_map(|d| d.ip_networks().iter().map(|n| n.addr).collect::<Vec<_>>())
        .filter(offerable)
        .filter_map(|a| match a {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The loop's inbox and a socket on each of `lan` (bound now if new): their addresses.
fn start(lan: &[Ipv4Addr]) -> Result<(Sender<Msg>, Vec<SocketAddr>), String> {
    let cell = LOOP.get_or_init(|| Mutex::new(None));
    let mut g = cell.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_none() {
        let (tx, rx) = mpsc::channel();
        let tx2 = tx.clone();
        std::thread::Builder::new().name("webrtc".into()).spawn(move || run(rx, tx2)).map_err(|e| e.to_string())?;
        *g = Some(Loop { tx, by_ip: HashMap::new() });
    }
    let l = g.as_mut().unwrap();
    let want = PORT.get().copied().unwrap_or(0);
    #[cfg(windows)]
    if want != 0 {
        crate::firewall::allow_webrtc(want);
    }
    for ip in lan {
        if l.by_ip.contains_key(ip) {
            continue;
        }
        let Ok(sock) = UdpSocket::bind((*ip, want)).or_else(|_| UdpSocket::bind((*ip, 0))) else { continue };
        let Ok(local) = sock.local_addr() else { continue };
        let sock = Arc::new(sock);
        l.by_ip.insert(*ip, local);
        socks().lock().unwrap().insert(local, sock.clone());
        let tx = l.tx.clone();
        let _ = std::thread::Builder::new().name("webrtc-udp".into()).spawn(move || {
            let mut buf = vec![0u8; 2048];
            loop {
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if tx.send(Msg::Packet(buf[..n].to_vec(), src, local)).is_err() {
                            return;
                        }
                    }
                    // Windows reports an ICMP port-unreachable from an earlier send as an error.
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        });
    }
    let addrs: Vec<SocketAddr> = lan.iter().filter_map(|ip| l.by_ip.get(ip).copied()).collect();
    if addrs.is_empty() {
        return Err("no UDP socket on a LAN address".into());
    }
    Ok((l.tx.clone(), addrs))
}

/// POST /shell/rtc?sid=: answer the browser's offer for shell `sid`. Returns the answer SDP.
pub fn answer(sid: &str, offer_sdp: &str) -> Result<String, (u16, String)> {
    if crate::gov::strict() {
        return Err((403, "strict governance: the shell stays on its approved route".into()));
    }
    if !crate::shell::exists(sid) {
        return Err((404, "no shell session".into()));
    }
    connect(offer_sdp, |_, _, _| Use::Shell(sid.to_string()))
}

/// POST /screen/rtc: answer the browser's offer for the live screen. Returns the answer SDP and
/// the lease the hub renews it by.
pub fn answer_screen(offer_sdp: &str, input: bool, actor: &str, desk: screen::Desk) -> Result<(String, String), (u16, String)> {
    if crate::gov::strict() {
        return Err((403, "strict governance: remote control stays on its approved route".into()));
    }
    let grant = screen::grant(input, actor)?;
    let key = grant.key.clone();
    let r = connect(offer_sdp, |id, tx, queued| {
        let (tx, queued) = (tx.clone(), queued.clone());
        Use::Screen(screen::work(grant, desk, move |b| {
            queued.fetch_add(b.len(), Ordering::Relaxed);
            tx.send(Msg::Out(id, b)).is_ok()
        }))
    });
    match r {
        Ok(sdp) => Ok((sdp, key)),
        Err(e) => {
            screen::end(&key);
            Err(e)
        }
    }
}

/// Answer an offer with this device's LAN addresses and hand the peer to the loop.
fn connect(offer_sdp: &str, what: impl FnOnce(u64, &Sender<Msg>, &Arc<AtomicUsize>) -> Use) -> Result<String, (u16, String)> {
    let lan = lan_addrs();
    if lan.is_empty() {
        return Err((409, "this device has no private LAN address".into()));
    }
    let offer = SdpOffer::from_sdp_string(offer_sdp).map_err(|e| (400, format!("bad offer: {e}")))?;
    let (tx, addrs) = start(&lan).map_err(|e| (500, e))?;
    let mut rtc = Rtc::builder()
        .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
        .set_ice_lite(true)
        .build(Instant::now());
    for a in &addrs {
        if let Ok(c) = Candidate::host(*a, "udp") {
            let _ = rtc.add_local_candidate(c);
        }
    }
    let ans = rtc.sdp_api().accept_offer(offer).map_err(|e| (400, format!("offer not accepted: {e}")))?;
    static N: AtomicU64 = AtomicU64::new(1);
    let (id, queued) = (N.fetch_add(1, Ordering::Relaxed), Arc::new(AtomicUsize::new(0)));
    let peer = Peer {
        id,
        rtc,
        what: what(id, &tx, &queued),
        cid: None,
        created: Instant::now(),
        connected: false,
        queue: VecDeque::new(),
        queued,
        stop: Arc::new(AtomicBool::new(false)),
        pump: false,
        ended: false,
    };
    tx.send(Msg::Peer(Box::new(peer))).map_err(|_| (500, "webrtc loop stopped".to_string()))?;
    Ok(ans.to_sdp_string())
}

/// Read shell output from `from` and hand it to the loop, keeping at most QUEUE_MAX in flight.
fn pump(id: u64, sid: String, mut from: usize, tx: Sender<Msg>, queued: Arc<AtomicUsize>, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        if queued.load(Ordering::Relaxed) > QUEUE_MAX {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let Some((bytes, ended)) = crate::shell::read_from(&sid, from, Duration::from_secs(5)) else {
            let _ = tx.send(Msg::Ended(id));
            return;
        };
        if !bytes.is_empty() {
            from += bytes.len();
            queued.fetch_add(bytes.len(), Ordering::Relaxed);
            if tx.send(Msg::Out(id, bytes)).is_err() {
                return;
            }
        }
        if ended {
            let _ = tx.send(Msg::Ended(id));
            return;
        }
    }
}

/// A text message from the browser: where to start the output, or a resize.
fn control(p: &mut Peer, text: &[u8], tx: &Sender<Msg>) {
    let sid = match &p.what {
        Use::Shell(sid) => sid.clone(),
        Use::Screen(w) => {
            if !screen::message(w, text) {
                p.rtc.disconnect();
            }
            return;
        }
    };
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(text) else { return };
    if let Some(from) = v.get("from").and_then(|f| f.as_u64()) {
        if !p.pump {
            p.pump = true;
            let (id, sid, tx, q, stop) = (p.id, sid.clone(), tx.clone(), p.queued.clone(), p.stop.clone());
            let _ = std::thread::Builder::new().name("webrtc-pump".into()).spawn(move || pump(id, sid, from as usize, tx, q, stop));
        }
    }
    if let (Some(c), Some(r)) = (v.get("cols").and_then(|x| x.as_u64()), v.get("rows").and_then(|x| x.as_u64())) {
        let _ = crate::shell::resize(&sid, c.clamp(1, 1000) as u16, r.clamp(1, 1000) as u16);
    }
}

/// Write what is queued while SCTP has room; then, once a shell has ended, say so.
fn flush(p: &mut Peer) {
    let Some(cid) = p.cid else { return };
    let Some(mut ch) = p.rtc.channel(cid) else { return };
    while let Some(front) = p.queue.front_mut() {
        if ch.buffered_amount() > SCTP_MAX {
            return;
        }
        let n = front.len().min(CHUNK);
        match ch.write(true, &front[..n]) {
            Ok(true) => {
                p.queued.fetch_sub(n, Ordering::Relaxed);
                if n == front.len() {
                    p.queue.pop_front();
                } else {
                    front.drain(..n);
                }
            }
            _ => return,
        }
    }
    if p.ended && matches!(ch.write(false, br#"{"ended":true}"#), Ok(true)) {
        p.ended = false;
    }
}

/// Drive one peer until it has nothing to do before its next timeout.
fn poll(p: &mut Peer, tx: &Sender<Msg>) -> Instant {
    loop {
        if !p.rtc.is_alive() {
            return Instant::now();
        }
        match p.rtc.poll_output() {
            Ok(Output::Transmit(t)) => {
                let sock = socks().lock().unwrap().get(&t.source).cloned();
                if let Some(sock) = sock {
                    let _ = sock.send_to(&t.contents, t.destination);
                }
            }
            Ok(Output::Timeout(t)) => return t,
            Ok(Output::Event(e)) => match e {
                Event::IceConnectionStateChange(IceConnectionState::Disconnected) => p.rtc.disconnect(),
                Event::Connected => p.connected = true,
                Event::ChannelOpen(cid, _) => {
                    p.cid = Some(cid);
                    let (kind, what) = match &p.what {
                        Use::Shell(_) => ("shell", "the shell is"),
                        Use::Screen(_) => ("screen", "remote control is"),
                    };
                    crate::monitor::record("the dashboard", kind, &format!("{what} connected straight over the LAN (WebRTC), not through the hub"), "", None, Duration::ZERO);
                }
                Event::ChannelData(d) => {
                    if d.binary {
                        if !matches!(&p.what, Use::Shell(sid) if crate::shell::input(sid, &d.data)) {
                            p.rtc.disconnect();
                        }
                    } else {
                        control(p, &d.data, tx);
                    }
                }
                Event::ChannelClose(_) => p.rtc.disconnect(),
                _ => {}
            },
            Err(_) => {
                p.rtc.disconnect();
                return Instant::now();
            }
        }
    }
}

fn run(rx: Receiver<Msg>, tx: Sender<Msg>) {
    let mut peers: Vec<Peer> = Vec::new();
    let mut next = Instant::now();
    loop {
        let first = if peers.is_empty() {
            match rx.recv() {
                Ok(m) => Some(m),
                Err(_) => return,
            }
        } else {
            rx.recv_timeout(next.saturating_duration_since(Instant::now())).ok()
        };
        // What arrived, and whatever else is already waiting.
        for m in first.into_iter().chain(std::iter::from_fn(|| rx.try_recv().ok())) {
            match m {
                Msg::Peer(p) => peers.push(*p),
                Msg::Out(id, b) => {
                    if let Some(p) = peers.iter_mut().find(|p| p.id == id) {
                        p.queue.push_back(b);
                    }
                }
                Msg::Ended(id) => {
                    if let Some(p) = peers.iter_mut().find(|p| p.id == id) {
                        p.ended = true;
                    }
                }
                Msg::Packet(data, source, destination) => {
                    let Ok(contents) = data.as_slice().try_into() else { continue };
                    let input = Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination, contents });
                    if let Some(p) = peers.iter_mut().find(|p| p.rtc.accepts(&input)) {
                        let _ = p.rtc.handle_input(input);
                    }
                }
            }
        }
        let now = Instant::now();
        for p in peers.iter_mut() {
            let _ = p.rtc.handle_input(Input::Timeout(now));
            if matches!(&p.what, Use::Screen(w) if !w.grant.live()) {
                p.rtc.disconnect();
            }
        }
        peers.retain(|p| {
            let keep = p.rtc.is_alive() && (p.connected || p.created.elapsed() < CONNECT_BY);
            if !keep {
                p.stop.store(true, Ordering::Relaxed);
            }
            keep
        });
        next = Instant::now() + Duration::from_millis(500);
        for p in peers.iter_mut() {
            // Write, send what that made, and again: SCTP frees room as packets go out.
            flush(p);
            poll(p, &tx);
            flush(p);
            next = next.min(poll(p, &tx));
        }
    }
}

#[cfg(test)]
mod tests;
