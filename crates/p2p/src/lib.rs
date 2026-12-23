// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! A direct link between a controller and a device (3.46.0), for `itai socks`: requests and answers
//! over a WebRTC data channel (ICE, DTLS, SCTP over UDP), the shortest way there is, straight over a
//! LAN or through the two routers between them.
//!
//! The offer and the answer cross end to end sealed (E2E1), so each end knows the other's DTLS
//! fingerprint from a source the hub cannot alter, and the hub learns neither address from them.
//! `stun` is a server that says what address our packets come from (the hub's own UDP port); without
//! one only a LAN, or a device with a public address, is reached.
//!
//! One message is `request id u32 | last u8 | piece`, at most `PIECE` bytes (`last` 2: goodbye). A request, once whole, is
//! `op u8 | seq u64 | ack u64 | body`; its answer `status u16 | body`. The caller must be able to
//! repeat a request elsewhere: a link can end at any time.
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer};
use str0m::channel::ChannelId;
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

/// In place of `last`: the sender has closed the link.
const BYE: u8 = 2;
const PIECE: usize = 16 * 1024;
const SCTP_MAX: usize = 2 * 1024 * 1024;
const MAX_MESSAGE: usize = 4 * 1024 * 1024;
const MAX_OPEN: usize = 32;
const CONNECT_BY: Duration = Duration::from_secs(15);
/// Both ends probe the path every few seconds, so this long without a packet means it is gone.
const SILENT: Duration = Duration::from_secs(8);
const STUN_WAIT: Duration = Duration::from_millis(1200);
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub op: u8,
    pub seq: u64,
    pub ack: u64,
    pub body: Vec<u8>,
}

/// None: the link ended before the answer.
pub type Answer = Option<(u16, Vec<u8>)>;
pub type Reply = Box<dyn FnOnce(Answer) + Send>;
/// What the device does with a request; runs on its own thread, so it may wait.
pub type Handler = Arc<dyn Fn(Request) -> (u16, Vec<u8>) + Send + Sync>;

enum Msg {
    Packet(Vec<u8>, SocketAddr, SocketAddr),
    Call(Request, Reply),
    Answer(u32, u16, Vec<u8>),
    Stop,
}

/// Addresses worth trying: any but loopback, link-local and the like.
fn usable(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_multicast() || v.is_broadcast()),
        // Global addresses only: a private IPv6 network has private IPv4 too.
        IpAddr::V6(v) => v.segments()[0] & 0xe000 == 0x2000,
    }
}

/// `target` is on a network of ours, or at least a private one: the link stays off the internet.
pub fn is_lan(a: &SocketAddr) -> bool {
    match a.ip() {
        IpAddr::V4(v) => v.is_private() || v.is_loopback(),
        IpAddr::V6(v) => v.is_loopback(),
    }
}

/// A STUN binding request (RFC 5389) with transaction `id`.
fn stun_request(id: &[u8; 12]) -> Vec<u8> {
    let mut p = vec![0, 1, 0, 0];
    p.extend(COOKIE);
    p.extend(id);
    p
}

/// The address a STUN server saw, from its answer to transaction `id`.
fn stun_answer(p: &[u8], id: &[u8; 12]) -> Option<SocketAddr> {
    if p.len() < 20 || p[..2] != [1, 1] || p[4..8] != COOKIE || p[8..20] != *id {
        return None;
    }
    let mut at = 20;
    while at + 4 <= p.len() {
        let (kind, n) = (u16::from_be_bytes([p[at], p[at + 1]]), u16::from_be_bytes([p[at + 2], p[at + 3]]) as usize);
        let v = p.get(at + 4..at + 4 + n)?;
        // XOR-MAPPED-ADDRESS, IPv4.
        if kind == 0x20 && n >= 8 && v[1] == 1 {
            let port = u16::from_be_bytes([v[2] ^ COOKIE[0], v[3] ^ COOKIE[1]]);
            let ip: Vec<u8> = (0..4).map(|i| v[4 + i] ^ COOKIE[i]).collect();
            return Some(SocketAddr::from((Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]), port)));
        }
        at += 4 + n.div_ceil(4) * 4;
    }
    None
}

struct Socket {
    local: SocketAddr,
    sock: Arc<UdpSocket>,
}

/// A socket on each of this machine's addresses, and the address each has on the internet.
fn gather(stun: Option<&str>) -> Result<(Vec<Socket>, Vec<Candidate>), String> {
    let mut ips: Vec<IpAddr> = if_addrs::get_if_addrs().map_err(|e| e.to_string())?.into_iter().map(|i| i.ip()).filter(usable).collect();
    ips.sort();
    ips.dedup();
    let socks: Vec<Socket> = ips
        .into_iter()
        .take(12)
        .filter_map(|ip| {
            let sock = UdpSocket::bind((ip, 0)).ok()?;
            Some(Socket { local: sock.local_addr().ok()?, sock: Arc::new(sock) })
        })
        .collect();
    if socks.is_empty() {
        return Err("no usable network address".into());
    }
    let mut cands: Vec<Candidate> = socks.iter().filter_map(|s| Candidate::host(s.local, "udp").ok()).collect();
    if let Some(server) = stun.and_then(|s| s.to_socket_addrs().ok()).and_then(|mut a| a.find(SocketAddr::is_ipv4)) {
        let id: [u8; 12] = it_ai_crypto::random_bytes::<12>().map_err(|e| e.to_string())?;
        let v4: Vec<&Socket> = socks.iter().filter(|s| s.local.is_ipv4()).collect();
        let mut seen: HashMap<SocketAddr, SocketAddr> = HashMap::new();
        let until = Instant::now() + STUN_WAIT;
        let (mut resend, mut first) = (Instant::now(), None::<Instant>);
        let mut buf = [0u8; 512];
        for s in &v4 {
            let _ = s.sock.set_nonblocking(true);
        }
        // Until every socket has its answer, or a little after the first (others may have no way out).
        while Instant::now() < until && seen.len() < v4.len() && first.is_none_or(|t| t.elapsed() < Duration::from_millis(250)) {
            if Instant::now() >= resend {
                resend = Instant::now() + Duration::from_millis(300);
                for s in v4.iter().filter(|s| !seen.contains_key(&s.local)) {
                    let _ = s.sock.send_to(&stun_request(&id), server);
                }
            }
            for s in &v4 {
                while let Ok((n, from)) = s.sock.recv_from(&mut buf) {
                    if from == server {
                        if let Some(a) = stun_answer(&buf[..n], &id) {
                            seen.insert(s.local, a);
                            first.get_or_insert(Instant::now());
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        for (local, public) in seen {
            if public != local {
                cands.extend(Candidate::server_reflexive(public, local, "udp").ok());
            }
        }
    }
    for s in &socks {
        let _ = s.sock.set_nonblocking(false);
        // So a reader notices that its link has ended.
        let _ = s.sock.set_read_timeout(Some(Duration::from_secs(1)));
    }
    Ok((socks, cands))
}

fn rtc(cands: &[Candidate]) -> Rtc {
    let mut r = Rtc::builder()
        .set_crypto_provider(Arc::new(str0m::crypto::from_feature_flags()))
        .set_sctp_max_buffered_amount(SCTP_MAX)
        .build(Instant::now());
    for c in cands {
        let _ = r.add_local_candidate(c.clone());
    }
    r
}

#[derive(Default)]
struct Shared {
    up: AtomicBool,
    over: AtomicBool,
    peer: Mutex<Option<SocketAddr>>,
}

/// The controller's end, once the device has answered.
#[derive(Clone)]
pub struct Link {
    tx: Sender<Msg>,
    s: Arc<Shared>,
}

/// The controller's end before that.
pub struct Offer {
    rtc: Rtc,
    pending: str0m::change::SdpPendingOffer,
    socks: Vec<Socket>,
    pub sdp: String,
}

/// Offer a link. Blocks for up to about a second while it asks `stun`.
pub fn offer(stun: Option<&str>) -> Result<Offer, String> {
    let (socks, cands) = gather(stun)?;
    let mut r = rtc(&cands);
    let mut api = r.sdp_api();
    api.add_channel("itai".into());
    let (o, pending) = api.apply().ok_or("no offer")?;
    Ok(Offer { rtc: r, pending, socks, sdp: o.to_sdp_string() })
}

impl Offer {
    pub fn accept(mut self, answer: &str) -> Result<Link, String> {
        let a = SdpAnswer::from_sdp_string(answer).map_err(|e| e.to_string())?;
        self.rtc.sdp_api().accept_answer(self.pending, a).map_err(|e| e.to_string())?;
        start(self.rtc, self.socks, None)
    }
}

/// Answer `offer`, serving what then arrives with `handler`. The link is also over once `keep` is
/// false. Returns the answer.
pub fn answer(offer: &str, stun: Option<&str>, handler: Handler, keep: impl Fn() -> bool + Send + 'static) -> Result<String, String> {
    let o = SdpOffer::from_sdp_string(offer).map_err(|e| format!("bad offer: {e}"))?;
    let (socks, cands) = gather(stun)?;
    let mut r = rtc(&cands);
    let a = r.sdp_api().accept_offer(o).map_err(|e| format!("offer not accepted: {e}"))?;
    let link = start(r, socks, Some(handler))?;
    std::thread::spawn(move || {
        while !link.is_over() {
            if !keep() {
                link.close();
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    Ok(a.to_sdp_string())
}

impl Link {
    pub fn is_up(&self) -> bool {
        self.s.up.load(Ordering::Relaxed) && !self.is_over()
    }
    pub fn is_over(&self) -> bool {
        self.s.over.load(Ordering::Relaxed)
    }
    /// Where the other end is.
    pub fn peer(&self) -> Option<SocketAddr> {
        *self.s.peer.lock().unwrap()
    }
    pub fn close(&self) {
        let _ = self.tx.send(Msg::Stop);
    }
    pub fn call(&self, r: Request, reply: Reply) {
        if let Err(mpsc::SendError(Msg::Call(_, reply))) = self.tx.send(Msg::Call(r, reply)) {
            reply(None);
        }
    }
}

fn start(rtc: Rtc, socks: Vec<Socket>, handler: Option<Handler>) -> Result<Link, String> {
    let (tx, rx) = mpsc::channel();
    let s = Arc::new(Shared::default());
    for k in &socks {
        let (sock, local, tx, s) = (k.sock.clone(), k.local, tx.clone(), s.clone());
        std::thread::Builder::new()
            .name("p2p-udp".into())
            .spawn(move || {
                let mut buf = vec![0u8; 2048];
                while !s.over.load(Ordering::Relaxed) {
                    match sock.recv_from(&mut buf) {
                        Ok((n, src)) => {
                            if tx.send(Msg::Packet(buf[..n].to_vec(), src, local)).is_err() {
                                return;
                            }
                        }
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                        // Windows reports an ICMP port-unreachable from an earlier send as an error.
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
            .map_err(|e| e.to_string())?;
    }
    let link = Link { tx: tx.clone(), s: s.clone() };
    let e = End { rtc, socks, handler, s, cid: None, queue: VecDeque::new(), parts: HashMap::new(), waiting: HashMap::new(), next: 0, busy: 0, peer_out: None };
    std::thread::Builder::new().name("p2p".into()).spawn(move || run(e, rx, tx)).map_err(|e| e.to_string())?;
    Ok(link)
}

struct End {
    rtc: Rtc,
    socks: Vec<Socket>,
    handler: Option<Handler>,
    s: Arc<Shared>,
    cid: Option<ChannelId>,
    /// Whole messages, and how much of each is sent.
    queue: VecDeque<(u32, Vec<u8>, usize)>,
    parts: HashMap<u32, Vec<u8>>,
    waiting: HashMap<u32, Reply>,
    next: u32,
    busy: usize,
    peer_out: Option<SocketAddr>,
}

impl End {
    /// One piece of each queued message in turn, so a small one is not stuck behind a large one.
    fn flush(&mut self) {
        let Some(mut ch) = self.cid.and_then(|c| self.rtc.channel(c)) else { return };
        while let Some((id, m, at)) = self.queue.front_mut() {
            if ch.buffered_amount() + PIECE > SCTP_MAX {
                return;
            }
            let n = (m.len() - *at).min(PIECE - 5);
            let last = *at + n == m.len();
            let mut p = Vec::with_capacity(n + 5);
            p.extend_from_slice(&id.to_be_bytes());
            p.push(last as u8);
            p.extend_from_slice(&m[*at..*at + n]);
            if !matches!(ch.write(true, &p), Ok(true)) {
                return;
            }
            *at += n;
            let q = self.queue.pop_front().unwrap();
            if !last {
                self.queue.push_back(q);
            }
        }
    }

    fn piece(&mut self, d: &[u8], tx: &Sender<Msg>) {
        if d.len() < 5 {
            return self.rtc.disconnect();
        }
        if d[4] == BYE {
            return self.rtc.disconnect();
        }
        let id = u32::from_be_bytes(d[..4].try_into().unwrap());
        let m = self.parts.entry(id).or_default();
        m.extend_from_slice(&d[5..]);
        if m.len() > MAX_MESSAGE || self.parts.len() > MAX_OPEN {
            return self.rtc.disconnect();
        }
        if d[4] == 0 {
            return;
        }
        let m = self.parts.remove(&id).unwrap_or_default();
        match &self.handler {
            None => {
                if let Some(r) = self.waiting.remove(&id) {
                    r((m.len() >= 2).then(|| (u16::from_be_bytes([m[0], m[1]]), m[2..].to_vec())));
                }
            }
            Some(h) => {
                if m.len() < 17 || self.busy >= MAX_OPEN {
                    return self.rtc.disconnect();
                }
                self.busy += 1;
                let n = |i: usize| u64::from_be_bytes(m[i..i + 8].try_into().unwrap());
                let r = Request { op: m[0], seq: n(1), ack: n(9), body: m[17..].to_vec() };
                let (h, tx) = (h.clone(), tx.clone());
                std::thread::spawn(move || {
                    let (st, b) = h(r);
                    let _ = tx.send(Msg::Answer(id, st, b));
                });
            }
        }
    }

    fn poll(&mut self, tx: &Sender<Msg>) -> Instant {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Transmit(t)) => {
                    if let Some(s) = self.socks.iter().find(|s| s.local == t.source) {
                        let _ = s.sock.send_to(&t.contents, t.destination);
                    }
                    if self.cid.is_some() && t.contents.first().is_some_and(|b| (20..64).contains(b)) && self.peer_out != Some(t.destination) {
                        self.peer_out = Some(t.destination);
                        *self.s.peer.lock().unwrap() = self.peer_out;
                    }
                }
                Ok(Output::Timeout(t)) => return t,
                Ok(Output::Event(e)) => match e {
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) | Event::ChannelClose(_) => self.rtc.disconnect(),
                    Event::ChannelOpen(c, _) => {
                        self.cid = Some(c);
                        self.s.up.store(true, Ordering::Relaxed);
                    }
                    Event::ChannelData(d) => self.piece(&d.data, tx),
                    _ => {}
                },
                Err(_) => {
                    self.rtc.disconnect();
                    return Instant::now();
                }
            }
            if !self.rtc.is_alive() {
                return Instant::now();
            }
        }
    }
}

fn run(mut e: End, rx: Receiver<Msg>, tx: Sender<Msg>) {
    let made = Instant::now();
    let mut heard = made;
    let mut next = Instant::now();
    'link: while e.rtc.is_alive() && if e.cid.is_some() { heard.elapsed() < SILENT } else { made.elapsed() < CONNECT_BY } {
        let first = rx.recv_timeout(next.saturating_duration_since(Instant::now()).min(Duration::from_millis(500))).ok();
        let mut n = 0;
        for m in first.into_iter().chain(std::iter::from_fn(|| rx.try_recv().ok())) {
            match m {
                Msg::Packet(data, source, destination) => {
                    let Ok(contents) = data.as_slice().try_into() else { continue };
                    let i = Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination, contents });
                    if e.rtc.accepts(&i) {
                        heard = Instant::now();
                        if e.rtc.handle_input(i).is_err() {
                            e.rtc.disconnect();
                        }
                    }
                    // str0m hands out what one packet made before it takes the next.
                    e.poll(&tx);
                }
                Msg::Call(r, reply) => {
                    let mut m = vec![r.op];
                    m.extend_from_slice(&r.seq.to_be_bytes());
                    m.extend_from_slice(&r.ack.to_be_bytes());
                    m.extend_from_slice(&r.body);
                    e.next = e.next.wrapping_add(1);
                    e.waiting.insert(e.next, reply);
                    e.queue.push_back((e.next, m, 0));
                }
                Msg::Answer(id, st, b) => {
                    e.busy -= 1;
                    let mut m = st.to_be_bytes().to_vec();
                    m.extend_from_slice(&b);
                    e.queue.push_back((id, m, 0));
                }
                Msg::Stop => break 'link,
            }
            n += 1;
            if n > 256 {
                break;
            }
        }
        let _ = e.rtc.handle_input(Input::Timeout(Instant::now()));
        e.flush();
        e.poll(&tx);
        e.flush();
        next = e.poll(&tx);
    }
    e.s.over.store(true, Ordering::Relaxed);
    // Tell the other end, which otherwise waits `SILENT`.
    if let Some(mut ch) = e.cid.filter(|_| e.rtc.is_alive()).and_then(|c| e.rtc.channel(c)) {
        let _ = ch.write(true, &[0, 0, 0, 0, BYE]);
        e.poll(&tx);
    }
    for (_, r) in e.waiting.drain() {
        r(None);
    }
    for m in rx.try_iter() {
        if let Msg::Call(_, r) = m {
            r(None);
        }
    }
}

#[cfg(test)]
mod tests;
