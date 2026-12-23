// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `itai socks <device>` (agent 3.45.0, hub 3.68.0): TCP connections a controller makes from
//! this device's network, for the SOCKS5 proxy it serves on its own computer.
//!
//! - `POST /socks/open?key=<sha256 hex>&minutes=`: from the hub, over the relay, once its tiers,
//!   deny-list and approval allowed it (`/m/socks`). `key` is the hash of a secret only the
//!   controller has. No capability exists for it, so LAN-direct and E2E1 cannot open one.
//! - `POST /socks/up?k=&seq=`, `GET /socks/down?k=&seq=&ack=`, `POST /socks/close?k=`: the
//!   traffic, only end to end (E2E1), with the secret itself. The hub cannot read it.
//!
//! Both directions are one byte stream of frames, cut into numbered chunks: a lost answer is
//! asked for again and a repeated chunk is dropped, so nothing is lost or doubled when the hub
//! restarts. Frame: type u8, connection u32, length u32 (big endian), then `length` bytes.
//! Each connection has a window in each direction, so one stalled download cannot fill memory.
//!
//! - `POST /socks/rtc?k=&stun=` (3.46.0): a WebRTC offer, answered with this device's. The same
//!   up and down calls then go straight between the two (`it-ai-p2p`), over the LAN or the internet,
//!   while `/socks/ping` keeps coming through the hub: the hub checks the controller's token on each,
//!   so a revoked one still ends the tunnel.
//!
//! This device's own loopback and link-local addresses (cloud metadata) are refused. A tunnel ends
//! at its time limit, or `IDLE` after its controller was last heard through the hub (it is always asking).
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const OPEN: u8 = 1;
pub const DATA: u8 = 2;
pub const EOF: u8 = 3;
pub const RESET: u8 = 4;
pub const WINDOW: u8 = 5;

/// `it_ai_p2p::Request::op`.
pub const UP: u8 = 1;
pub const DOWN: u8 = 2;

/// Bytes in flight per connection and direction before the other end must acknowledge.
pub const WINDOW_BYTES: usize = 1 << 20;
const CHUNK: usize = 1 << 20;
const POLL: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_secs(120);
const CONNECT: Duration = Duration::from_secs(10);
const MAX_TUNNELS: usize = 8;
const MAX_STREAMS: usize = 256;
/// Read from the network but not yet taken by the controller, for a whole tunnel.
const MAX_QUEUED: usize = 32 << 20;
const MAX_FRAME: usize = 1 << 20;

/// SOCKS5 reply codes, carried in a `RESET` that answers an `OPEN`.
const NOT_ALLOWED: u8 = 2;
const UNREACHABLE: u8 = 4;
const REFUSED: u8 = 5;
const TIMED_OUT: u8 = 6;

#[derive(Default)]
struct Out {
    pending: Vec<u8>,
    chunks: BTreeMap<u64, Vec<u8>>,
    next: u64,
}

impl Out {
    fn queued(&self) -> usize {
        self.pending.len() + self.chunks.values().map(Vec::len).sum::<usize>()
    }
}

#[derive(Default)]
struct Up {
    next: u64,
    held: BTreeMap<u64, Vec<u8>>,
    partial: Vec<u8>,
}

struct Stream {
    /// To the thread that connects and then writes; None is the controller's end of data.
    tx: mpsc::Sender<Option<Vec<u8>>>,
    queued: AtomicUsize,
    credit: Mutex<usize>,
    credit_cv: Condvar,
    sock: Mutex<Option<TcpStream>>,
    dead: AtomicBool,
    halves: AtomicUsize,
}

pub struct Tunnel {
    ends: Instant,
    last: Mutex<Instant>,
    out: Mutex<Out>,
    out_cv: Condvar,
    up: Mutex<Up>,
    streams: Mutex<HashMap<u32, Arc<Stream>>>,
    closed: AtomicBool,
    /// Counts direct links; only the newest is served.
    links: AtomicUsize,
    allow_loopback: bool,
}

fn tunnels() -> &'static Mutex<HashMap<String, Arc<Tunnel>>> {
    static T: OnceLock<Mutex<HashMap<String, Arc<Tunnel>>>> = OnceLock::new();
    T.get_or_init(Default::default)
}

/// Only what a controller may reach through this device.
fn allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => !(v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.octets()[0] == 0 || v.is_multicast() || v.is_broadcast()),
        IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => allowed(IpAddr::V4(m)),
            // `::a.b.c.d` (deprecated) and the NAT64 prefix can also carry an IPv4 address.
            None if v.segments()[..6] == [0; 6] => false,
            None if v.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] => {
                let o = v.octets();
                allowed(IpAddr::V4([o[12], o[13], o[14], o[15]].into()))
            }
            None => !(v.is_multicast() || (v.segments()[0] & 0xffc0) == 0xfe80),
        },
    }
}

fn dial(dest: &str, any: bool) -> Result<TcpStream, u8> {
    let mut addrs: Vec<SocketAddr> = dest.to_socket_addrs().map_err(|_| UNREACHABLE)?.collect();
    if addrs.is_empty() {
        return Err(UNREACHABLE);
    }
    addrs.retain(|a| any || allowed(a.ip()));
    if addrs.is_empty() {
        return Err(NOT_ALLOWED);
    }
    // A device with a half-working IPv6 would otherwise wait it out on every connection.
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut code = UNREACHABLE;
    for a in addrs.iter().take(4) {
        match TcpStream::connect_timeout(a, CONNECT) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => {
                code = match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => REFUSED,
                    std::io::ErrorKind::TimedOut => TIMED_OUT,
                    _ => UNREACHABLE,
                }
            }
        }
    }
    Err(code)
}

impl Tunnel {
    fn new(life: Duration) -> Arc<Tunnel> {
        Arc::new(Tunnel {
            ends: Instant::now() + life,
            last: Mutex::new(Instant::now()),
            out: Mutex::default(),
            out_cv: Condvar::new(),
            up: Mutex::default(),
            streams: Mutex::default(),
            closed: AtomicBool::new(false),
            links: AtomicUsize::new(0),
            allow_loopback: false,
        })
    }

    fn over(&self) -> bool {
        self.closed.load(Ordering::Relaxed) || Instant::now() >= self.ends || self.last.lock().unwrap().elapsed() >= IDLE
    }

    fn touch(&self) {
        *self.last.lock().unwrap() = Instant::now();
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        for (_, s) in self.streams.lock().unwrap().drain() {
            s.kill();
        }
        self.out_cv.notify_all();
    }

    fn send(&self, kind: u8, id: u32, data: &[u8]) {
        let mut o = self.out.lock().unwrap();
        o.pending.push(kind);
        o.pending.extend_from_slice(&id.to_be_bytes());
        o.pending.extend_from_slice(&(data.len() as u32).to_be_bytes());
        o.pending.extend_from_slice(data);
        self.out_cv.notify_all();
    }

    /// Chunk `seq` of what goes to the controller, waiting up to `wait` for it. `ack`: every chunk
    /// below it has arrived. Ok(None): nothing yet. Err: that chunk is gone (acknowledged).
    fn down(&self, seq: u64, ack: u64, wait: Duration) -> Result<Option<Vec<u8>>, ()> {
        let until = Instant::now() + wait;
        let mut o = self.out.lock().unwrap();
        o.chunks.retain(|k, _| *k >= ack);
        self.out_cv.notify_all();
        loop {
            if let Some(c) = o.chunks.get(&seq) {
                return Ok(Some(c.clone()));
            }
            if seq < o.next {
                return Err(());
            }
            if seq == o.next && !o.pending.is_empty() && o.chunks.len() < 16 {
                let rest = if o.pending.len() > CHUNK { o.pending.split_off(CHUNK) } else { Vec::new() };
                let c = std::mem::replace(&mut o.pending, rest);
                o.chunks.insert(seq, c.clone());
                o.next += 1;
                self.out_cv.notify_all();
                return Ok(Some(c));
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || self.closed.load(Ordering::Relaxed) {
                return Ok(None);
            }
            o = self.out_cv.wait_timeout(o, left).unwrap().0;
        }
    }

    /// Chunk `seq` from the controller; frames run in order whatever order the chunks arrive in.
    fn up(self: &Arc<Self>, seq: u64, body: Vec<u8>) -> Result<(), &'static str> {
        let mut u = self.up.lock().unwrap();
        if seq < u.next {
            return Ok(());
        }
        if seq > u.next + 16 {
            return Err("too far ahead");
        }
        u.held.insert(seq, body);
        let next = &mut u.next.clone();
        while let Some(b) = u.held.remove(next) {
            *next += 1;
            u.partial.extend_from_slice(&b);
        }
        u.next = *next;
        let buf = std::mem::take(&mut u.partial);
        let mut at = 0;
        while buf.len() - at >= 9 {
            let id = u32::from_be_bytes(buf[at + 1..at + 5].try_into().unwrap());
            let len = u32::from_be_bytes(buf[at + 5..at + 9].try_into().unwrap()) as usize;
            if len > MAX_FRAME {
                self.close();
                return Err("bad frame");
            }
            if buf.len() - at < 9 + len {
                break;
            }
            self.frame(buf[at], id, &buf[at + 9..at + 9 + len]);
            at += 9 + len;
        }
        u.partial = buf[at..].to_vec();
        Ok(())
    }

    /// One call from the controller, whichever way it came: (status, body).
    fn serve(self: &Arc<Self>, op: u8, seq: u64, ack: u64, body: Vec<u8>) -> (u16, Vec<u8>) {
        if self.over() {
            return (410, b"this proxy has ended".to_vec());
        }
        match op {
            UP => match self.up(seq, body) {
                Ok(()) => (204, Vec::new()),
                Err(e) => (409, e.as_bytes().to_vec()),
            },
            DOWN => match self.down(seq, ack, POLL) {
                Ok(Some(b)) => (200, b),
                Ok(None) => (204, Vec::new()),
                Err(()) => (409, b"already acknowledged".to_vec()),
            },
            _ => (404, Vec::new()),
        }
    }

    /// Answer the controller's offer of a direct link, which then serves this tunnel alone.
    fn link(self: &Arc<Self>, offer: &str, stun: &str) -> Result<String, String> {
        let mine = self.links.fetch_add(1, Ordering::SeqCst) + 1;
        let (t, k) = (self.clone(), self.clone());
        let handler = Arc::new(move |r: it_ai_p2p::Request| t.serve(r.op, r.seq, r.ack, r.body));
        it_ai_p2p::answer(offer, Some(stun).filter(|s| !s.is_empty()), handler, move || !k.over() && k.links.load(Ordering::SeqCst) == mine)
    }

    fn frame(self: &Arc<Self>, kind: u8, id: u32, data: &[u8]) {
        if kind == OPEN {
            return self.open(id, String::from_utf8_lossy(data).into_owned());
        }
        let Some(s) = self.streams.lock().unwrap().get(&id).cloned() else { return };
        match kind {
            DATA => {
                if s.queued.fetch_add(data.len(), Ordering::Relaxed) + data.len() > WINDOW_BYTES + MAX_FRAME {
                    return self.reset(id, 1);
                }
                let _ = s.tx.send(Some(data.to_vec()));
            }
            EOF => {
                let _ = s.tx.send(None);
            }
            WINDOW => {
                if let Ok(n) = data.try_into().map(u32::from_be_bytes) {
                    let mut c = s.credit.lock().unwrap();
                    *c = (*c + n as usize).min(WINDOW_BYTES);
                    s.credit_cv.notify_all();
                }
            }
            RESET => self.drop_stream(id),
            _ => {}
        }
    }

    fn drop_stream(&self, id: u32) {
        if let Some(s) = self.streams.lock().unwrap().remove(&id) {
            s.kill();
        }
    }

    fn reset(&self, id: u32, code: u8) {
        if self.streams.lock().unwrap().contains_key(&id) {
            self.drop_stream(id);
            self.send(RESET, id, &[code]);
        }
    }

    /// One direction finished in order; the connection goes when both have.
    fn half_done(&self, id: u32, s: &Stream) {
        if s.halves.fetch_add(1, Ordering::SeqCst) == 1 {
            self.drop_stream(id);
        }
    }

    fn open(self: &Arc<Self>, id: u32, dest: String) {
        let (tx, rx) = mpsc::channel();
        let s = Arc::new(Stream {
            tx,
            queued: AtomicUsize::new(0),
            credit: Mutex::new(WINDOW_BYTES),
            credit_cv: Condvar::new(),
            sock: Mutex::new(None),
            dead: AtomicBool::new(false),
            halves: AtomicUsize::new(0),
        });
        {
            let mut m = self.streams.lock().unwrap();
            if self.closed.load(Ordering::Relaxed) || m.contains_key(&id) {
                return;
            }
            if m.len() >= MAX_STREAMS {
                drop(m);
                return self.send(RESET, id, &[1]);
            }
            m.insert(id, s.clone());
        }
        let t = self.clone();
        std::thread::spawn(move || {
            let sock = match dial(&dest, t.allow_loopback) {
                Ok(k) => k,
                Err(code) => return t.reset(id, code),
            };
            let (Ok(r), Ok(k)) = (sock.try_clone(), sock.try_clone()) else { return t.reset(id, 1) };
            *s.sock.lock().unwrap() = Some(k);
            if s.dead.load(Ordering::SeqCst) {
                return s.kill();
            }
            t.send(OPEN, id, &[]);
            let (t2, s2) = (t.clone(), s.clone());
            std::thread::spawn(move || t2.read_loop(id, &s2, r));
            t.write_loop(id, &s, sock, rx);
        });
    }

    fn write_loop(&self, id: u32, s: &Stream, mut sock: TcpStream, rx: mpsc::Receiver<Option<Vec<u8>>>) {
        let mut owed = 0usize;
        while !s.dead.load(Ordering::Relaxed) {
            match rx.recv_timeout(Duration::from_secs(5)) {
                Ok(Some(b)) => {
                    if sock.write_all(&b).is_err() {
                        return self.reset(id, 1);
                    }
                    s.queued.fetch_sub(b.len(), Ordering::Relaxed);
                    owed += b.len();
                    if owed >= WINDOW_BYTES / 4 {
                        self.send(WINDOW, id, &(owed as u32).to_be_bytes());
                        owed = 0;
                    }
                }
                Ok(None) => {
                    let _ = sock.shutdown(Shutdown::Write);
                    return self.half_done(id, s);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return,
            }
        }
    }

    fn read_loop(&self, id: u32, s: &Stream, mut sock: TcpStream) {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            // Room for it at the controller, then in this tunnel's own queue.
            let room = {
                let mut c = s.credit.lock().unwrap();
                while *c == 0 && !s.dead.load(Ordering::Relaxed) {
                    c = s.credit_cv.wait_timeout(c, Duration::from_secs(5)).unwrap().0;
                }
                (*c).min(buf.len())
            };
            {
                let mut o = self.out.lock().unwrap();
                while o.queued() > MAX_QUEUED && !s.dead.load(Ordering::Relaxed) {
                    o = self.out_cv.wait_timeout(o, Duration::from_secs(5)).unwrap().0;
                }
            }
            if s.dead.load(Ordering::Relaxed) {
                return;
            }
            match sock.read(&mut buf[..room]) {
                Ok(0) => {
                    self.send(EOF, id, &[]);
                    return self.half_done(id, s);
                }
                Ok(n) => {
                    *s.credit.lock().unwrap() -= n;
                    self.send(DATA, id, &buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return self.reset(id, 1),
            }
        }
    }
}

impl Stream {
    fn kill(&self) {
        self.dead.store(true, Ordering::SeqCst);
        if let Some(k) = self.sock.lock().unwrap().take() {
            let _ = k.shutdown(Shutdown::Both);
        }
        self.credit_cv.notify_all();
    }
}

/// `POST /socks/open`. Opening the same key again keeps the tunnel there is.
pub fn open(key: &str, minutes: u64) -> Result<(), (u16, &'static str)> {
    if key.len() != 64 || !key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err((400, "bad key"));
    }
    let life = Duration::from_secs(minutes.clamp(5, 720) * 60);
    let mut m = tunnels().lock().unwrap();
    if m.get(key).is_some_and(|t| !t.over()) {
        return Ok(());
    }
    m.retain(|_, t| {
        let keep = !t.over();
        if !keep {
            t.close();
        }
        keep
    });
    if m.len() >= MAX_TUNNELS {
        return Err((429, "this device already serves its limit of proxies"));
    }
    let t = Tunnel::new(life);
    m.insert(key.to_string(), t.clone());
    let key = key.to_string();
    std::thread::spawn(move || {
        while !t.over() {
            std::thread::sleep(Duration::from_secs(5));
        }
        t.close();
        let mut m = tunnels().lock().unwrap();
        if m.get(&key).is_some_and(|x| Arc::ptr_eq(x, &t)) {
            m.remove(&key);
        }
    });
    Ok(())
}

/// The open tunnel whose secret this is.
fn find(secret: &str) -> Option<Arc<Tunnel>> {
    tunnels().lock().unwrap().get(&it_ai_crypto::sha256_hex(secret.as_bytes())).filter(|t| !t.over()).cloned()
}

/// A call that came through the hub: (status, body). 410: no such tunnel (any more).
pub fn call(path: &str, secret: &str, seq: u64, ack: u64, stun: &str, body: impl FnOnce() -> Vec<u8>) -> (u16, Vec<u8>) {
    let Some(t) = find(secret) else { return (410, b"this proxy has ended".to_vec()) };
    t.touch();
    match path {
        "/socks/up" => t.serve(UP, seq, ack, body()),
        "/socks/down" => t.serve(DOWN, seq, ack, Vec::new()),
        "/socks/ping" => (204, Vec::new()),
        "/socks/rtc" => match t.link(&String::from_utf8_lossy(&body()), stun) {
            Ok(sdp) => (200, sdp.into_bytes()),
            Err(e) => (409, e.into_bytes()),
        },
        "/socks/close" => {
            t.close();
            (204, Vec::new())
        }
        _ => (404, Vec::new()),
    }
}

#[cfg(test)]
mod tests;
