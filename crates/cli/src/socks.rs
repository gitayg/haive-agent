// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// `itai socks <device>` — a SOCKS5 proxy on 127.0.0.1 whose connections are made by the device
// (agent 3.45.0, hub 3.68.0). The hub authorizes it once (`POST /m/socks`: tiers, deny-list,
// approval) for the hash of a secret made here; the traffic then goes end to end (E2E1), so the
// hub relays it without being able to read it, names included.
//
// Where the two networks allow it (3.46.0) the traffic leaves the hub out and goes straight to the
// device (`it-ai-p2p`); every call can be repeated the other way, so changing over loses nothing.
//
// The wire format is the agent's `socks.rs`: one stream of frames each way, cut into numbered
// chunks, each sent (or asked for) again until it is answered. A few run at once, so a round trip
// to the device is not the speed limit.
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::time::{Duration, Instant};

use it_ai_direct::e2e::{Device, Failed};
use it_ai_direct::op::urlencode;
use it_ai_direct::{Controller, Op};
use it_ai_p2p::{Link, Request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, Semaphore};

use crate::Opts;

type R = Result<(), Box<dyn std::error::Error>>;

const OPEN: u8 = 1;
const DATA: u8 = 2;
const EOF: u8 = 3;
const RESET: u8 = 4;
const WINDOW: u8 = 5;
const WINDOW_BYTES: usize = 1 << 20;
const CHUNK: usize = 1 << 20;
/// How long the hub or the device may be unreachable (the device drops the proxy after 2 min).
const GIVE_UP: Duration = Duration::from_secs(110);

enum Msg {
    Opened,
    Data(Vec<u8>),
    Eof,
    Reset(u8),
}

struct Conn {
    tx: mpsc::UnboundedSender<Msg>,
    credit: Rc<Semaphore>,
}

#[derive(Default)]
struct Mux {
    out: RefCell<Vec<u8>>,
    out_ready: Notify,
    up_seq: Cell<u64>,
    down_claimed: Cell<u64>,
    down_next: Cell<u64>,
    early: RefCell<BTreeMap<u64, Vec<u8>>>,
    partial: RefCell<Vec<u8>>,
    conns: RefCell<HashMap<u32, Conn>>,
    next_id: Cell<u32>,
}

impl Mux {
    fn send(&self, kind: u8, id: u32, data: &[u8]) {
        let mut o = self.out.borrow_mut();
        o.push(kind);
        o.extend_from_slice(&id.to_be_bytes());
        o.extend_from_slice(&(data.len() as u32).to_be_bytes());
        o.extend_from_slice(data);
        self.out_ready.notify_one();
    }

    /// The next chunk to send, when there is anything to.
    fn cut(&self) -> Option<(u64, Vec<u8>)> {
        let mut o = self.out.borrow_mut();
        if o.is_empty() {
            return None;
        }
        let rest = if o.len() > CHUNK { o.split_off(CHUNK) } else { Vec::new() };
        let c = std::mem::replace(&mut *o, rest);
        if !o.is_empty() {
            self.out_ready.notify_one();
        }
        let seq = self.up_seq.get();
        self.up_seq.set(seq + 1);
        Some((seq, c))
    }

    /// Chunk `seq` from the device: hand on every frame that is now complete, in order.
    fn arrived(&self, seq: u64, body: Vec<u8>) {
        self.early.borrow_mut().insert(seq, body);
        let mut p = self.partial.borrow_mut();
        while let Some(b) = self.early.borrow_mut().remove(&self.down_next.get()) {
            self.down_next.set(self.down_next.get() + 1);
            p.extend_from_slice(&b);
        }
        let mut at = 0;
        while p.len() - at >= 9 {
            let id = u32::from_be_bytes(p[at + 1..at + 5].try_into().unwrap());
            let n = u32::from_be_bytes(p[at + 5..at + 9].try_into().unwrap()) as usize;
            if p.len() - at < 9 + n {
                break;
            }
            self.frame(p[at], id, &p[at + 9..at + 9 + n]);
            at += 9 + n;
        }
        p.drain(..at);
    }

    fn frame(&self, kind: u8, id: u32, data: &[u8]) {
        let conns = self.conns.borrow();
        let Some(c) = conns.get(&id) else { return };
        let m = match kind {
            OPEN => Msg::Opened,
            DATA => Msg::Data(data.to_vec()),
            EOF => Msg::Eof,
            RESET => Msg::Reset(data.first().copied().unwrap_or(1)),
            WINDOW => {
                if let Ok(n) = data.try_into().map(u32::from_be_bytes) {
                    c.credit.add_permits((n as usize).min(WINDOW_BYTES));
                }
                return;
            }
            _ => return,
        };
        let _ = c.tx.send(m);
    }
}

/// The way to the device: through the hub always, and a direct link while there is one.
struct Way<'a> {
    ctl: &'a Controller,
    target: &'a str,
    dev: &'a Device,
    secret: &'a str,
    link: RefCell<Option<Link>>,
}

const UP: u8 = 1;
const DOWN: u8 = 2;

impl Way<'_> {
    fn op(&self, path: &str, body: Option<Vec<u8>>) -> Op {
        let op = match body {
            Some(b) => Op::post_bytes(path, b),
            None if path == "socks/down" => Op::get(path),
            None => Op::post(path),
        };
        op.query("k", self.secret).timeout(Duration::from_secs(60))
    }

    /// The answer over the direct link. None: there is no link, or it failed (and is dropped).
    async fn direct(&self, op: u8, seq: u64, ack: u64, body: &[u8]) -> Option<(u16, Vec<u8>)> {
        let l = self.link.borrow().clone().filter(Link::is_up)?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        l.call(Request { op, seq, ack, body: body.to_vec() }, Box::new(move |a| drop(tx.send(a))));
        match tokio::time::timeout(Duration::from_secs(40), rx).await {
            Ok(a) => a.ok().flatten(),
            Err(_) => {
                l.close();
                None
            }
        }
    }

    /// One up or down call, again until the device answers it, by whichever way works. Err: the
    /// proxy is over, and why.
    async fn call(&self, kind: u8, seq: u64, ack: &Cell<u64>, body: Vec<u8>) -> Result<(u16, Vec<u8>), String> {
        self.retry(|| async {
            match self.direct(kind, seq, ack.get(), &body).await {
                Some(a) => Ok(a),
                None => {
                    let op = if kind == UP { self.op("socks/up", Some(body.clone())) } else { self.op("socks/down", None).query("ack", ack.get().to_string()) };
                    self.hub(op.query("seq", seq.to_string())).await
                }
            }
        })
        .await
    }

    /// One attempt through the hub. Err(Ok(why)): try again; Err(Err(why)): the proxy is over.
    async fn hub(&self, op: Op) -> Result<(u16, Vec<u8>), Result<String, String>> {
        match self.ctl.call_sealed(self.target, self.dev, &op).await {
            Ok(r) => {
                let st = r.status().as_u16();
                r.bytes().await.map(|b| (st, b.to_vec())).map_err(|e| Ok(e.to_string()))
            }
            Err(Failed::Refused(e)) => Err(Err(e)),
            // The token was revoked, or the device is no longer this user's.
            Err(Failed::NotSent(e) | Failed::Unknown(e)) if e.contains("HTTP 401") || e.contains("HTTP 403") => Err(Err(format!("the hub refused: {e}"))),
            Err(Failed::NotSent(e) | Failed::Unknown(e)) => Err(Ok(e)),
        }
    }

    async fn retry<F: std::future::Future<Output = Result<(u16, Vec<u8>), Result<String, String>>>>(&self, once: impl Fn() -> F) -> Result<(u16, Vec<u8>), String> {
        let t0 = Instant::now();
        let mut told = false;
        loop {
            let e = match once().await {
                Ok((410, _)) => return Err("the device ended the proxy (its time was up, it restarted, or it lost touch); run the command again".into()),
                Ok((403 | 428, b)) => return Err(format!("the device refused: {}", String::from_utf8_lossy(&b))),
                Ok(a) => {
                    if told {
                        eprintln!("itai: back");
                    }
                    return Ok(a);
                }
                Err(Err(e)) => return Err(e),
                Err(Ok(e)) => e,
            };
            if t0.elapsed() > GIVE_UP {
                return Err(format!("no answer for {} s: {e}", GIVE_UP.as_secs()));
            }
            if !told && t0.elapsed() > Duration::from_secs(3) {
                told = true;
                eprintln!("itai: no answer from the device, still trying ({e})");
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// The hub is asked too while traffic goes direct: it is where a revoked token shows, and the
    /// device drops a proxy it no longer hears of from there.
    async fn keep(&self) -> String {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if let Err(e) = self.retry(|| self.hub(self.op("socks/ping", None))).await {
                return e;
            }
        }
    }

    async fn dial(&self, stun: &Option<String>) -> Result<Link, String> {
        let s = stun.clone();
        let o = tokio::task::spawn_blocking(move || it_ai_p2p::offer(s.as_deref())).await.map_err(|e| e.to_string())??;
        let op = self.op("socks/rtc", Some(o.sdp.clone().into_bytes())).query("stun", stun.clone().unwrap_or_default());
        let (st, b) = self.hub(op).await.map_err(|e| e.unwrap_or_else(|e| e))?;
        let b = String::from_utf8_lossy(&b).into_owned();
        if st != 200 {
            return Err(b);
        }
        let l = o.accept(&b)?;
        while !l.is_up() {
            if l.is_over() {
                return Err("the two networks do not let each other through".into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(l)
    }

    /// Keeps a direct link while the networks allow one; the hub carries the traffic otherwise.
    async fn straight(&self, stun: Option<String>) -> String {
        let mut wait = 30;
        let mut said = false;
        loop {
            match self.dial(&stun).await {
                Ok(l) => {
                    *self.link.borrow_mut() = Some(l.clone());
                    // The address is known once something was sent.
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    match l.peer() {
                        Some(p) if it_ai_p2p::is_lan(&p) => eprintln!("itai: connected straight to the device over the local network ({})", p.ip()),
                        Some(p) => eprintln!("itai: connected straight to the device over the internet ({})", p.ip()),
                        None => eprintln!("itai: connected straight to the device"),
                    }
                    while !l.is_over() {
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                    *self.link.borrow_mut() = None;
                    eprintln!("itai: the direct connection ended; going through the hub, and trying again");
                    (wait, said) = (5, false);
                }
                Err(e) => {
                    if !said {
                        said = true;
                        eprintln!("itai: no direct connection ({e}); going through the hub");
                    }
                    wait = (wait * 2).min(600);
                }
            }
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    }
}

async fn sender(w: &Way<'_>, m: &Mux) -> String {
    loop {
        let Some((seq, body)) = m.cut() else {
            m.out_ready.notified().await;
            continue;
        };
        match w.call(UP, seq, &m.down_next, body).await {
            Ok((204, _)) => {}
            Ok((st, b)) => return format!("the device answered HTTP {st} {}", String::from_utf8_lossy(&b)),
            Err(e) => return e,
        }
    }
}

async fn reader(w: &Way<'_>, m: &Mux) -> String {
    loop {
        let seq = m.down_claimed.get();
        m.down_claimed.set(seq + 1);
        loop {
            match w.call(DOWN, seq, &m.down_next, Vec::new()).await {
                Ok((200, b)) => {
                    m.arrived(seq, b);
                    break;
                }
                Ok((204, _)) => {}
                Ok((st, b)) => return format!("the device answered HTTP {st} {}", String::from_utf8_lossy(&b)),
                Err(e) => return e,
            }
        }
    }
}

/// The SOCKS5 greeting and request: where to connect. Err: already answered, or not SOCKS5.
async fn handshake(s: &mut TcpStream) -> std::io::Result<String> {
    let bad = |m: &str| std::io::Error::other(m.to_string());
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await?;
    if h[0] != 5 {
        return Err(bad("not SOCKS5 (set the proxy type to SOCKS5)"));
    }
    let mut methods = vec![0u8; h[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad("the program wants a SOCKS password; this proxy has none"));
    }
    s.write_all(&[5, 0]).await?;
    let mut r = [0u8; 4];
    s.read_exact(&mut r).await?;
    let host = match r[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let n = s.read_u8().await? as usize;
            let mut a = vec![0u8; n];
            s.read_exact(&mut a).await?;
            String::from_utf8(a).map_err(|_| bad("bad host name"))?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            format!("[{}]", std::net::Ipv6Addr::from(a))
        }
        _ => {
            answer(s, 8).await?;
            return Err(bad("unknown address type"));
        }
    };
    let port = s.read_u16().await?;
    if r[1] != 1 {
        answer(s, 7).await?;
        return Err(bad("only TCP connections (SOCKS CONNECT) are carried"));
    }
    // Firefox and curl may hand on an IPv6 literal as a name.
    Ok(if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") })
}

async fn answer(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// Forgets the connection, and tells the device unless both ends had finished.
struct Entry<'a> {
    m: &'a Mux,
    id: u32,
    done: Cell<bool>,
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.m.conns.borrow_mut().remove(&self.id);
        if !self.done.get() {
            self.m.send(RESET, self.id, &[]);
        }
    }
}

async fn connection(m: Rc<Mux>, mut s: TcpStream) -> std::io::Result<()> {
    let _ = s.set_nodelay(true);
    let dest = tokio::time::timeout(Duration::from_secs(30), handshake(&mut s)).await.map_err(|_| std::io::Error::other("no SOCKS request"))??;
    let id = m.next_id.get() + 1;
    m.next_id.set(id);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let credit = Rc::new(Semaphore::new(WINDOW_BYTES));
    m.conns.borrow_mut().insert(id, Conn { tx, credit: credit.clone() });
    let entry = Entry { m: &m, id, done: Cell::new(false) };
    m.send(OPEN, id, dest.as_bytes());
    match tokio::time::timeout(Duration::from_secs(90), rx.recv()).await {
        Ok(Some(Msg::Opened)) => answer(&mut s, 0).await?,
        Ok(Some(Msg::Reset(code))) => {
            entry.done.set(true);
            return answer(&mut s, code.clamp(1, 8)).await;
        }
        _ => return answer(&mut s, 6).await,
    }
    let (mut r, mut w) = s.split();
    let up = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                m.send(EOF, id, &[]);
                return Ok(());
            }
            match credit.acquire_many(n as u32).await {
                Ok(p) => p.forget(),
                Err(_) => return Err(std::io::Error::other("closed")),
            }
            m.send(DATA, id, &buf[..n]);
        }
    };
    let down = async {
        let mut owed = 0usize;
        loop {
            match rx.recv().await {
                Some(Msg::Data(b)) => {
                    w.write_all(&b).await?;
                    owed += b.len();
                    if owed >= WINDOW_BYTES / 4 {
                        m.send(WINDOW, id, &(owed as u32).to_be_bytes());
                        owed = 0;
                    }
                }
                Some(Msg::Eof) => return w.shutdown().await,
                Some(Msg::Opened) => {}
                Some(Msg::Reset(_)) | None => {
                    entry.done.set(true);
                    return Err(std::io::Error::other("the other end closed the connection"));
                }
            }
        }
    };
    tokio::try_join!(up, down)?;
    entry.done.set(true);
    Ok(())
}

async fn accept(l: &TcpListener, m: &Rc<Mux>) -> String {
    let said = Rc::new(Cell::new(false));
    loop {
        match l.accept().await {
            Ok((s, _)) => {
                let (m, said) = (m.clone(), said.clone());
                tokio::task::spawn_local(async move {
                    if let Err(e) = connection(m, s).await {
                        // A misconfigured program is worth one line; a dropped connection is not.
                        if e.to_string().contains("SOCKS") && !said.replace(true) {
                            eprintln!("itai: refused a connection: {e}");
                        }
                    }
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
}

pub async fn run(ctl: &Controller, target: &str, name: &str, port: u16, minutes: u64, relay: bool, o: Opts) -> R {
    // Before anyone is asked to approve it.
    let l = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| format!("cannot listen on 127.0.0.1:{port} ({e}); pick another with --port"))?;
    let dev = ctl.sealed_device(target).await?;
    let secret = it_ai_crypto::hex(&it_ai_crypto::random_bytes::<32>()?);
    let q = format!("target={}&key={}&minutes={minutes}", urlencode(target), it_ai_crypto::sha256_hex(secret.as_bytes()));
    let v = crate::hub_step(ctl, ctl.client().post(ctl.hub_url("socks", &q)), o).await?;
    let port = l.local_addr()?.port();
    println!("SOCKS5 proxy on 127.0.0.1:{port}: connections come out of {name}. Ctrl-C ends it (it ends itself after {minutes} min).");
    println!("  test:    curl --socks5-hostname 127.0.0.1:{port} https://ifconfig.me");
    println!("  Firefox: Settings > Network Settings > Manual: SOCKS Host 127.0.0.1, Port {port}, SOCKS v5, tick \"Proxy DNS when using SOCKS v5\"");
    let m = Rc::new(Mux::default());
    let w = Way { ctl, target, dev: &dev, secret: &secret, link: RefCell::new(None) };
    // An older agent (3.45.0) has no direct link, and does not know the question.
    let straight = !relay && matches!(w.hub(w.op("socks/ping", None)).await, Ok((204, _)));
    let stun = v["stun"].as_str().filter(|s| !s.is_empty()).map(String::from);
    let local = tokio::task::LocalSet::new();
    let why = local
        .run_until(async {
            let senders = async { tokio::select! { e = sender(&w, &m) => e, e = sender(&w, &m) => e } };
            let readers = async {
                tokio::select! {
                    e = reader(&w, &m) => e,
                    e = reader(&w, &m) => e,
                    e = reader(&w, &m) => e,
                }
            };
            tokio::select! {
                e = accept(&l, &m) => Some(e),
                e = senders => Some(e),
                e = readers => Some(e),
                e = w.straight(stun), if straight => Some(e),
                e = w.keep(), if straight => Some(e),
                _ = tokio::signal::ctrl_c() => None,
            }
        })
        .await;
    let close = Op::post("socks/close").query("k", secret.as_str()).timeout(Duration::from_secs(5));
    let _ = tokio::time::timeout(Duration::from_secs(5), ctl.call_sealed(target, &dev, &close)).await;
    match why {
        Some(e) => Err(e.into()),
        None => {
            eprintln!("itai: proxy closed");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
