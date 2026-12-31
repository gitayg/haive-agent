// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The port the Mac connects to: TLS with this agent's own certificate, the ticket, then the picture.
use super::desk::Desk;
use super::common::{Ask, Over};
use super::h264::Cutter;
use super::net;
use super::player::Player;
use super::state::{self, Show};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Connections being set up at one time.
const MAX_WAITING: usize = 8;
const HELLO: Duration = Duration::from_secs(8);
/// After a lost connection the last frame stays this long, for the Mac to come back.
const GRACE: Duration = Duration::from_secs(10);

pub(super) struct Port {
    pub port: u16,
    stop: Arc<AtomicBool>,
}

impl Drop for Port {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Wakes the thread that waits in accept, which then closes the port.
        for a in ["[::1]", "127.0.0.1"] {
            let _ = format!("{a}:{}", self.port).parse().map(|a: SocketAddr| TcpStream::connect_timeout(&a, Duration::from_millis(300)));
        }
    }
}

struct Cert {
    der: Vec<u8>,
    config: Arc<rustls::ServerConfig>,
}

/// Its own certificate, kept: a Mac that knows the fingerprint still knows it after a restart.
fn cert() -> Result<&'static Cert, String> {
    static C: OnceLock<Result<Cert, String>> = OnceLock::new();
    C.get_or_init(|| {
        let f = super::dir().join("extra-screen.key");
        // The key and the certificate, both DER in hex, one a line.
        let read = || {
            let t = std::fs::read_to_string(&f).ok()?;
            let mut l = t.lines().map(unhex);
            Some((l.next()??, l.next()??))
        };
        let (key, der) = match read() {
            Some(x) => x,
            None => {
                let ck = rcgen::generate_simple_self_signed(vec!["extra-screen.it-ai".to_string()]).map_err(|e| e.to_string())?;
                let (k, c) = (ck.key_pair.serialize_der(), ck.cert.der().to_vec());
                state::write_private(&f, format!("{}\n{}\n", it_ai_crypto::hex(&k), it_ai_crypto::hex(&c)).as_bytes())?;
                (k, c)
            }
        };
        let config = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(vec![CertificateDer::from(der.clone())], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key))).map_err(|e| format!("extra-screen.key: {e}"))?;
        Ok(Cert { der, config: Arc::new(config) })
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    (s.len() % 2 == 0 && s.is_ascii()).then(|| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect::<Option<Vec<u8>>>())?
}

/// SHA-256 of the certificate (DER), in hex.
pub(super) fn fingerprint() -> Result<String, String> {
    cert().map(|c| it_ai_crypto::sha256_hex(&c.der))
}

#[cfg(windows)]
fn bind(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Socket, Type};
    // Both families on one socket: on Windows a socket is for IPv6 alone unless told otherwise.
    let both = || -> std::io::Result<TcpListener> {
        let s = Socket::new(Domain::IPV6, Type::STREAM, None)?;
        s.set_only_v6(false)?;
        s.bind(&SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
        s.listen(16)?;
        Ok(TcpListener::from(s))
    };
    match both() {
        // No IPv6 on this computer.
        Err(e) if !matches!(e.kind(), ErrorKind::AddrInUse | ErrorKind::PermissionDenied) => TcpListener::bind(("0.0.0.0", port)),
        r => r,
    }
}

#[cfg(target_os = "linux")]
fn bind(port: u16) -> std::io::Result<TcpListener> {
    use std::os::fd::FromRawFd;
    // Both families on one socket; std's own listener leaves that to a system setting.
    let v6 = unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            None
        } else {
            let l = TcpListener::from_raw_fd(fd);
            let set = |level, name, v: i32| libc::setsockopt(fd, level, name, &v as *const i32 as *const _, 4);
            set(libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 0);
            set(libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
            let mut a: libc::sockaddr_in6 = std::mem::zeroed();
            a.sin6_family = libc::AF_INET6 as u16;
            a.sin6_port = port.to_be();
            if libc::bind(fd, &a as *const _ as *const _, std::mem::size_of_val(&a) as u32) == 0 && libc::listen(fd, 16) == 0 {
                Some(l)
            } else {
                let e = std::io::Error::last_os_error();
                if e.kind() == ErrorKind::AddrInUse {
                    return Err(e);
                }
                None
            }
        }
    };
    // No IPv6 on this computer.
    v6.map(Ok).unwrap_or_else(|| TcpListener::bind(("0.0.0.0", port)))
}

/// `want`, or one of the next few when another program has it.
pub(super) fn open(want: u16) -> Result<Port, String> {
    cert()?;
    let mut last = String::new();
    for p in std::iter::once(want).chain((state::PORT..state::PORT + 10).filter(|p| *p != want)) {
        match bind(p) {
            Ok(l) => {
                let stop = Arc::new(AtomicBool::new(false));
                let s = stop.clone();
                std::thread::Builder::new().name("extra-screen".into()).spawn(move || accept(l, &s)).map_err(|e| e.to_string())?;
                return Ok(Port { port: p, stop });
            }
            Err(e) => last = format!("port {p}: {e}"),
        }
    }
    Err(last)
}

fn accept(l: TcpListener, stop: &AtomicBool) {
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    for c in l.incoming() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(c) = c else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let Ok(peer) = c.peer_addr() else { continue };
        if !net::near(peer.ip(), &net::own()) || WAITING.load(Ordering::Relaxed) >= MAX_WAITING {
            continue;
        }
        WAITING.fetch_add(1, Ordering::Relaxed);
        std::thread::spawn(move || {
            // Counts until the ticket is good (or not), not while the picture is up.
            struct One(bool);
            impl One {
                fn done(&mut self) {
                    if std::mem::take(&mut self.0) {
                        WAITING.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
            impl Drop for One {
                fn drop(&mut self) {
                    self.done();
                }
            }
            let mut one = One(true);
            let _ = serve(c, peer, || one.done());
        });
    }
}

type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

fn say(t: &mut Tls, v: &serde_json::Value) -> std::io::Result<()> {
    t.write_all(format!("{v}\n").as_bytes())?;
    t.flush()
}

fn bye(t: &mut Tls, v: &serde_json::Value) {
    let _ = say(t, v);
    t.conn.send_close_notify();
    let _ = t.flush();
    let _ = t.sock.shutdown(std::net::Shutdown::Write);
    // What the Mac still had on its way would otherwise reset the connection before it reads this.
    let _ = t.sock.set_read_timeout(Some(Duration::from_millis(200)));
    let end = Instant::now() + Duration::from_secs(1);
    let mut b = [0u8; 65536];
    while Instant::now() < end && matches!(t.sock.read(&mut b), Ok(1..)) {}
}

fn quiet(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted)
}

/// A pulled cable is noticed in about six seconds.
#[cfg(windows)]
fn keepalive(s: &TcpStream) {
    let k = socket2::TcpKeepalive::new().with_time(Duration::from_secs(3)).with_interval(Duration::from_secs(1)).with_retries(3);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&k);
}

#[cfg(target_os = "linux")]
fn keepalive(s: &TcpStream) {
    use std::os::fd::AsRawFd;
    let set = |level, name, v: i32| unsafe { libc::setsockopt(s.as_raw_fd(), level, name, &v as *const i32 as *const _, 4) };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 3);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 1);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
    set(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 6000);
}

fn serve(sock: TcpStream, peer: SocketAddr, admitted: impl FnOnce()) -> Result<(), String> {
    let err = |e: std::io::Error| e.to_string();
    sock.set_nodelay(true).map_err(err)?;
    sock.set_read_timeout(Some(Duration::from_millis(100))).map_err(err)?;
    sock.set_write_timeout(Some(Duration::from_secs(3))).map_err(err)?;
    keepalive(&sock);
    let conn = rustls::ServerConnection::new(cert()?.config.clone()).map_err(|e| e.to_string())?;
    let mut t = Tls::new(conn, sock);
    // The ticket, on a line of its own.
    let end = Instant::now() + HELLO;
    let mut line = vec![];
    while line.last() != Some(&b'\n') {
        let mut b = [0u8; 1];
        match t.read(&mut b) {
            Ok(1) if line.len() < 128 => line.push(b[0]),
            Err(e) if quiet(&e) && Instant::now() < end => {}
            _ => return Err("no ticket".into()),
        }
        if Instant::now() > end {
            return Err("no ticket".into());
        }
    }
    let ticket = String::from_utf8_lossy(&line).trim().to_string();
    let good = match state::check(&ticket) {
        Ok(g) => g,
        Err(v) => {
            std::thread::sleep(Duration::from_millis(300));
            bye(&mut t, &v);
            return Err("refused".into());
        }
    };
    let ready = Desk::find().filter(|d| d.has_display()).ok_or("nobody is signed in at the screen".to_string()).and_then(|d| d.display(&Ask::Read).map(|s| (d, s)));
    let (desk, screen) = match ready {
        Ok(x) => x,
        Err(e) => {
            bye(&mut t, &json!({"ok": false, "reason": "not_ready", "error": e}));
            return Err(e);
        }
    };
    let (show, before) = match state::begin(&good, &peer.ip().to_canonical().to_string()) {
        Ok(x) => x,
        Err(v) => {
            bye(&mut t, &v);
            return Err("refused".into());
        }
    };
    admitted();
    // A mode that is refused (another monitor since) is no reason to show nothing.
    if let Err(e) = state::set_mode(&good.mode) {
        eprintln!("extra screen: {e}");
    }
    let connector = (screen.monitors > 1).then_some(screen.connector.as_str());
    let why = match say(&mut t, &json!({"ok": true})) {
        Ok(()) => feed(&mut t, &show, &desk, connector, before),
        Err(_) => "connection".into(),
    };
    if why == "connection" {
        // The last frame stays for a moment, for the Mac to come back.
        let why = grace(&show);
        state::finish(&show, &why);
        return Ok(());
    }
    // The screen first, then the word to the Mac.
    state::finish(&show, why.split(':').next().unwrap_or(&why));
    bye(&mut t, &json!({"event": "ended", "reason": why.split(':').next(), "error": why.split_once(": ").map(|x| x.1)}));
    Ok(())
}

fn over(show: &Show) -> Option<String> {
    if let Some(w) = show.ending() {
        return Some(w);
    }
    match show.player.lock().unwrap().as_ref().and_then(|p| p.over()) {
        Some(Over::Person) => Some("device".into()),
        Some(Over::Failed(e)) => Some(format!("player: {e}")),
        None => None,
    }
}

fn grace(show: &Show) -> String {
    let end = Instant::now() + GRACE;
    while Instant::now() < end {
        if let Some(w) = over(show) {
            return w.split(':').next().unwrap_or("").to_string();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    "connection".into()
}

/// The picture, until something ends it: why.
fn feed(t: &mut Tls, show: &Arc<Show>, desk: &Desk, connector: Option<&str>, mut before: Option<Player>) -> String {
    let mut cut = Cutter::default();
    let mut b = vec![0u8; 256 * 1024];
    let mut checked = Instant::now();
    let mut started: Option<Instant> = None;
    loop {
        if let Some(w) = over(show) {
            return w;
        }
        if checked.elapsed() > Duration::from_secs(1) {
            checked = Instant::now();
            if state::good_until() <= state::now() {
                return "expired".into();
            }
        }
        // The replaced picture goes once this one is up.
        if before.is_some() && started.is_some_and(|s| s.elapsed() > Duration::from_millis(800)) {
            before = None;
        }
        let n = match t.read(&mut b) {
            Ok(0) => return "mac".into(),
            Ok(n) => n,
            Err(e) if quiet(&e) => continue,
            Err(_) => return "connection".into(),
        };
        let frames = match cut.push(&b[..n]) {
            Ok(f) => f,
            Err(e) => return format!("stream: {e}"),
        };
        for f in frames {
            let mut p = show.player.lock().unwrap();
            if p.is_none() {
                if !f.key {
                    // Nothing to show before a keyframe.
                    drop(p);
                    continue;
                }
                match Player::start(desk, connector) {
                    Ok(new) => *p = Some(new),
                    Err(e) => return format!("player: {e}"),
                }
                started = Some(Instant::now());
            }
            let ask = p.as_ref().is_some_and(|p| p.show(f));
            drop(p);
            if ask && say(t, &json!({"event": "keyframe"})).is_err() {
                return "connection".into();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_answers_on_ipv4_and_ipv6_and_the_next_one_is_taken_when_it_is_busy() {
        let l = bind(0).unwrap();
        let p = l.local_addr().unwrap().port();
        assert!(TcpStream::connect(("127.0.0.1", p)).is_ok(), "IPv4");
        // Where this computer has IPv6 at all.
        if (cfg!(windows) || std::path::Path::new("/proc/net/if_inet6").exists()) && TcpListener::bind("[::1]:0").is_ok() {
            assert!(TcpStream::connect(("::1", p)).is_ok(), "IPv6");
        }
        assert_eq!(bind(p).unwrap_err().kind(), ErrorKind::AddrInUse);
    }

    #[test]
    fn hex_there_and_back() {
        assert_eq!(unhex("00ff10\n").unwrap(), [0, 255, 16]);
        assert!(unhex("0g").is_none() && unhex("abc").is_none());
    }
}
