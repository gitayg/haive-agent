// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// `itai screen <device>` — see a device's screen and use its mouse, keyboard and clipboard, end to end.
//
// The page (live.html, live.js) is served by this process on 127.0.0.1 only, under a random path, and
// opened in the local browser. What it asks for (`/screen`, `/input`, `/sas`, `/clipboard`) is carried
// to the device inside E2E1 sessions: the hub passes it on sealed and cannot see the screen or what is
// typed. The page and its script come from this program, never from the hub.
//
// The hub still decides who may: this program asks it for a lease (`POST /screen/live`, agent
// docs/SCREEN-PROTOCOL.md) and renews it for as long as the page is open. Under strict governance the
// device asks an approver before the first one, and audits it.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use it_ai_direct::e2e::Device;
use it_ai_direct::{Controller, Op};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type R = Result<(), Box<dyn std::error::Error>>;

const PAGE: &str = include_str!("live.html");
const SCRIPT: &str = include_str!("live.js");
const RENEW: Duration = Duration::from_secs(25);
/// After one that failed.
const RETRY: Duration = Duration::from_secs(10);
/// A lease the device no longer holds.
const LAPSED: Duration = Duration::from_secs(60);
/// The page asks for the screen all the time, so without it nobody is looking. A browser may put a
/// tab to sleep, so this program does not end at once.
const UNWATCHED: Duration = Duration::from_secs(90);
const GONE: Duration = Duration::from_secs(600);
const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 101 * 1024 * 1024;

pub struct Opts {
    pub port: u16,
    pub open: bool,
    pub view_only: bool,
    /// Opened from a link in the dashboard: nobody sees this program's own words, so the page is
    /// opened first and shows them.
    pub page_first: bool,
}

/// Why there is no live screen.
pub enum No {
    /// The device's agent, or the hub, has none: too old.
    Old(String),
    Refused(String),
}

enum State {
    Waiting,
    Ready(serde_json::Value),
    Over(String),
}

struct Live<'a> {
    ctl: &'a Controller,
    target: String,
    name: String,
    id: String,
    control: bool,
    strict: bool,
    port: u16,
    secret: String,
    dev: RefCell<Option<Rc<Device>>>,
    state: RefCell<State>,
    /// The wall clock, as the other stands still while the computer sleeps.
    renewed: Cell<SystemTime>,
    asked: Cell<Instant>,
}

fn since(t: SystemTime) -> Duration {
    SystemTime::now().duration_since(t).unwrap_or_default()
}

/// The reason in an answer: its JSON `error`, else its text.
fn reason(status: u16, b: &[u8]) -> String {
    let text = String::from_utf8_lossy(b);
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|v| v.get("error").and_then(|x| x.as_str()).map(String::from))
        .unwrap_or_else(|| if text.trim().is_empty() { format!("HTTP {status}") } else { text.chars().take(300).collect() })
}

impl Live<'_> {
    /// Open or renew the lease, or end it: one capability from the hub, and an approval when the
    /// device asks for one.
    async fn lease(&self, end: bool) -> Result<serde_json::Value, No> {
        let mut b = serde_json::json!({"id": self.id, "mode": if self.control { "control" } else { "view" }});
        if end {
            b["end"] = serde_json::json!(true);
        }
        let op = Op::post_json("screen/live", b).sealed().timeout(Duration::from_secs(20));
        let r = self.ctl.call_device(&self.target, op).await.map_err(|e| if e.contains("unknown capability op") { No::Old("the hub is older than 4.0.0".into()) } else if self.control && ["read-only", "needs approval"].iter().any(|x| e.contains(x)) { No::Refused(format!("{e}. To only look: itai screen --view-only")) } else { No::Refused(e) })?;
        let st = r.status().as_u16();
        let b = r.bytes().await.map_err(|e| No::Refused(e.to_string()))?;
        if st == 200 {
            self.renewed.set(SystemTime::now());
            return serde_json::from_slice(&b).map_err(|e| No::Refused(e.to_string()));
        }
        let why = reason(st, &b);
        Err(if st == 404 || why.contains("not reachable over E2E1") { No::Old("the device's agent is older than 3.76.0".into()) } else { No::Refused(why) })
    }

    async fn ready(&self) -> Result<(), No> {
        let v = self.lease(false).await?;
        let dev = self.ctl.sealed_device(&self.target).await.map_err(No::Refused)?;
        *self.dev.borrow_mut() = Some(Rc::new(dev));
        *self.state.borrow_mut() = State::Ready(serde_json::json!({"control": self.control, "screen": v["screen"], "platform": v["platform"]}));
        Ok(())
    }

    /// Renew the lease while somebody looks; return when it is over.
    async fn keep(&self) -> String {
        let mut next = Instant::now() + RENEW;
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if self.asked.get().elapsed() > GONE {
                return "the page was closed".into();
            }
            // An approver said yes to one session: another is asked for by a person, not by this.
            if self.strict && since(self.renewed.get()) > LAPSED {
                return "This live screen has ended, and this device wants an approval for each. Run itai screen again.".into();
            }
            let slept = since(self.renewed.get()) > RENEW * 2;
            if self.asked.get().elapsed() > UNWATCHED || Instant::now() < next && !(slept && next > Instant::now() + RETRY) {
                continue;
            }
            next = Instant::now()
                + match self.lease(false).await {
                    Ok(_) => RENEW,
                    Err(No::Old(e) | No::Refused(e)) => {
                        eprintln!("itai: not renewed: {e}");
                        RETRY
                    }
                };
        }
    }

    /// One request of the page, on the device.
    async fn device(&self, op: Op) -> (u16, String, Vec<u8>) {
        let text = |st: u16, t: String| (st, "text/plain; charset=utf-8".to_string(), t.into_bytes());
        if let State::Over(why) = &*self.state.borrow() {
            return text(410, why.clone());
        }
        let Some(dev) = self.dev.borrow().clone() else { return text(503, "not connected yet".into()) };
        let r = match self.ctl.call_sealed(&self.target, &dev, &op).await {
            Ok(r) => r,
            Err(e) => return text(502, format!("The device cannot be reached: {}", e.text())),
        };
        let st = r.status().as_u16();
        let ctype = r.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/octet-stream").to_string();
        let b = r.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        // The device asks for a capability: the lease has lapsed, and the next renewal brings it back.
        if st == 403 && since(self.renewed.get()) > LAPSED {
            return text(503, "The hub has not renewed this live screen. Trying again…".into());
        }
        (st, ctype, b)
    }

    async fn answer(&self, method: &str, path: &str, query: &str, body: Vec<u8>) -> (u16, String, Vec<u8>) {
        let own = |t: &str, b: &str| (200, t.to_string(), b.as_bytes().to_vec());
        let params = |op: Op| query.split('&').filter_map(|kv| kv.split_once('=')).fold(op, |op, (k, v)| op.query(k, decode(v)));
        match (method, path) {
            ("GET", "") => {
                let clean = self.name.replace(['<', '>', '&', '"'], "_");
                own("text/html; charset=utf-8", &PAGE.replace("__TITLE__", &format!("{clean} — live screen")).replace("__NAME__", &clean))
            }
            ("GET", "live.js") => own("text/javascript; charset=utf-8", SCRIPT),
            ("GET", "info") => {
                self.asked.set(Instant::now());
                let v = match &*self.state.borrow() {
                    State::Waiting if self.strict => serde_json::json!({"waiting": "Asking for an approval of this live screen, if this device wants one…"}),
                    State::Waiting => serde_json::json!({"waiting": "Connecting…"}),
                    State::Ready(v) => v.clone(),
                    State::Over(e) => serde_json::json!({"error": e}),
                };
                own("application/json", &v.to_string())
            }
            ("GET", "screen") => {
                self.asked.set(Instant::now());
                self.device(params(Op::get("screen")).timeout(Duration::from_secs(30))).await
            }
            ("POST", "input") => match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(v) => self.device(Op::post_json("input", v).timeout(Duration::from_secs(20))).await,
                Err(_) => (400, "text/plain".into(), b"bad event".to_vec()),
            },
            ("POST", "sas") => self.device(Op::post("sas").timeout(Duration::from_secs(20))).await,
            ("GET", "clipboard") => self.device(Op::get("clipboard").timeout(Duration::from_secs(30))).await,
            ("POST", "clipboard") => self.device(Op::post_bytes("clipboard", body).timeout(Duration::from_secs(30))).await,
            ("POST", "clipboard/file") => self.device(params(Op::post_bytes("clipboard/file", body)).timeout(Duration::from_secs(600))).await,
            _ => (404, "text/plain".into(), b"not found".to_vec()),
        }
    }

    /// One request to the local page. Only `127.0.0.1:<port>` / `localhost:<port>` as the Host (a web
    /// page elsewhere cannot rebind its name to it) and only under the random path.
    async fn serve(&self, mut sock: TcpStream) -> std::io::Result<()> {
        sock.set_nodelay(true)?;
        let mut buf = Vec::new();
        let end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if buf.len() > MAX_HEAD || sock.read_buf(&mut buf).await? == 0 {
                return Ok(());
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).to_string();
        let header = |name: &str| head.split("\r\n").skip(1).filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string());
        let mut first = head.split("\r\n").next().unwrap_or("").split(' ');
        let (method, url) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
        let host = header("host").unwrap_or_default();
        let base = format!("/{}/", self.secret);
        let ours = (host == format!("127.0.0.1:{}", self.port) || host == format!("localhost:{}", self.port)) && url.starts_with(&base);
        let len = header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0usize);
        let (st, ctype, b) = if !ours {
            (404, "text/plain".to_string(), b"not found".to_vec())
        } else if len > MAX_BODY {
            (413, "text/plain".to_string(), b"too large".to_vec())
        } else {
            let mut body = buf.split_off(end + 4);
            while body.len() < len {
                if sock.read_buf(&mut body).await? == 0 {
                    return Ok(());
                }
            }
            body.truncate(len);
            let (path, query) = url[base.len()..].split_once('?').unwrap_or((&url[base.len()..], ""));
            self.answer(&method, path, query, body).await
        };
        let ctype: String = ctype.chars().filter(|c| !c.is_control()).collect();
        let head = format!(
            "HTTP/1.1 {st} -\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: default-src 'none'; connect-src 'self'; script-src 'self'; style-src 'unsafe-inline'; img-src blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\nConnection: close\r\n\r\n",
            b.len()
        );
        // In one piece, and sent at once: in two, the second waits 40 ms for the first to be answered.
        let mut all = head.into_bytes();
        if st != 204 {
            all.extend_from_slice(&b);
        }
        sock.write_all(&all).await?;
        sock.shutdown().await
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::with_capacity(b.len()), 0);
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        out.push(hex.unwrap_or(b[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `Ok(Some(why))`: this device or hub has no live screen yet.
pub async fn run(ctl: &Controller, target: &str, name: &str, o: &Opts) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let name = ctl.device_name(target).unwrap_or_else(|| name.to_string());
    let listener = TcpListener::bind(("127.0.0.1", o.port)).await?;
    let port = listener.local_addr()?.port();
    let random = || it_ai_crypto::random_bytes::<16>().map(|b| it_ai_crypto::hex(&b)).map_err(|e| e.to_string());
    let live = Rc::new(Live {
        ctl,
        target: target.to_string(),
        name: name.clone(),
        id: random()?,
        control: !o.view_only,
        strict: ctl.device_strict(target),
        port,
        secret: random()?,
        dev: RefCell::new(None),
        state: RefCell::new(State::Waiting),
        renewed: Cell::new(SystemTime::now()),
        asked: Cell::new(Instant::now()),
    });
    let url = format!("http://127.0.0.1:{port}/{}/", live.secret);
    let serve = async {
        let mut open = futures_util::stream::FuturesUnordered::new();
        loop {
            use futures_util::StreamExt;
            tokio::select! {
                s = listener.accept() => if let Ok((sock, _)) = s {
                    let live = live.clone();
                    open.push(async move { let _ = live.serve(sock).await; });
                },
                Some(()) = open.next(), if !open.is_empty() => {}
            }
        }
    };
    let session = async {
        if o.page_first {
            crate::viewer::open_browser(&url);
        }
        match live.ready().await {
            Ok(()) => {}
            Err(No::Old(why)) if !o.page_first => return Ok(Some(why)),
            Err(No::Old(e) | No::Refused(e)) => {
                if o.page_first {
                    *live.state.borrow_mut() = State::Over(format!("No live screen: {e}"));
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                return Err(e.into());
            }
        }
        eprintln!("itai: {name}, {}end to end, at {url}", if live.control { "" } else { "view only, " });
        eprintln!("itai: Ctrl-C ends it");
        if o.open && !o.page_first {
            crate::viewer::open_browser(&url);
        }
        let why = live.keep().await;
        eprintln!("itai: {why}");
        *live.state.borrow_mut() = State::Over(why);
        tokio::time::sleep(Duration::from_secs(3)).await;
        Ok(None)
    };
    let r = tokio::select! {
        r = session => r,
        _ = serve => Ok(None),
        _ = tokio::signal::ctrl_c() => Ok(None),
    };
    if live.dev.borrow().is_some() {
        let _ = tokio::time::timeout(Duration::from_secs(5), live.lease(true)).await;
    }
    r
}

/// The screen of `target`, live when it can be, else as snapshots.
pub async fn screen(ctl: &Controller, target: &str, name: &str, o: Opts, old: crate::viewer::Opts) -> R {
    if old.save.is_none() {
        match run(ctl, target, name, &o).await? {
            None => return Ok(()),
            Some(why) => eprintln!("itai: {why}, so this is view only, a few pictures a second"),
        }
    }
    crate::viewer::run(ctl, target, crate::viewer::Source::Screen, old).await
}
