// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! HC1, docs/PQ-CHANNEL.md section 3: a post-quantum channel from an IT-AI client (agent, MCP,
//! `itai`) to the hub *process*, inside the ordinary TLS connection. The hub is authenticated by
//! its ML-DSA-65 key, which the client pins, not by its (classical) TLS certificate.
//!
//! [`Client`] speaks the protocol. [`Forwarder`] puts it under existing code: a loopback-only
//! HTTP listener whose URL replaces the hub's, so every call the agent or the MCP already makes
//! is sent through the channel unchanged.

pub mod e2e;
pub mod wire;
mod forward;
mod pins;
mod select;

pub use forward::Forwarder;
pub use pins::Pins;
pub use select::{front, Front};

use it_ai_crypto::pq::{self, Initiator, Role, Session, Suite};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// Plain HTTPS only.
    Off,
    /// HC1 when the hub offers it, plain HTTPS otherwise (an older hub).
    Prefer,
    /// HC1 or nothing.
    Require,
}

impl Mode {
    /// `HIVE_PQ`: `off`, `prefer` (the default) or `require`. A FIPS build defaults to `require`
    /// only once every hub has HC1; until then `prefer` there too.
    pub fn from_env() -> Mode {
        Mode::parse(std::env::var("HIVE_PQ").ok().as_deref())
    }

    pub fn parse(s: Option<&str>) -> Mode {
        match s.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("off" | "0" | "false") => Mode::Off,
            Some("require" | "required") => Mode::Require,
            _ => Mode::Prefer,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The hub has no HC1 (404 on the hello): an older hub.
    NotSupported,
    /// The hub's key is not the pinned one. Never retried, never bypassed.
    PinMismatch { pinned: String, offered: String },
    /// The hub's hello did not verify (bad signature, malformed fields).
    BadHello(String),
    Transport(String),
    Protocol(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotSupported => write!(f, "the hub does not offer the post-quantum channel (HC1)"),
            Error::PinMismatch { pinned, offered } => write!(
                f,
                "hub key changed: pinned {pinned}, hub offered {offered}. Refusing to connect. If the hub was re-keyed on purpose, set HIVE_HUB_KEY to the new fingerprint or remove its line from the pins file."
            ),
            Error::BadHello(e) => write!(f, "hub hello failed verification: {e}"),
            Error::Transport(e) => write!(f, "{e}"),
            Error::Protocol(e) => write!(f, "HC1 protocol error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

pub struct Request {
    pub method: String,
    /// Path and query, starting with `/`.
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

struct Sess {
    id: String,
    s: Session,
}

/// Idle sessions kept for reuse. Each session carries one request at a time (its counters are
/// strictly sequential), so concurrent calls each take their own.
const POOL_MAX: usize = 16;
/// Re-handshake well before the primitives' own limit (2^24 messages) and the hub's session
/// lifetime (24 h).
const SESSION_MAX_AGE: Duration = Duration::from_secs(12 * 3600);

pub struct Client {
    /// The hub's base URL, no trailing slash.
    hub: String,
    kind: String,
    suite: Suite,
    http: ureq::Agent,
    pins: Pins,
    pool: Mutex<Vec<(std::time::Instant, Sess)>>,
}

impl Client {
    /// `kind` is `agent`, `mcp` or `cli`: sent in the hello and as `X-IT-AI-Client` on every request.
    /// `extra_ca`: a PEM bundle to trust beside the public roots (`HAIVE_CAFILE`).
    pub fn new(hub: &str, kind: &str, pins: Pins, extra_ca: Option<&[u8]>) -> Arc<Client> {
        let mut b = ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(15)).timeout_read(Duration::from_secs(180));
        // An https hub goes through HTTPS_PROXY when one is set, as reqwest does for the MCP;
        // a plain-http hub (a LAN hub, tests) never does.
        if hub.starts_with("https://") {
            if let Some(p) = ["HTTPS_PROXY", "https_proxy"].iter().find_map(|k| std::env::var(k).ok()).filter(|s| !s.is_empty()).and_then(|s| ureq::Proxy::new(s).ok()) {
                b = b.proxy(p);
            }
        }
        if let Some(cfg) = tls_config(extra_ca) {
            b = b.tls_config(Arc::new(cfg));
        }
        Arc::new(Client {
            hub: hub.trim_end_matches('/').to_string(),
            kind: kind.to_string(),
            suite: Suite::default_for_build(),
            http: b.build(),
            pins,
            pool: Mutex::new(Vec::new()),
        })
    }

    pub fn hub(&self) -> &str {
        &self.hub
    }

    /// Open one session now: proves the hub has HC1 and its key matches the pin (pinning it on
    /// first use). `Err(NotSupported)` for an older hub.
    pub fn connect(&self) -> Result<String, Error> {
        let s = self.handshake()?;
        let fp = self.pins.get(&self.hub).unwrap_or_default();
        self.put_back(s);
        Ok(fp)
    }

    fn handshake(&self) -> Result<Sess, Error> {
        let init = Initiator::new(self.suite).map_err(|e| Error::Protocol(e.to_string()))?;
        let nonce = it_ai_crypto::random_bytes::<32>().map_err(Error::Protocol)?;
        let suite_id = self.suite.id("hc1");
        let body = serde_json::json!({
            "v": 1, "suite": suite_id, "kem_pk": it_ai_crypto::hex(&init.kem_pk),
            "ecdh_pk": it_ai_crypto::hex(&init.ecdh_pk), "nonce": it_ai_crypto::hex(&nonce), "kind": self.kind,
        });
        let resp = match self.http.post(&format!("{}{}", self.hub, wire::HELLO_PATH)).set("Content-Type", "application/json").set("X-IT-AI-Client", &self.kind).send_string(&body.to_string()) {
            // A redirect is not followed (redirects(0)): the hello names this hub, not another.
            Ok(r) if r.status() != 200 => return Err(Error::NotSupported),
            Ok(r) => r,
            // What a hub without HC1, or a proxy in front of it, answers for a path it does not
            // know: 404, or 401/403 where it wants a credential first. Rate limits and server
            // errors are transient, not an answer.
            Err(ureq::Error::Status(401 | 403 | 404 | 405 | 410 | 501, _)) => return Err(Error::NotSupported),
            Err(ureq::Error::Status(code, r)) => return Err(Error::Transport(format!("hello: HTTP {code}: {}", r.into_string().unwrap_or_default().chars().take(200).collect::<String>()))),
            Err(e) => return Err(Error::Transport(format!("hello: {e}"))),
        };
        let text = resp.into_string().map_err(|e| Error::Transport(format!("hello: {e}")))?;
        // A 200 that is not JSON (a dashboard page, a captive portal) is not an HC1 hub either.
        // JSON that then fails a check below is a hub that claims HC1 and gets it wrong: refused.
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| Error::NotSupported)?;
        let field = |k: &str| v.get(k).and_then(|x| x.as_str()).and_then(wire::unhex).ok_or_else(|| Error::BadHello(format!("missing or bad {k}")));
        let (sid, kem_ct, ecdh_h, nonce_h, hub_key, sig) = (field("sid")?, field("kem_ct")?, field("ecdh_pk")?, field("nonce")?, field("hub_key")?, field("sig")?);
        let offered = pq::fingerprint(&hub_key);
        // Pin before anything else is trusted: a key we do not hold is refused even if it signs.
        self.pins.check_or_pin(&self.hub, &offered)?;
        let t = wire::transcript(&[
            wire::PROTOCOL.as_bytes(), suite_id.as_bytes(), &init.kem_pk, &init.ecdh_pk, &nonce, self.kind.as_bytes(),
            &sid, &kem_ct, &ecdh_h, &nonce_h, &hub_key,
        ]);
        let th = pq::transcript_hash(&t);
        if !it_ai_crypto::mldsa65_verify(&hub_key, &wire::signed_message(&th), &sig) {
            return Err(Error::BadHello("signature does not verify".into()));
        }
        let ikm = init.finish(&kem_ct, &ecdh_h).map_err(|e| Error::BadHello(e.to_string()))?;
        let s = Session::derive("hc1", &sid, &th, &ikm, Role::Initiator).map_err(|e| Error::Protocol(e.to_string()))?;
        Ok(Sess { id: it_ai_crypto::hex(&sid), s })
    }

    fn take(&self) -> Result<Sess, Error> {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((born, s)) = pool.pop() {
            if born.elapsed() < SESSION_MAX_AGE {
                return Ok(s);
            }
        }
        drop(pool);
        self.handshake()
    }

    fn put_back(&self, s: Sess) {
        let mut pool = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        if pool.len() < POOL_MAX {
            pool.push((std::time::Instant::now(), s));
        }
    }

    /// Send one request through the channel and return the hub's response. A session the hub
    /// no longer holds (it restarted) is replaced once; the request had not run.
    pub fn call(&self, req: &Request) -> Result<Response, Error> {
        match self.call_once(req, self.take()?) {
            Err(CallErr::UnknownSession) => match self.call_once(req, self.handshake()?) {
                Err(CallErr::UnknownSession) => Err(Error::Protocol("the hub refused a fresh session".into())),
                Err(CallErr::E(e)) => Err(e),
                Ok(r) => Ok(r),
            },
            Err(CallErr::E(e)) => Err(e),
            Ok(r) => Ok(r),
        }
    }

    fn call_once(&self, req: &Request, mut s: Sess) -> Result<Response, CallErr> {
        let meta = serde_json::json!({"m": req.method, "p": req.path, "h": wire::headers_json(&req.headers)});
        let (n, sealed) = s.s.seal(wire::AAD_REQ, &wire::pack(&meta, &req.body)).map_err(|e| CallErr::E(Error::Protocol(e.to_string())))?;
        let r = self
            .http
            .post(&format!("{}{}", self.hub, wire::CALL_PATH))
            .set(wire::SESSION_HEADER, &s.id)
            .set("X-IT-AI-Client", &self.kind)
            .set("Content-Type", "application/octet-stream")
            .send_bytes(&wire::frame(n, &sealed));
        // Any failure from here on leaves the two sides' counters unknown: the session is dropped.
        let resp = match r {
            Ok(r) => r,
            Err(ureq::Error::Status(401, r)) => {
                let body = r.into_string().unwrap_or_default();
                return Err(if body.trim() == wire::UNKNOWN_SESSION { CallErr::UnknownSession } else { CallErr::E(Error::Transport(format!("HTTP 401: {body}"))) });
            }
            Err(ureq::Error::Status(code, r)) => return Err(CallErr::E(Error::Transport(format!("HTTP {code}: {}", r.into_string().unwrap_or_default().chars().take(200).collect::<String>())))),
            Err(e) => return Err(CallErr::E(Error::Transport(e.to_string()))),
        };
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut resp.into_reader(), &mut buf).map_err(|e| CallErr::E(Error::Transport(e.to_string())))?;
        let (rn, ct) = wire::unframe(&buf).ok_or_else(|| CallErr::E(Error::Protocol("short response".into())))?;
        let pt = s.s.open(wire::AAD_RESP, rn, ct).map_err(|e| CallErr::E(Error::Protocol(format!("response: {e}"))))?;
        let (meta, body) = wire::unpack(&pt).ok_or_else(|| CallErr::E(Error::Protocol("bad response framing".into())))?;
        let out = Response {
            status: meta.get("s").and_then(|x| x.as_u64()).unwrap_or(502) as u16,
            headers: wire::headers_from(meta.get("h").unwrap_or(&serde_json::Value::Null)),
            body: body.to_vec(),
        };
        self.put_back(s);
        Ok(out)
    }
}

enum CallErr {
    UnknownSession,
    E(Error),
}

/// Public roots, plus `extra_ca` (PEM) when given; the build's crypto provider (aws-lc-rs, FIPS
/// in a FIPS build), so the outer TLS keeps its hybrid post-quantum key exchange.
fn tls_config(extra_ca: Option<&[u8]>) -> Option<rustls::ClientConfig> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let extra = extra_ca?;
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    for c in CertificateDer::pem_slice_iter(extra).flatten() {
        let _ = roots.add(c);
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(it_ai_crypto::tls::provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(cfg)
}

#[cfg(test)]
mod tests;
