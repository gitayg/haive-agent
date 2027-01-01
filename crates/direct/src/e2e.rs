// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! E2E1 for controllers (docs/PQ-CHANNEL.md section 4): a device operation sealed end to end
//! and carried by the hub's relay as an opaque blob.
//!
//! It is LAN-direct's request (the agent's own path, query and body, with the hub's
//! per-operation capability in its header) sent through `POST /m/e2e/call` instead of a LAN
//! socket. So the hub still decides what runs (it mints the capability, after its tiers, deny-list
//! and approvals) and the device still enforces it; what the hub no longer sees is the output,
//! the file bytes and the screens.
//!
//! Keys: the controller's ML-DSA-65 identity in `~/.it-ai/controller-mldsa.key` (0600), made on
//! first use. Each device's key comes from the hub's device list with the hub's signed binding,
//! checked against the hub's key, and is pinned on first use in `~/.it-ai/known-devices.json`;
//! a device whose key changes is refused (`HIVE_E2E`: `prefer` (default) falls back to the
//! relay only for a device without E2E1, `require` never does, `off` disables it).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use it_ai_crypto::pq::{Session, SigningKey};
use it_ai_hc1::{e2e, wire};

use crate::op::{encode_query, Body, Method, Op};

/// Sessions per device kept for reuse; one request at a time per session.
const POOL_MAX: usize = 8;
/// Shorter than the device's lifetime (`e2e::SESSION_LIFETIME_SECS`), so a pooled session is
/// never one the device has just dropped.
const SESSION_MAX_AGE: Duration = Duration::from_secs(e2e::SESSION_LIFETIME_SECS - 300);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Off,
    Prefer,
    Require,
}

impl Mode {
    pub fn from_env() -> Mode {
        Mode::parse(std::env::var("HIVE_E2E").ok().as_deref())
    }

    pub fn parse(s: Option<&str>) -> Mode {
        match s.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("off" | "0" | "no" | "false") => Mode::Off,
            Some("require" | "required") => Mode::Require,
            _ => Mode::Prefer,
        }
    }
}

/// Why an E2E1 attempt did not produce the device's answer.
pub enum Failed {
    /// Nothing reached the device (no E2E1 there, the open failed): the relay may be used.
    NotSent(String),
    /// The request may have run: like a LAN-direct transport failure.
    Unknown(String),
    /// A security refusal (a changed device key, a bad binding): never fall back.
    Refused(String),
}

/// A session ready for reuse: when it was opened, its id, its keys.
type Pooled = (Instant, String, Session);

pub struct E2e {
    pub mode: Mode,
    dir: PathBuf,
    key: Mutex<Option<std::sync::Arc<SigningKey>>>,
    pool: Mutex<HashMap<String, Vec<Pooled>>>,
    known_lock: Mutex<()>,
}

impl Failed {
    pub fn text(self) -> String {
        match self {
            Failed::NotSent(e) | Failed::Unknown(e) | Failed::Refused(e) => e,
        }
    }
}

/// One device as the controller trusts it.
pub struct Device {
    pub relay_id: String,
    pub key: Vec<u8>,
}

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default().join(".it-ai")
}

pub(crate) fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

impl Default for E2e {
    fn default() -> Self {
        E2e::new(Mode::from_env(), home())
    }
}

impl E2e {
    pub fn new(mode: Mode, dir: PathBuf) -> E2e {
        E2e { mode, dir, key: Mutex::new(None), pool: Mutex::new(HashMap::new()), known_lock: Mutex::new(()) }
    }

    fn key(&self) -> Result<std::sync::Arc<SigningKey>, String> {
        let mut k = self.key.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = k.as_ref() {
            return Ok(k.clone());
        }
        let path = self.dir.join("controller-mldsa.key");
        let key = match std::fs::read(&path) {
            Ok(der) => SigningKey::from_pkcs8(&der).map_err(|e| format!("{}: {e}", path.display()))?,
            Err(_) => {
                let key = SigningKey::generate().map_err(|e| e.to_string())?;
                write_private(&path, &key.to_pkcs8().map_err(|e| e.to_string())?).map_err(|e| format!("{}: {e}", path.display()))?;
                key
            }
        };
        let key = std::sync::Arc::new(key);
        *k = Some(key.clone());
        Ok(key)
    }

    /// The device's key, if it has E2E1 and the hub vouches for it, checked against (or pinned
    /// into) known-devices.json.
    pub fn trust(&self, relay_id: &str, key_hex: Option<&str>, binding_hex: Option<&str>, hub_key: Option<&[u8]>) -> Result<Option<Device>, String> {
        let (Some(key), Some(binding)) = (key_hex.and_then(wire::unhex), binding_hex.and_then(wire::unhex)) else {
            return Ok(None);
        };
        let Some(hub_key) = hub_key else {
            return Ok(None);
        };
        if !e2e::binding_ok(hub_key, relay_id, &key, &binding) {
            return Err(format!("e2e1: the hub's binding for {relay_id}'s key does not verify; refusing"));
        }
        let fp = it_ai_crypto::pq::fingerprint(&key);
        let file = self.dir.join("known-devices.json");
        let _g = self.known_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut m: serde_json::Map<String, serde_json::Value> =
            std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).and_then(|v| v.as_object().cloned()).unwrap_or_default();
        match m.get(relay_id).and_then(|v| v.as_str()) {
            Some(p) if p == fp => {}
            Some(p) => {
                return Err(format!(
                    "e2e1: {relay_id}'s device key changed: pinned {p}, now {fp}. Refusing end-to-end. If the device was re-enrolled or reinstalled, remove its line from {}.",
                    file.display()
                ))
            }
            None => {
                m.insert(relay_id.to_string(), serde_json::json!(fp));
                let _ = write_private(&file, serde_json::to_string_pretty(&serde_json::Value::Object(m)).unwrap_or_default().as_bytes());
            }
        }
        Ok(Some(Device { relay_id: relay_id.to_string(), key }))
    }

    fn take(&self, relay_id: &str) -> Option<(String, Session)> {
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let v = p.get_mut(relay_id)?;
        while let Some((born, sid, s)) = v.pop() {
            if born.elapsed() < SESSION_MAX_AGE {
                return Some((sid, s));
            }
        }
        None
    }

    fn put_back(&self, relay_id: &str, sid: String, s: Session) {
        let mut p = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        let v = p.entry(relay_id.to_string()).or_default();
        if v.len() < POOL_MAX {
            v.push((Instant::now(), sid, s));
        }
    }

    async fn open(&self, ctl: &crate::Controller, target: &str, dev: &Device) -> Result<(String, Session), Failed> {
        let key = self.key().map_err(Failed::NotSent)?;
        let (opening, body) = e2e::Opening::new(&dev.relay_id, &key).map_err(|e| Failed::NotSent(e.to_string()))?;
        let url = ctl.hub_url("e2e/open", &format!("target={}", crate::op::urlencode(target)));
        let r = ctl.client().post(url).json(&body).timeout(Duration::from_secs(60)).send().await.map_err(|e| Failed::NotSent(e.to_string()))?;
        let st = r.status().as_u16();
        let v: serde_json::Value = r.json().await.unwrap_or_default();
        if st != 200 {
            let why = v.get("error").and_then(|x| x.as_str()).unwrap_or("").to_string();
            return Err(Failed::NotSent(format!("e2e1 open: HTTP {st} {why}")));
        }
        opening.finish(&v, &dev.key).map_err(|e| match e {
            e2e::E2eError::Refused(m) => Failed::Refused(format!("e2e1: {m}")),
            e => Failed::NotSent(e.to_string()),
        })
    }

    /// Run `op` on the device end to end. `cap`: the hub's capability for it.
    /// `approval`: a strict-mode grant (`X-IT-AI-Approval`, gov.rs) to send with it.
    pub async fn call(&self, ctl: &crate::Controller, target: &str, dev: &Device, op: &Op, cap: &str, approval: Option<&str>) -> Result<reqwest::Response, Failed> {
        let (meta, body) = inner_request(op, cap, ctl.actor(), approval);
        for attempt in 0..2 {
            let (sid, mut s) = match (attempt, self.take(&dev.relay_id)) {
                (0, Some(x)) => x,
                _ => self.open(ctl, target, dev).await?,
            };
            let (n, sealed) = s.seal(wire::AAD_REQ, &wire::pack(&meta, &body)).map_err(|e| Failed::NotSent(e.to_string()))?;
            let url = ctl.hub_url("e2e/call", &format!("target={}&sid={sid}", crate::op::urlencode(target)));
            let r = ctl
                .client()
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(wire::frame(n, &sealed))
                .timeout(op.timeout)
                .send()
                .await
                .map_err(|e| Failed::Unknown(e.to_string()))?;
            let st = r.status().as_u16();
            let bytes = r.bytes().await.map_err(|e| Failed::Unknown(e.to_string()))?;
            // A session the device no longer holds (it restarted): the request did not run.
            if st == 401 && bytes.as_ref() == e2e::UNKNOWN_SESSION.as_bytes() {
                continue;
            }
            if st != 200 {
                return Err(Failed::Unknown(format!("e2e1 call: HTTP {st} {}", String::from_utf8_lossy(&bytes).chars().take(200).collect::<String>())));
            }
            let (rn, ct) = wire::unframe(&bytes).ok_or_else(|| Failed::Unknown("e2e1: short response".into()))?;
            let pt = s.open(wire::AAD_RESP, rn, ct).map_err(|e| Failed::Unknown(format!("e2e1 response: {e}")))?;
            let (m, b) = wire::unpack(&pt).ok_or_else(|| Failed::Unknown("e2e1: bad response framing".into()))?;
            let status = m.get("s").and_then(|x| x.as_u64()).unwrap_or(502) as u16;
            let mut hr = http::Response::builder().status(status);
            for (k, v) in wire::headers_from(m.get("h").unwrap_or(&serde_json::Value::Null)) {
                hr = hr.header(k, v);
            }
            let resp = hr.body(b.to_vec()).map_err(|e| Failed::Unknown(e.to_string()))?;
            self.put_back(&dev.relay_id, sid, s);
            return Ok(reqwest::Response::from(resp));
        }
        Err(Failed::NotSent("e2e1: the device refused a fresh session".into()))
    }
}

/// The agent-shaped request LAN-direct would send, as E2E1's inner meta and body. No `dtok`:
/// the device takes the session itself as that proof, and the capability as the hub's yes.
/// The same op always gives the same method, path and body (the multipart boundary comes from the
/// content), so a strict-mode approval of one request (gov.rs) matches it when it is sent again.
pub fn inner_request(op: &Op, cap: &str, actor: &str, approval: Option<&str>) -> (serde_json::Value, Vec<u8>) {
    let q = encode_query(&op.query);
    let path = if q.is_empty() { format!("/{}", op.path) } else { format!("/{}?{q}", op.path) };
    let method = match op.method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
    };
    let mut headers = vec![(it_ai_cap::HEADER.to_string(), cap.to_string())];
    if !actor.is_empty() {
        headers.push((it_ai_cap::ACTOR_HEADER.to_string(), it_ai_cap::actor_encode(actor)));
    }
    if let Some(a) = approval {
        headers.push((it_ai_gov::approval::HEADER.to_string(), a.to_string()));
    }
    let body = match &op.body {
        Body::Empty => Vec::new(),
        Body::Json(v) => {
            headers.push(("Content-Type".into(), "application/json".into()));
            v.to_string().into_bytes()
        }
        Body::Raw(b) => {
            headers.push(("Content-Type".into(), "application/octet-stream".into()));
            b.clone()
        }
        Body::Multipart { file_name, bytes, fields } => {
            let mut h = it_ai_crypto::Sha256::new();
            h.update(file_name.as_bytes());
            h.update(bytes);
            for (k, v) in fields {
                h.update(k.as_bytes());
                h.update(v.as_bytes());
            }
            let boundary = format!("itai-e2e1-{}", it_ai_crypto::hex(&h.finalize()[..12]));
            headers.push(("Content-Type".into(), format!("multipart/form-data; boundary={boundary}")));
            multipart(&boundary, file_name, bytes, fields)
        }
    };
    (serde_json::json!({"m": method, "p": path, "h": wire::headers_json(&headers)}), body)
}

/// The same form reqwest builds for LAN-direct and the relay: the file part first, then fields.
fn multipart(boundary: &str, file_name: &str, bytes: &[u8], fields: &[(String, String)]) -> Vec<u8> {
    let clean = |s: &str| s.replace(['"', '\r', '\n'], "_");
    let mut v = Vec::with_capacity(bytes.len() + 512);
    v.extend_from_slice(
        format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n", clean(file_name)).as_bytes(),
    );
    v.extend_from_slice(bytes);
    v.extend_from_slice(b"\r\n");
    for (k, val) in fields {
        v.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n{val}\r\n", clean(k)).as_bytes());
    }
    v.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    v
}
