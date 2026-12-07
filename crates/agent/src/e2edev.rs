// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// E2E1, the device's side (docs/PQ-CHANNEL.md section 4): end to end with a controller, through
// the hub, which carries the sealed requests without being able to read them.
//
// The device's identity is an ML-DSA-65 key in `<agent home>/.it-ai/device-mldsa.key` (0600),
// made on first start and announced in every hello (`e2e_key`); the hub signs a binding of it to
// this relay id for controllers. `POST /e2e/v1/open` (relayed by the hub) checks the hub's
// capability and the controller's signature and answers signed by this key. `POST /e2e/v1/call`
// opens one sealed request and runs it through `http::handle` exactly as a LAN-direct request:
// from a non-loopback address, so the per-device token and the hub's per-operation capability
// are required as they are on the LAN. Nothing about the inner request is trusted because it
// came through the hub.

use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use it_ai_crypto::pq::{Session, SigningKey};
use it_ai_hc1::{e2e, wire};
use tiny_http::{Header, Method, Request, Response};

type Resp = Response<std::io::Cursor<Vec<u8>>>;

/// The address an inner request appears to come from (TEST-NET-1, RFC 5737): not loopback, so
/// `http::handle` applies the LAN rules; never a real peer.
pub const INNER_ADDR: &str = "192.0.2.1:443";
const MAX_SESSIONS: usize = 256;
const MAX_RESPONSE: usize = 128 * 1024 * 1024;
const FILE: &str = "device-mldsa.key";

static KEY: OnceLock<SigningKey> = OnceLock::new();
static RELAY_ID: OnceLock<String> = OnceLock::new();

struct Entry {
    s: Session,
    born: Instant,
    /// The hub's governance mode for this session (its capability's `mode`).
    mode: String,
    /// The controller's key fingerprint (its capability's `ctl_fp`): an approval names it.
    ctl_fp: String,
    /// The hub's MCP token id the session was opened for (its capability's `token`).
    token: String,
}

fn sessions() -> &'static Mutex<HashMap<String, Entry>> {
    static S: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Load this device's key, or make it. `dir` is the agent's `.it-ai`.
pub fn init(dir: &Path, relay_id: &str) -> Result<String, String> {
    let _ = RELAY_ID.set(relay_id.to_string());
    let path = dir.join(FILE);
    let key = match std::fs::read(&path) {
        Ok(der) => SigningKey::from_pkcs8(&der).map_err(|e| format!("{}: {e}", path.display()))?,
        Err(_) => {
            let k = SigningKey::generate().map_err(|e| e.to_string())?;
            write_private(&path, &k.to_pkcs8().map_err(|e| e.to_string())?).map_err(|e| format!("{}: {e}", path.display()))?;
            k
        }
    };
    let fp = it_ai_crypto::pq::fingerprint(&key.public());
    let _ = KEY.set(key);
    Ok(fp)
}

/// Hex of the public key, for the hello; None until `init` ran.
pub fn public_hex() -> Option<String> {
    KEY.get().map(|k| it_ai_crypto::hex(&k.public()))
}

/// This device's E2E1 key: it also signs approval requests and audit records (gov.rs).
pub fn key() -> Option<&'static SigningKey> {
    KEY.get()
}

pub fn public() -> Option<Vec<u8>> {
    KEY.get().map(|k| k.public())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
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
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn json(v: &serde_json::Value, code: u16) -> Resp {
    Response::from_string(v.to_string()).with_status_code(code).with_header(Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap())
}

/// `POST /e2e/v1/open`. `hub_key`: the hub's ML-DSA-65 key this agent holds.
pub fn open_ep(req: &mut Request, hub_key: Option<Vec<u8>>) -> Resp {
    let (Some(key), Some(rid)) = (KEY.get(), RELAY_ID.get()) else {
        return json(&serde_json::json!({"ok": false, "error": "this device has no E2E1 key"}), 503);
    };
    let Some(hub_key) = hub_key else {
        return json(&serde_json::json!({"ok": false, "error": "this device does not hold the hub's ML-DSA-65 key"}), 503);
    };
    let mut body = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::Read::take(req.as_reader(), 64 * 1024), &mut body);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
    match e2e::accept(&v, rid, &[hub_key], key, now()) {
        Ok((sid, s, answer, granted)) => {
            let mut m = sessions().lock().unwrap_or_else(|e| e.into_inner());
            m.retain(|_, e| e.born.elapsed() < Duration::from_secs(e2e::SESSION_LIFETIME_SECS));
            if m.len() >= MAX_SESSIONS {
                if let Some(oldest) = m.iter().min_by_key(|(_, e)| e.born).map(|(k, _)| k.clone()) {
                    m.remove(&oldest);
                }
            }
            m.insert(sid, Entry { s, born: Instant::now(), mode: granted.mode, ctl_fp: granted.ctl_fp, token: granted.token });
            json(&answer, 200)
        }
        Err(e) => json(&serde_json::json!({"ok": false, "error": e.to_string()}), 403),
    }
}

struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let mut v = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if v.len() + b.len() > MAX_RESPONSE + 64 * 1024 {
            return Err(std::io::Error::other("response too large for E2E1"));
        }
        v.extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Paths an inner request may not name: the channel itself, and the endless streams.
fn refused_inner(path: &str) -> bool {
    path.starts_with("/e2e/") || matches!(path, "/stream" | "/camstream")
}

/// `POST /e2e/v1/call?sid=…`: one sealed request, run by `run` (http::handle), sealed back.
pub fn call_ep(req: &mut Request, sid: &str, run: impl FnOnce(Request)) -> Resp {
    let Some(mut entry) = sessions().lock().unwrap_or_else(|e| e.into_inner()).remove(sid) else {
        return Response::from_string(e2e::UNKNOWN_SESSION).with_status_code(401);
    };
    if entry.born.elapsed() >= Duration::from_secs(e2e::SESSION_LIFETIME_SECS) {
        return Response::from_string(e2e::UNKNOWN_SESSION).with_status_code(401);
    }
    let mut framed = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::Read::take(req.as_reader(), 110 * 1024 * 1024), &mut framed).is_err() {
        return Response::from_string("bad body").with_status_code(400);
    }
    // A message that fails to open ends the session: counters can no longer agree.
    let Some((n, ct)) = wire::unframe(&framed) else {
        return Response::from_string("bad frame").with_status_code(400);
    };
    let Ok(pt) = entry.s.open(wire::AAD_REQ, n, ct) else {
        return Response::from_string(e2e::UNKNOWN_SESSION).with_status_code(401);
    };
    let (status, headers, body) = match wire::unpack(&pt) {
        Some((meta, body)) => run_inner(&meta, body, &entry, run),
        None => (400, vec![], b"bad inner request".to_vec()),
    };
    let meta = serde_json::json!({"s": status, "h": wire::headers_json(&headers)});
    let sealed = entry.s.seal(wire::AAD_RESP, &wire::pack(&meta, &body));
    match sealed {
        Ok((rn, ct)) => {
            sessions().lock().unwrap_or_else(|e| e.into_inner()).insert(sid.to_string(), entry);
            Response::from_data(wire::frame(rn, &ct)).with_header(Header::from_bytes(&b"Content-Type"[..], &b"application/octet-stream"[..]).unwrap())
        }
        Err(_) => Response::from_string(e2e::UNKNOWN_SESSION).with_status_code(401),
    }
}

type Parsed = (u16, Vec<(String, String)>, Vec<u8>);

fn run_inner(meta: &serde_json::Value, body: &[u8], entry: &Entry, run: impl FnOnce(Request)) -> Parsed {
    let method = meta.get("m").and_then(|x| x.as_str()).unwrap_or("");
    let path = meta.get("p").and_then(|x| x.as_str()).unwrap_or("");
    let bare = path.split('?').next().unwrap_or("");
    if !path.starts_with('/') || refused_inner(bare) {
        return (403, vec![], format!("{bare} is not reachable over E2E1").into_bytes());
    }
    let Ok(method) = method.parse::<Method>() else {
        return (400, vec![], b"bad method".to_vec());
    };
    let pairs: Vec<(String, String)> = wire::headers_from(meta.get("h").unwrap_or(&serde_json::Value::Null))
        .into_iter()
        .filter(|(k, _)| !matches!(k.to_ascii_lowercase().as_str(), "host" | "content-length" | "transfer-encoding" | "connection" | "expect"))
        .collect();
    // Strict governance (gov.rs): classified, approved and audited here, on the device.
    let governed = match crate::gov::gate_inner(method.as_str(), path, &pairs, body, &entry.ctl_fp, &entry.token, &entry.mode) {
        crate::gov::Gate::Open => None,
        crate::gov::Gate::Run(p) => Some(p),
        crate::gov::Gate::Answer(code, h, b) => return (code, h, b),
    };
    let headers: Vec<Header> = pairs.iter().filter_map(|(k, v)| Header::from_bytes(k.as_bytes(), v.as_bytes()).ok()).collect();
    let out = Arc::new(Mutex::new(Vec::new()));
    let addr: SocketAddr = INNER_ADDR.parse().expect("valid address");
    let Some(inner) = tiny_http::synthetic_request(method, path.to_string(), headers, addr, body.to_vec(), Capture(out.clone())) else {
        return (400, vec![], b"bad inner request".to_vec());
    };
    run(inner);
    let raw = std::mem::take(&mut *out.lock().unwrap_or_else(|e| e.into_inner()));
    let parsed = parse_response(&raw).unwrap_or((502, vec![], b"the device wrote no response".to_vec()));
    if let Some(p) = governed {
        crate::gov::finish(p, parsed.0, &parsed.2);
    }
    parsed
}

fn parse_response(raw: &[u8]) -> Option<Parsed> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !matches!(k.to_ascii_lowercase().as_str(), "content-length" | "transfer-encoding" | "connection" | "server" | "date"))
        .collect();
    Some((status, headers, raw[end + 4..].to_vec()))
}

/// Whether a request is an E2E1 inner one (for the monitor's "via").
pub fn is_inner(addr: Option<&SocketAddr>) -> bool {
    addr.map(|a| a.to_string() == INNER_ADDR).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str, body: Vec<u8>) -> Request {
        tiny_http::synthetic_request(Method::Post, path.to_string(), vec![], "127.0.0.1:1".parse().unwrap(), body, std::io::sink()).unwrap()
    }

    fn body_of(r: Resp) -> (u16, Vec<u8>) {
        let code = r.status_code().0;
        let mut b = Vec::new();
        let _ = std::io::Read::read_to_end(&mut r.into_reader(), &mut b);
        (code, b)
    }

    #[test]
    fn a_sealed_request_runs_through_the_handler_and_comes_back_sealed() {
        let dir = std::env::temp_dir().join(format!("e2edev-{}", it_ai_crypto::hex(&it_ai_crypto::random_bytes::<6>().unwrap())));
        init(&dir, "hc-t1").unwrap();
        // The key is made once and kept.
        let again = SigningKey::from_pkcs8(&std::fs::read(dir.join(FILE)).unwrap()).unwrap();
        assert_eq!(it_ai_crypto::hex(&again.public()), public_hex().unwrap());
        let hub = SigningKey::generate().unwrap();
        let ctl = SigningKey::generate().unwrap();
        let (opening, mut body) = e2e::Opening::new("hc-t1", &ctl).unwrap();
        let kem = wire::unhex(body["kem_pk"].as_str().unwrap()).unwrap();
        let cap = e2e::cap("hc-t1", &ctl.public(), &kem, "hub-readable", "", now());
        body["cap"] = serde_json::json!(it_ai_crypto::hex(&cap));
        body["cap_sig"] = serde_json::json!(it_ai_crypto::hex(&hub.sign(&e2e::cap_message(&cap)).unwrap()));
        // Without the hub's key the device refuses; with another hub's, too.
        assert_eq!(body_of(open_ep(&mut request("/e2e/v1/open", body.to_string().into_bytes()), None)).0, 503);
        let other = SigningKey::generate().unwrap().public();
        assert_eq!(body_of(open_ep(&mut request("/e2e/v1/open", body.to_string().into_bytes()), Some(other))).0, 403);
        let (st, answer) = body_of(open_ep(&mut request("/e2e/v1/open", body.to_string().into_bytes()), Some(hub.public())));
        assert_eq!(st, 200);
        let answer: serde_json::Value = serde_json::from_slice(&answer).unwrap();
        let (sid, mut s) = opening.finish(&answer, &wire::unhex(&public_hex().unwrap()).unwrap()).unwrap();
        let seen = Arc::new(Mutex::new(String::new()));
        for (path, expect) in [("/exec", 200u16), ("/e2e/v1/call", 403), ("/stream", 403)] {
            let meta = serde_json::json!({"m": "POST", "p": path, "h": [["X-IT-AI-Cap", "c"]]});
            let (n, ct) = s.seal(wire::AAD_REQ, &wire::pack(&meta, b"{\"cmd\":\"x\"}")).unwrap();
            let seen2 = seen.clone();
            let r = call_ep(&mut request(&format!("/e2e/v1/call?sid={sid}"), wire::frame(n, &ct)), &sid, move |inner: Request| {
                *seen2.lock().unwrap() = format!("{} {} {}", inner.url(), inner.remote_addr().unwrap(), inner.headers().iter().any(|h| h.field.equiv("X-IT-AI-Cap")));
                let _ = inner.respond(Response::from_string("ran"));
            });
            let (st, framed) = body_of(r);
            assert_eq!(st, 200);
            let (rn, rct) = wire::unframe(&framed).unwrap();
            let pt = s.open(wire::AAD_RESP, rn, rct).unwrap();
            let (m, b) = wire::unpack(&pt).unwrap();
            assert_eq!(m["s"].as_u64().unwrap() as u16, expect, "{path}");
            if expect == 200 {
                assert_eq!(b, b"ran");
                assert_eq!(*seen.lock().unwrap(), format!("/exec {INNER_ADDR} true"));
                assert!(is_inner(Some(&INNER_ADDR.parse().unwrap())));
            }
        }
        // An unknown session is said so, and a tampered message ends the session.
        assert_eq!(body_of(call_ep(&mut request("/e2e/v1/call", vec![0; 40]), "00", |_| {})), (401, e2e::UNKNOWN_SESSION.as_bytes().to_vec()));
        assert_eq!(body_of(call_ep(&mut request("/e2e/v1/call", vec![0; 40]), &sid, |_| {})).0, 401);
        assert_eq!(body_of(call_ep(&mut request("/e2e/v1/call", vec![0; 40]), &sid, |_| {})).0, 401);
    }
}
