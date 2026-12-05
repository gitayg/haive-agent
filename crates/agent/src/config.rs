// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Server-driven agent config: keep the enrollment command minimal and pull the
// rest (e.g. whether to show the tray icon) from the hub, refreshed periodically.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::relaycred::{auth_query, RelayCred};

static TRAY: AtomicBool = AtomicBool::new(true);

/// Whether the hub wants a tray/menu-bar icon shown while the agent runs.
#[allow(dead_code)]
pub fn tray_enabled() -> bool {
    TRAY.load(Ordering::Relaxed)
}

pub(crate) fn config_url(hub: &str, relay_id: &str, token: &str) -> String {
    format!("{}/relay/config?{}", hub.trim_end_matches('/'), auth_query(relay_id, token))
}

pub(crate) fn cap_key_url(hub: &str, relay_id: &str, token: &str) -> String {
    format!("{}/relay/cap-key?{}", hub.trim_end_matches('/'), auth_query(relay_id, token))
}

pub(crate) fn cap_key_mldsa_url(hub: &str, relay_id: &str, token: &str) -> String {
    format!("{}/relay/cap-key-mldsa?{}", hub.trim_end_matches('/'), auth_query(relay_id, token))
}

pub(crate) fn cert_url(hub: &str, relay_id: &str, token: &str) -> String {
    format!("{}/relay/cert?{}", hub.trim_end_matches('/'), auth_query(relay_id, token))
}

/// Poll `{hub}/relay/config` every 60s and apply the returned config. The token
/// and base are read from the shared credential on every poll, so a switch is picked up.
pub fn start_poll(cred: Arc<RelayCred>) {
    std::thread::spawn(move || loop {
        let url = config_url(&cred.base(), cred.relay_id(), &cred.token());
        if let Ok(r) = crate::relay_redirect::get(&cred, &url, None) {
            if let Ok(v) = r.into_json::<serde_json::Value>() {
                if let Some(tray) = v.get("tray").and_then(|x| x.as_bool()) {
                    TRAY.store(tray, Ordering::Relaxed);
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(60));
    });
}

/// A startup fetch made with the shared credential. These run before the first
/// hello, so a device secret the hub has revoked would otherwise cost the cap key
/// and the hub cert for the whole run. On a 401 to a device secret, fall back to
/// the enrollment token supplied on this start exactly as a hello does
/// (`RelayCred::rejected`), and retry once; the first hello then re-enrolls.
/// Holds `hello_lock` so no hello can issue a secret between the try and the fallback.
/// `call` maps its error to `unauthorized(e)`: whether the hub answered 401.
fn call_with_fallback(cred: &RelayCred, call: impl Fn(&str) -> Result<ureq::Response, bool>) -> Option<ureq::Response> {
    let _g = cred.hello_lock.lock().unwrap_or_else(|e| e.into_inner());
    let (token, was_device) = (cred.token(), cred.is_device());
    match call(&token) {
        Ok(r) => Some(r),
        Err(true) if was_device => {
            eprintln!("relay: device credential rejected — re-enroll this device");
            if !cred.rejected() {
                return None;
            }
            eprintln!("relay: falling back to the enrollment token supplied on this start to re-enroll");
            call(&cred.token()).ok()
        }
        Err(_) => None,
    }
}

fn unauthorized(e: ureq::Error) -> bool {
    matches!(e, ureq::Error::Status(401, _))
}

/// Fetch the hub's ed25519 capability public key (64 lowercase hex characters),
/// which is what the agent verifies LAN-direct capability tokens against.
///
/// Taken over `/relay/*` — the channel `relay_ok` already authenticates with the
/// enrollment token — because the agent holds no MCP token and so cannot reach
/// the `/m/cap-key` copy the controllers use. Both serve the same key.
///
/// Beyond the rejected-secret fallback there is no retry: None means the direct
/// path stays closed (see `http::CAP_PUBKEY`), and the agent runs on the relay.
pub fn fetch_cap_key(cred: &RelayCred) -> Option<String> {
    fetch_hex_key(cred, cap_key_url, 64)
}

/// Fetch the hub's ML-DSA-65 capability public key (3904 lowercase hex characters: the raw
/// 1952-byte FIPS 204 key), docs/PQ-SIGNATURES.md. None from a hub older than 3.43.0 (404) or on
/// any failure: the agent then keeps to ed25519 tokens and does not advertise `ml-dsa-65`.
pub fn fetch_cap_key_mldsa(cred: &RelayCred) -> Option<String> {
    fetch_hex_key(cred, cap_key_mldsa_url, it_ai_crypto::MLDSA65_PUBLIC_KEY_LEN * 2)
}

fn fetch_hex_key(cred: &RelayCred, url: fn(&str, &str, &str) -> String, len: usize) -> Option<String> {
    let timeout = Some(std::time::Duration::from_secs(10));
    let get = |tok: &str| crate::relay_redirect::get(cred, &url(&cred.base(), cred.relay_id(), tok), timeout).map_err(unauthorized);
    let body = call_with_fallback(cred, get)?.into_string().ok()?;
    let key = body.trim().to_string();
    (key.len() == len).then_some(key)
}

/// Ask the hub to sign a leaf cert for this agent (SANs = our LAN IPs + a stable
/// name), so a same-LAN controller can validate a direct connection against the
/// hub CA. Returns (cert_pem, key_pem) bytes, or None to fall back to self-signed.
pub fn fetch_hub_cert(cred: &RelayCred, sans: Vec<String>) -> Option<(Vec<u8>, Vec<u8>)> {
    request_hub_cert(cred, serde_json::json!({ "relay_id": cred.relay_id(), "sans": sans }))
}

/// The same request for an ML-DSA-65 leaf signed by the hub's ML-DSA CA (hub 3.43.0+,
/// docs/PQ-SIGNATURES.md part 3), which the LAN listener serves to 3.24+ controllers. A hub that
/// predates it ignores `alg` and answers an ECDSA leaf: None then, and the agent holds no ML-DSA
/// chain.
pub fn fetch_hub_cert_mldsa(cred: &RelayCred, sans: Vec<String>) -> Option<(Vec<u8>, Vec<u8>)> {
    let (cert, key) = request_hub_cert(cred, serde_json::json!({ "relay_id": cred.relay_id(), "sans": sans, "alg": "ml-dsa-65" }))?;
    it_ai_crypto::tls::is_mldsa65_pair(&cert, &key).then_some((cert, key))
}

fn request_hub_cert(cred: &RelayCred, body: serde_json::Value) -> Option<(Vec<u8>, Vec<u8>)> {
    let body = body.to_string();
    let (timeout, json) = (Some(std::time::Duration::from_secs(10)), crate::relay_redirect::Body::Bytes);
    let post = |tok: &str| {
        crate::relay_redirect::post(cred, &cert_url(&cred.base(), cred.relay_id(), tok), json(Some("application/json"), body.as_bytes()), timeout).map_err(unauthorized)
    };
    let r = call_with_fallback(cred, post)?;
    let v: serde_json::Value = r.into_json().ok()?;
    let cert = v.get("cert")?.as_str()?.as_bytes().to_vec();
    let key = v.get("key")?.as_str()?.as_bytes().to_vec();
    Some((cert, key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relaycred::Resolved;

    const KEY: &str = "abababababababababababababababababababababababababababababababab";

    fn mldsa_key() -> String {
        "cd".repeat(it_ai_crypto::MLDSA65_PUBLIC_KEY_LEN)
    }

    /// A hub that has revoked `hdev_revoked` (401, as `relay_ok` answers) and
    /// still accepts the enrollment token `htok_e`. Returns its base URL.
    fn fake_hub() -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            for mut rq in server.incoming_requests() {
                let mut body = String::new();
                let _ = std::io::Read::read_to_string(rq.as_reader(), &mut body);
                let url = rq.url().to_string();
                let ok = url.split_once('?').is_some_and(|(_, q)| q.split('&').any(|kv| kv == "tok=htok_e"));
                let resp = match (ok, url.split('?').next().unwrap_or("")) {
                    (false, _) => tiny_http::Response::from_string("device credential rejected").with_status_code(401),
                    (true, "/relay/cap-key") => tiny_http::Response::from_string(KEY),
                    (true, "/relay/cap-key-mldsa") => tiny_http::Response::from_string(format!("{}\n", mldsa_key())),
                    (true, "/relay/cert") => tiny_http::Response::from_string(r#"{"cert":"C","key":"K"}"#),
                    _ => tiny_http::Response::from_string("").with_status_code(404),
                };
                let _ = rq.respond(resp);
            }
        });
        format!("http://127.0.0.1:{port}")
    }

    fn cred(hub: &str, tag: &str, supplied: Option<&str>) -> RelayCred {
        let file = std::env::temp_dir().join(format!("it-ai-config-{tag}-{}", std::process::id())).join("relay.cred");
        let r = Resolved { token: "hdev_revoked".into(), is_device: true, supplied_enroll: supplied.map(String::from) };
        RelayCred::new(hub, "hc-1", file, r)
    }

    #[test]
    fn startup_fetches_recover_from_a_rejected_device_secret() {
        let hub = fake_hub();
        // Revoked secret + an enrollment token supplied on this start: both
        // fetches fall back to it, and the credential the first hello will use
        // (with ds=1) is the enrollment token, so it re-enrolls.
        let c = cred(&hub, "cap", Some("htok_e"));
        assert_eq!(fetch_cap_key(&c).as_deref(), Some(KEY));
        assert_eq!((c.token(), c.is_device()), ("htok_e".to_string(), false));
        let c = cred(&hub, "mldsa", Some("htok_e"));
        assert_eq!(fetch_cap_key_mldsa(&c), Some(mldsa_key()));
        let c = cred(&hub, "cert", Some("htok_e"));
        assert_eq!(fetch_hub_cert(&c, vec![]), Some((b"C".to_vec(), b"K".to_vec())));
        // Nothing to fall back to: no key, and the secret is kept.
        let c = cred(&hub, "none", None);
        assert_eq!(fetch_cap_key(&c), None);
        assert_eq!((c.token(), c.is_device()), ("hdev_revoked".to_string(), true));
    }

    /// A hub older than 3.43.0 has no `/relay/cap-key-mldsa` (404), and a body of the wrong
    /// length is not a key: either way None, and the agent stays on ed25519.
    #[test]
    fn no_ml_dsa_key_from_an_old_hub_or_a_wrong_length() {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        std::thread::spawn(move || {
            for rq in server.incoming_requests() {
                let resp = match rq.url().split('?').next().unwrap_or("") {
                    "/relay/cap-key" => tiny_http::Response::from_string(KEY),
                    "/relay/cap-key-mldsa" if rq.url().contains("short") => tiny_http::Response::from_string(KEY),
                    _ => tiny_http::Response::from_string("").with_status_code(404),
                };
                let _ = rq.respond(resp);
            }
        });
        let hub = format!("http://127.0.0.1:{port}");
        let r = Resolved { token: "htok_e".into(), is_device: false, supplied_enroll: None };
        let file = std::env::temp_dir().join(format!("it-ai-config-old-{}", std::process::id())).join("relay.cred");
        let c = RelayCred::new(&hub, "hc-1", file, r);
        assert_eq!(fetch_cap_key(&c).as_deref(), Some(KEY));
        assert_eq!(fetch_cap_key_mldsa(&c), None);
        assert_eq!(fetch_hex_key(&c, |h, _, _| format!("{h}/relay/cap-key-mldsa?short"), 3904), None);
    }

    const LEAF_MLDSA: (&str, &str) = (include_str!("../../crypto/src/testdata/lan/leaf-mldsa65.pem"), include_str!("../../crypto/src/testdata/lan/leaf-mldsa65.key"));
    const LEAF_ECDSA: (&str, &str) = (include_str!("../../crypto/src/testdata/lan/leaf-ecdsa.pem"), include_str!("../../crypto/src/testdata/lan/leaf-ecdsa.key"));

    /// `/relay/cert` as a hub of either generation answers it: a 3.43.0+ hub signs an ML-DSA-65
    /// leaf when asked with `"alg": "ml-dsa-65"`, an older one ignores `alg` (ECDSA leaf).
    /// Records each request body.
    fn cert_hub(pq_hub: bool) -> (String, std::sync::mpsc::Receiver<serde_json::Value>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut rq in server.incoming_requests() {
                let v: serde_json::Value = serde_json::from_reader(rq.as_reader()).unwrap_or_default();
                let (cert, key) = if pq_hub && v["alg"] == "ml-dsa-65" { LEAF_MLDSA } else { LEAF_ECDSA };
                let _ = tx.send(v);
                let _ = rq.respond(tiny_http::Response::from_string(serde_json::json!({"ok": true, "cert": cert, "key": key}).to_string()));
            }
        });
        (format!("http://127.0.0.1:{port}"), rx)
    }

    #[test]
    fn an_ml_dsa_leaf_is_kept_only_when_the_hub_returned_one() {
        for pq_hub in [true, false] {
            let (hub, bodies) = cert_hub(pq_hub);
            let r = Resolved { token: "htok_e".into(), is_device: false, supplied_enroll: None };
            let file = std::env::temp_dir().join(format!("it-ai-config-cert-{pq_hub}-{}", std::process::id())).join("relay.cred");
            let c = RelayCred::new(&hub, "hc-1", file, r);
            let sans = vec!["10.0.0.5".to_string()];
            assert_eq!(fetch_hub_cert(&c, sans.clone()), Some((LEAF_ECDSA.0.as_bytes().to_vec(), LEAF_ECDSA.1.as_bytes().to_vec())));
            assert_eq!(bodies.recv().unwrap(), serde_json::json!({"relay_id": "hc-1", "sans": ["10.0.0.5"]}));
            let want = pq_hub.then(|| (LEAF_MLDSA.0.as_bytes().to_vec(), LEAF_MLDSA.1.as_bytes().to_vec()));
            assert_eq!(fetch_hub_cert_mldsa(&c, sans), want, "pq hub: {pq_hub}");
            assert_eq!(bodies.recv().unwrap(), serde_json::json!({"relay_id": "hc-1", "sans": ["10.0.0.5"], "alg": "ml-dsa-65"}));
        }
    }

    /// The returned key must be ML-DSA-65 and belong to the leaf.
    #[test]
    fn an_ml_dsa_pair_is_recognised() {
        assert!(it_ai_crypto::tls::is_mldsa65_pair(LEAF_MLDSA.0.as_bytes(), LEAF_MLDSA.1.as_bytes()));
        assert!(!it_ai_crypto::tls::is_mldsa65_pair(LEAF_ECDSA.0.as_bytes(), LEAF_ECDSA.1.as_bytes()));
        assert!(!it_ai_crypto::tls::is_mldsa65_pair(LEAF_MLDSA.0.as_bytes(), LEAF_ECDSA.1.as_bytes()));
        assert!(!it_ai_crypto::tls::is_mldsa65_pair(b"C", b"K"));
    }
}
