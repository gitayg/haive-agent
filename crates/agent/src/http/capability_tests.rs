//! The LAN-direct capability gate with the hub's ML-DSA-65 key (docs/PQ-SIGNATURES.md part 2):
//! which tokens an agent accepts with which keys, what its hello says, and that a real
//! ML-DSA-65 token (~4.7 KB) arrives intact in the `X-IT-AI-Capability` header on the
//! agent's own HTTP server (vendored tiny_http).

use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use it_ai_cap::CapError;

use super::{capability_payload, header_value, hello_cap_algs, CapKeys};

const NOW: u64 = 1_700_000_010;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

fn ed_key() -> SigningKey {
    SigningKey::from_bytes(&[1; 32])
}

fn mldsa_key() -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[1; 32]).unwrap()
}

fn payload(envelope: &str) -> String {
    format!(
        r#"{{{envelope}"dev":"hc-t","op":"exec","arg":"{}","iat":1700000000,"exp":1700000060,"nonce":"{}"}}"#,
        it_ai_cap::arg_hash("id"),
        "1".repeat(32)
    )
}

fn ed_token(envelope: &str) -> String {
    let p = payload(envelope);
    format!("{}.{}", b64().encode(&p), b64().encode(ed_key().sign(p.as_bytes()).to_bytes()))
}

fn mldsa_token() -> String {
    let p = payload(r#""v":2,"alg":"ml-dsa-65","#);
    let mut sig = vec![0u8; it_ai_crypto::MLDSA65_SIGNATURE_LEN];
    mldsa_key().sign(p.as_bytes(), &mut sig).unwrap();
    format!("{}.{}", b64().encode(&p), b64().encode(sig))
}

fn keys(ed: bool, mldsa: bool) -> CapKeys {
    let ed_hex = it_ai_crypto::hex(&ed_key().verifying_key().to_bytes());
    let mldsa_hex = it_ai_crypto::hex(mldsa_key().public_key().as_ref());
    CapKeys::new("hc-t", ed.then_some(ed_hex.as_str()), mldsa.then_some(mldsa_hex.as_str()))
}

fn check(k: &CapKeys, token: &str) -> Result<&'static str, CapError> {
    let body = serde_json::json!({"cmd": "id"});
    capability_payload(k, Some(token), "/exec", Some(&body), NOW).map(|p| p.alg)
}

#[test]
fn holding_the_ml_dsa_key_it_accepts_ml_dsa_tokens_only() {
    let k = keys(true, true);
    assert_eq!(check(&k, &mldsa_token()), Ok("ml-dsa-65"));
    assert_eq!(check(&k, &ed_token(r#""v":1,"#)), Err(CapError::UnsupportedAlg), "v1 ed25519");
    assert_eq!(check(&k, &ed_token(r#""v":2,"alg":"ed25519","#)), Err(CapError::UnsupportedAlg), "v2 ed25519");
}

#[test]
fn without_the_ml_dsa_key_it_keeps_to_ed25519() {
    let k = keys(true, false);
    assert_eq!(check(&k, &ed_token(r#""v":1,"#)), Ok("ed25519"));
    assert_eq!(check(&k, &ed_token(r#""v":2,"alg":"ed25519","#)), Ok("ed25519"));
    assert_eq!(check(&k, &mldsa_token()), Err(CapError::UnsupportedAlg));
}

#[test]
fn with_no_key_every_request_is_refused() {
    assert_eq!(check(&keys(false, false), &ed_token(r#""v":1,"#)), Err(CapError::Missing));
    let body = serde_json::json!({"cmd": "id"});
    assert_eq!(capability_payload(&keys(true, true), None, "/exec", Some(&body), NOW).err(), Some(CapError::Missing));
}

#[test]
fn a_malformed_ml_dsa_key_is_not_held() {
    let k = CapKeys::new("hc-t", None, Some("abcd"));
    assert_eq!((k.mldsa65.is_some(), k.algs()), (false, vec![]));
}

/// `cap_algs` is in the hello only when the agent holds the ML-DSA key, and then lists every
/// algorithm it holds a key for (the contract's `["ed25519", "ml-dsa-65"]`).
#[test]
fn the_hello_advertises_ml_dsa_65_only_when_it_holds_the_key() {
    assert_eq!(keys(true, true).algs(), ["ed25519", "ml-dsa-65"]);
    assert_eq!(hello_cap_algs(&keys(true, true).algs()), Some(serde_json::json!(["ed25519", "ml-dsa-65"])));
    assert_eq!(keys(true, false).algs(), ["ed25519"]);
    assert_eq!(hello_cap_algs(&keys(true, false).algs()), None);
}

/// tiny_http reads header lines with no length limit, and ureq (the agent's own client) sends
/// one this long: the ~4.7 KB token reaches the gate byte for byte and verifies.
#[test]
fn a_4_7_kb_ml_dsa_token_arrives_intact_in_the_header() {
    let token = mldsa_token();
    assert!(token.len() > 4600, "{}", token.len());
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rq = server.recv().unwrap();
        let got = header_value(&rq, it_ai_cap::HEADER);
        let body = serde_json::json!({"cmd": "id"});
        let verdict = capability_payload(&keys(false, true), got.as_deref(), "/exec", Some(&body), NOW).map(|p| p.alg);
        let _ = tx.send((got, verdict));
        let _ = rq.respond(tiny_http::Response::from_string("ok"));
    });
    let r = ureq::post(&format!("http://127.0.0.1:{port}/exec")).set(it_ai_cap::HEADER, &token).send_string("{}");
    assert_eq!(r.map(|r| r.status()).ok(), Some(200));
    let (got, verdict) = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    assert_eq!(got.as_deref(), Some(token.as_str()));
    assert_eq!(verdict, Ok("ml-dsa-65"));
}
