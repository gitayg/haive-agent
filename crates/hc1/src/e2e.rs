// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// E2E1, the end-to-end channel between a controller (the MCP, `itai`) and a device, routed by the
// hub, readable only by the two ends: docs/PQ-CHANNEL.md section 4. This module is the protocol
// alone, no transport: the controller's side (`Opening`), the hub's capability (`cap`, which the
// hub repo copies byte for byte) and the device's side (`accept`).
//
// Open (controller → hub → device, as JSON with binary fields in hex):
//   controller: {v:1, suite, relay_id, ctl_key, kem_pk, ecdh_pk, nonce, sig_c}
//     sig_c = ML-DSA-65(controller, "itai/e2e1/open" || SHA-384(T1))
//     T1    = len-prefixed("itai/e2e1/v1", suite, relay_id, ctl_key, kem_pk, ecdh_pk_c, nonce_c)
//   hub adds: {cap, cap_sig}
//     cap     = JSON {v:1, relay_id, ctl_fp, kem_pk_sha256, exp, mode}   (exp: unix seconds)
//     cap_sig = ML-DSA-65(hub, "itai/e2e1/cap" || cap)
//   device:  {sid, kem_ct, ecdh_pk, nonce, cap, cap_sig, sig_d}
//     sig_d = ML-DSA-65(device, "itai/e2e1/accept" || SHA-384(T2))
//     T2    = T1 fields, then cap, cap_sig, sid, kem_ct, ecdh_pk_d, nonce_d, device_key
// Keys: section 1's schedule with chan "e2e1"; controller = initiator. Calls reuse HC1's framing
// (`wire::pack`, `wire::frame`, AAD "req"/"resp").
//
// The device key is bound to the device by the hub: binding = ML-DSA-65(hub, "itai/e2e1/binding"
// || len-prefixed(relay_id, device_key)). A controller also pins each device's key on first use.

use it_ai_crypto::pq::{self, Initiator, Role, Session, SigningKey, Suite};
use serde_json::{json, Value};

use crate::wire::{transcript, unhex};

pub const PROTOCOL: &str = "itai/e2e1/v1";
pub const OPEN_CTX: &[u8] = b"itai/e2e1/open";
pub const ACCEPT_CTX: &[u8] = b"itai/e2e1/accept";
pub const CAP_CTX: &[u8] = b"itai/e2e1/cap";
pub const BINDING_CTX: &[u8] = b"itai/e2e1/binding";
/// How long the hub's permission to open a session lasts. The session itself lives longer
/// (`SESSION_LIFETIME_SECS`), as an HC1 session does.
pub const CAP_TTL_SECS: u64 = 600;
pub const SESSION_LIFETIME_SECS: u64 = 3600;
/// Hub endpoints and the device's.
pub const HUB_OPEN_PATH: &str = "/m/e2e/open";
pub const HUB_CALL_PATH: &str = "/m/e2e/call";
pub const DEVICE_OPEN_PATH: &str = "/e2e/v1/open";
pub const DEVICE_CALL_PATH: &str = "/e2e/v1/call";
pub const SESSION_HEADER: &str = "X-IT-AI-E2E";
/// The device's answer (status 401, this body) for a session it no longer holds: not run.
pub const UNKNOWN_SESSION: &str = "e2e-session";

#[derive(Debug, PartialEq, Eq)]
pub enum E2eError {
    Malformed(String),
    Refused(String),
    Crypto(String),
}

impl std::fmt::Display for E2eError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            E2eError::Malformed(e) => write!(f, "e2e1: malformed: {e}"),
            E2eError::Refused(e) => write!(f, "e2e1: refused: {e}"),
            E2eError::Crypto(e) => write!(f, "e2e1: {e}"),
        }
    }
}

fn crypto(e: impl std::fmt::Display) -> E2eError {
    E2eError::Crypto(e.to_string())
}

fn field(v: &Value, k: &str) -> Result<Vec<u8>, E2eError> {
    v.get(k).and_then(|x| x.as_str()).and_then(unhex).ok_or_else(|| E2eError::Malformed(format!("missing or bad {k}")))
}

fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, E2eError> {
    v.get(k).and_then(|x| x.as_str()).ok_or_else(|| E2eError::Malformed(format!("missing {k}")))
}

fn ctx_msg(ctx: &[u8], th: &[u8]) -> Vec<u8> {
    let mut m = ctx.to_vec();
    m.extend_from_slice(th);
    m
}

fn t1(suite: &str, relay_id: &str, ctl_key: &[u8], kem_pk: &[u8], ecdh_pk: &[u8], nonce: &[u8]) -> Vec<u8> {
    transcript(&[PROTOCOL.as_bytes(), suite.as_bytes(), relay_id.as_bytes(), ctl_key, kem_pk, ecdh_pk, nonce])
}

/// The message the hub signs to bind a device key to a relay id.
pub fn binding_message(relay_id: &str, device_key: &[u8]) -> Vec<u8> {
    ctx_msg(BINDING_CTX, &transcript(&[relay_id.as_bytes(), device_key]))
}

pub fn binding_ok(hub_key: &[u8], relay_id: &str, device_key: &[u8], binding: &[u8]) -> bool {
    it_ai_crypto::mldsa65_verify(hub_key, &binding_message(relay_id, device_key), binding)
}

/// The hub's permission for one controller key to open one session with one device.
/// `token`: the id of the MCP token the hub opened it for (empty: none), so a device holding a
/// strict policy applies that token's tiers.
pub fn cap(relay_id: &str, ctl_key: &[u8], kem_pk: &[u8], mode: &str, token: &str, now: u64) -> Vec<u8> {
    let mut c = json!({
        "v": 1, "relay_id": relay_id, "ctl_fp": pq::fingerprint(ctl_key),
        "kem_pk_sha256": it_ai_crypto::sha256_hex(kem_pk), "exp": now + CAP_TTL_SECS, "mode": mode,
    });
    if !token.is_empty() {
        c["token"] = json!(token);
    }
    c.to_string().into_bytes()
}

pub fn cap_message(cap: &[u8]) -> Vec<u8> {
    ctx_msg(CAP_CTX, cap)
}

/// What the device learned from the hub's capability.
#[derive(Debug, Clone)]
pub struct Granted {
    pub mode: String,
    pub ctl_fp: String,
    /// The hub's MCP token id the session was opened for; empty if none.
    pub token: String,
}

/// The controller's side of an open in progress.
pub struct Opening {
    init: Initiator,
    suite: String,
    relay_id: String,
    ctl_key: Vec<u8>,
    nonce: [u8; 32],
}

impl Opening {
    /// Start an open to `relay_id`, signed with the controller's key. Returns the request body.
    pub fn new(relay_id: &str, ctl: &SigningKey) -> Result<(Opening, Value), E2eError> {
        let s = Suite::default_for_build();
        let init = Initiator::new(s).map_err(crypto)?;
        let nonce = it_ai_crypto::random_bytes::<32>().map_err(E2eError::Crypto)?;
        let suite = s.id("e2e1");
        let ctl_key = ctl.public();
        let th = pq::transcript_hash(&t1(&suite, relay_id, &ctl_key, &init.kem_pk, &init.ecdh_pk, &nonce));
        let sig = ctl.sign(&ctx_msg(OPEN_CTX, &th)).map_err(crypto)?;
        let h = it_ai_crypto::hex;
        let body = json!({
            "v": 1, "suite": suite, "relay_id": relay_id, "ctl_key": h(&ctl_key), "kem_pk": h(&init.kem_pk),
            "ecdh_pk": h(&init.ecdh_pk), "nonce": h(&nonce), "sig_c": h(&sig),
        });
        Ok((Opening { init, suite, relay_id: relay_id.to_string(), ctl_key, nonce }, body))
    }

    /// The device's answer, checked against the device key the controller trusts.
    pub fn finish(self, answer: &Value, device_key: &[u8]) -> Result<(String, Session), E2eError> {
        let (sid, kem_ct, ecdh_d, nonce_d) = (field(answer, "sid")?, field(answer, "kem_ct")?, field(answer, "ecdh_pk")?, field(answer, "nonce")?);
        let (cap, cap_sig, sig_d) = (field(answer, "cap")?, field(answer, "cap_sig")?, field(answer, "sig_d")?);
        if sid.len() != 16 || nonce_d.len() != 32 {
            return Err(E2eError::Malformed("sid or nonce".into()));
        }
        let t = transcript(&[
            PROTOCOL.as_bytes(), self.suite.as_bytes(), self.relay_id.as_bytes(), &self.ctl_key, &self.init.kem_pk, &self.init.ecdh_pk, &self.nonce,
            &cap, &cap_sig, &sid, &kem_ct, &ecdh_d, &nonce_d, device_key,
        ]);
        let th = pq::transcript_hash(&t);
        if !it_ai_crypto::mldsa65_verify(device_key, &ctx_msg(ACCEPT_CTX, &th), &sig_d) {
            return Err(E2eError::Refused("the device's signature does not verify against its pinned key".into()));
        }
        let ikm = self.init.finish(&kem_ct, &ecdh_d).map_err(crypto)?;
        let s = Session::derive("e2e1", &sid, &th, &ikm, Role::Initiator).map_err(crypto)?;
        Ok((it_ai_crypto::hex(&sid), s))
    }
}

/// The device's side: check the open (`req`, the controller's body plus the hub's `cap` and
/// `cap_sig`) and answer it. `hub_keys`: the hub ML-DSA-65 keys this device trusts.
pub fn accept(req: &Value, relay_id: &str, hub_keys: &[Vec<u8>], device: &SigningKey, now: u64) -> Result<(String, Session, Value, Granted), E2eError> {
    if req.get("v").and_then(|x| x.as_u64()) != Some(1) {
        return Err(E2eError::Malformed("version".into()));
    }
    let suite_id = text(req, "suite")?;
    let suite = Suite::from_id("e2e1", suite_id).filter(|s| s.allowed()).ok_or_else(|| E2eError::Refused(format!("suite {suite_id} not offered by this device")))?;
    if text(req, "relay_id")? != relay_id {
        return Err(E2eError::Refused("the open names another device".into()));
    }
    let (ctl_key, kem_pk, ecdh_c, nonce_c, sig_c) = (field(req, "ctl_key")?, field(req, "kem_pk")?, field(req, "ecdh_pk")?, field(req, "nonce")?, field(req, "sig_c")?);
    let (cap, cap_sig) = (field(req, "cap")?, field(req, "cap_sig")?);
    if nonce_c.len() != 32 {
        return Err(E2eError::Malformed("nonce".into()));
    }
    // The hub said yes, for this controller key, this ephemeral key and this device, recently.
    if !hub_keys.iter().any(|k| it_ai_crypto::mldsa65_verify(k, &cap_message(&cap), &cap_sig)) {
        return Err(E2eError::Refused("the hub's capability does not verify".into()));
    }
    let c: Value = serde_json::from_slice(&cap).map_err(|_| E2eError::Malformed("cap".into()))?;
    let exp = c.get("exp").and_then(|x| x.as_u64()).unwrap_or(0);
    let ctl_fp = pq::fingerprint(&ctl_key);
    if c.get("v").and_then(|x| x.as_u64()) != Some(1)
        || c.get("relay_id").and_then(|x| x.as_str()) != Some(relay_id)
        || c.get("ctl_fp").and_then(|x| x.as_str()) != Some(ctl_fp.as_str())
        || c.get("kem_pk_sha256").and_then(|x| x.as_str()) != Some(it_ai_crypto::sha256_hex(&kem_pk).as_str())
    {
        return Err(E2eError::Refused("the hub's capability is for another open".into()));
    }
    if exp <= now {
        return Err(E2eError::Refused("the hub's capability has expired".into()));
    }
    let th1 = pq::transcript_hash(&t1(suite_id, relay_id, &ctl_key, &kem_pk, &ecdh_c, &nonce_c));
    if !it_ai_crypto::mldsa65_verify(&ctl_key, &ctx_msg(OPEN_CTX, &th1), &sig_c) {
        return Err(E2eError::Refused("the controller's signature does not verify".into()));
    }
    let r = pq::respond(suite, &kem_pk, &ecdh_c).map_err(crypto)?;
    let sid = it_ai_crypto::random_bytes::<16>().map_err(E2eError::Crypto)?;
    let nonce_d = it_ai_crypto::random_bytes::<32>().map_err(E2eError::Crypto)?;
    let dev_key = device.public();
    let t = transcript(&[
        PROTOCOL.as_bytes(), suite_id.as_bytes(), relay_id.as_bytes(), &ctl_key, &kem_pk, &ecdh_c, &nonce_c,
        &cap, &cap_sig, &sid, &r.kem_ct, &r.ecdh_pk, &nonce_d, &dev_key,
    ]);
    let th = pq::transcript_hash(&t);
    let sig_d = device.sign(&ctx_msg(ACCEPT_CTX, &th)).map_err(crypto)?;
    let s = Session::derive("e2e1", &sid, &th, &r.ikm, Role::Responder).map_err(crypto)?;
    let h = it_ai_crypto::hex;
    let answer = json!({
        "sid": h(&sid), "kem_ct": h(&r.kem_ct), "ecdh_pk": h(&r.ecdh_pk), "nonce": h(&nonce_d),
        "cap": h(&cap), "cap_sig": h(&cap_sig), "sig_d": h(&sig_d),
    });
    let mode = c.get("mode").and_then(|x| x.as_str()).unwrap_or("hub-readable").to_string();
    let token = c.get("token").and_then(|x| x.as_str()).unwrap_or("").to_string();
    Ok((h(&sid), s, answer, Granted { mode, ctl_fp, token }))
}

#[cfg(test)]
#[path = "e2e_tests.rs"]
mod tests;
