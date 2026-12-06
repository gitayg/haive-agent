// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// HC1 wire format, docs/PQ-CHANNEL.md section 3. Shared byte-for-byte with the hub
// (HaiveControl crates/hub/src/hc1/wire.rs); the vectors in tests.rs pin it on both sides.
//
// Hello: JSON over `POST /m/pq/v1/hello`, binary fields in lowercase hex.
//   request  {"v":1,"suite":<id>,"kem_pk","ecdh_pk","nonce","kind"}
//   response {"sid","kem_ct","ecdh_pk","nonce","hub_key","sig"}
// Transcript: each field length-prefixed (u32 big-endian), in this order:
//   "itai/hc1/v1", suite id, kem_pk, ecdh_pk(client), nonce(client), kind,
//   sid, kem_ct, ecdh_pk(hub), nonce(hub), hub_key
// sig = ML-DSA-65(hub, "itai/hc1/hello" || SHA-384(transcript)).
//
// Call: `POST /m/pq/v1/call`, header `X-IT-AI-PQ: <sid hex>`, body = counter (u64 BE) || sealed.
// Sealed plaintext = meta length (u32 BE) || meta JSON || body bytes, AAD header "req" / "resp".
//   request meta  {"m": method, "p": path and query, "h": [[name, value], ...]}
//   response meta {"s": status, "h": [[name, value], ...]}

pub const HELLO_PATH: &str = "/m/pq/v1/hello";
pub const CALL_PATH: &str = "/m/pq/v1/call";
pub const SESSION_HEADER: &str = "X-IT-AI-PQ";
/// The answer (outer status 401, this body) for a session the hub no longer holds: the request
/// was not run, so the client may re-handshake and send it again.
pub const UNKNOWN_SESSION: &str = "pq-session";
pub const PROTOCOL: &str = "itai/hc1/v1";
pub const SIG_CONTEXT: &[u8] = b"itai/hc1/hello";
pub const AAD_REQ: &[u8] = b"req";
pub const AAD_RESP: &[u8] = b"resp";

pub fn transcript(fields: &[&[u8]]) -> Vec<u8> {
    let mut t = Vec::with_capacity(fields.iter().map(|f| f.len() + 4).sum());
    for f in fields {
        t.extend_from_slice(&(f.len() as u32).to_be_bytes());
        t.extend_from_slice(f);
    }
    t
}

pub fn signed_message(th: &[u8; 48]) -> Vec<u8> {
    let mut m = SIG_CONTEXT.to_vec();
    m.extend_from_slice(th);
    m
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// meta length || meta || body
pub fn pack(meta: &serde_json::Value, body: &[u8]) -> Vec<u8> {
    let m = meta.to_string().into_bytes();
    let mut v = Vec::with_capacity(4 + m.len() + body.len());
    v.extend_from_slice(&(m.len() as u32).to_be_bytes());
    v.extend_from_slice(&m);
    v.extend_from_slice(body);
    v
}

pub fn unpack(b: &[u8]) -> Option<(serde_json::Value, &[u8])> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let meta = serde_json::from_slice(b.get(4..4 + n)?).ok()?;
    Some((meta, &b[4 + n..]))
}

/// counter || sealed
pub fn frame(counter: u64, sealed: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + sealed.len());
    v.extend_from_slice(&counter.to_be_bytes());
    v.extend_from_slice(sealed);
    v
}

pub fn unframe(b: &[u8]) -> Option<(u64, &[u8])> {
    Some((u64::from_be_bytes(b.get(..8)?.try_into().ok()?), &b[8..]))
}

pub fn headers_json(h: &[(String, String)]) -> serde_json::Value {
    serde_json::Value::Array(h.iter().map(|(k, v)| serde_json::json!([k, v])).collect())
}

pub fn headers_from(v: &serde_json::Value) -> Vec<(String, String)> {
    v.as_array()
        .map(|a| a.iter().filter_map(|p| Some((p.get(0)?.as_str()?.to_string(), p.get(1)?.as_str()?.to_string()))).collect())
        .unwrap_or_default()
}
