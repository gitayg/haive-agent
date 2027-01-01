// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Hub-issued capability tokens: the shared vocabulary of the LAN-direct path.
//!
//! A controller that reaches an agent over the LAN bypasses the hub's proxy, and
//! with it the authorization, command deny-list and audit trail that proxy runs.
//! A capability token restores them: the controller asks the hub for permission
//! to perform one operation on one device with one argument, the hub runs those
//! controls and signs a 60-second grant, and the agent verifies the grant before
//! serving the request.
//!
//! This crate is the single definition of the two rules both ends must agree on,
//! byte for byte — the **op/argument canonicalization** (`op_for`, `arg_hash`)
//! and the **token format** (`parse_and_verify`). The controller (`it-ai-direct`)
//! uses it to work out what to ask the hub for; the agent (`it-ai-agent`) uses it
//! to work out what it should have been handed. If the two ever disagreed, every
//! direct call would fail closed — which is why they are not allowed to be two
//! separate implementations.
//!
//! The hub, being a separate repository, necessarily carries its own copy of the
//! same rules (`crates/hub/src/capability.rs`); the wire contract below is what
//! keeps them the same, and the hub only ever hashes an argument string the
//! controller supplies, so the *derivation* of that string lives only here.
//!
//! ## Wire contract
//!
//! ```text
//! <base64url-nopad(payload_json)>.<base64url-nopad(signature)>
//! ```
//!
//! The signature covers the exact `payload_json` bytes before encoding. Two
//! payload versions exist; key order inside the JSON is not significant.
//!
//! ```json
//! {"v":1,"dev":"hc-…","op":"exec","arg":"<sha256-hex>","iat":…,"exp":…,"nonce":"<32-hex>"}
//! {"v":2,"alg":"ed25519","dev":"hc-…","op":"exec","arg":"<sha256-hex>","iat":…,"exp":…,"nonce":"<32-hex>"}
//! {"v":2,"alg":"ml-dsa-65","dev":"hc-…","op":"exec","arg":"<sha256-hex>","iat":…,"exp":…,"nonce":"<32-hex>"}
//! ```
//!
//! - `v:1` carries no `alg` and always means ed25519 (64-byte signature). Every
//!   agent accepts it, and it is what the hub mints by default.
//! - `v:2` names its signature algorithm in `alg`, which is inside the signed
//!   bytes. Agents ≤ 3.21.0 refuse v2, so the hub may only mint it once every
//!   agent in the fleet verifies it.
//! - `alg:"ml-dsa-65"` (3.24.0, docs/PQ-SIGNATURES.md): pure ML-DSA-65, empty
//!   context, a 3309-byte signature, against the hub's key from
//!   `/relay/cap-key-mldsa` (raw 1952 bytes, hex). The hub mints it only for a
//!   device whose relay hello lists `ml-dsa-65` in `cap_algs`, and such an agent
//!   accepts nothing else.
//!
//! The verifier reads `v`/`alg` and then checks the signature with exactly that
//! algorithm, using the key it holds *for that algorithm* — it never tries the
//! algorithms it knows in turn, so a token cannot be accepted under an algorithm
//! other than the one it declares and was signed with. An `alg` missing from
//! [`ALGS`], or one the verifier holds no key for, is refused
//! ([`CapError::UnsupportedAlg`]). Adding an algorithm is one entry in `ALGS`.

use base64::Engine;

/// The request header a capability travels in.
pub const HEADER: &str = "X-IT-AI-Capability";

/// `X-IT-AI-Actor`: who acted, a label for the device's monitor and audit (an MCP session is named
/// like `claude-code · host · pid 1`). HTTP header values are ASCII, and the agent's HTTP clients
/// refuse any other byte ("Bad Header"), so the label travels percent-encoded: every byte outside
/// printable ASCII, and `%`, as `%XX` of its UTF-8. Control characters are dropped; at most 80
/// characters are kept.
pub const ACTOR_HEADER: &str = "X-IT-AI-Actor";

pub fn actor_encode(label: &str) -> String {
    let mut out = String::new();
    for c in label.chars().filter(|c| !c.is_control()).take(80) {
        if c.is_ascii() && c != '%' {
            out.push(c);
        } else {
            let mut b = [0u8; 4];
            for x in c.encode_utf8(&mut b).bytes() {
                out.push_str(&format!("%{x:02X}"));
            }
        }
    }
    out
}

/// The label `actor_encode` made (a label sent by an older sender, not encoded, comes back as it is,
/// unless it holds a `%XX` by chance).
pub fn actor_decode(value: &str) -> String {
    let b = value.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |x: u8| (x as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).chars().filter(|c| !c.is_control()).collect()
}

/// Tolerance for disagreeing clocks between hub and agent. Applied to both ends
/// of the window: a token may be up to this far in the future when it arrives,
/// and stays acceptable this far past its stated expiry.
pub const SKEW_SECS: u64 = 30;

/// Upper bound on the replay cache. See `ReplayCache`.
const REPLAY_MAX: usize = 100_000;

#[derive(Debug, Clone)]
pub struct Payload {
    pub alg: &'static str,
    pub dev: String,
    pub op: String,
    pub arg: String,
    pub iat: u64,
    pub exp: u64,
    pub nonce: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CapError {
    Missing,
    Malformed,
    BadSignature,
    Expired,
    NotYetValid,
    WrongDevice,
    WrongOp,
    WrongArg,
    Replayed,
    CacheFull,
    UnsupportedAlg,
}

impl CapError {
    pub fn as_str(&self) -> &'static str {
        match self {
            CapError::Missing => "capability required for LAN-direct access",
            CapError::Malformed => "malformed capability",
            CapError::BadSignature => "capability signature invalid",
            CapError::Expired => "capability expired",
            CapError::NotYetValid => "capability not yet valid",
            CapError::WrongDevice => "capability issued for a different device",
            CapError::WrongOp => "capability issued for a different operation",
            CapError::WrongArg => "capability issued for a different argument",
            CapError::Replayed => "capability already used",
            CapError::CacheFull => "capability replay cache full",
            CapError::UnsupportedAlg => "capability signature algorithm not supported",
        }
    }
}

/// The canonicalization rule for a capability's `arg`: lowercase hex SHA-256 over
/// the UTF-8 bytes of the canonical argument string, verbatim — no trimming, no
/// case folding, no Unicode normalization, no JSON re-serialization. An operation
/// with no meaningful argument hashes the empty string.
pub fn arg_hash(arg: &str) -> String {
    it_ai_crypto::sha256_hex(arg.as_bytes())
}

/// Map an agent endpoint to the capability it requires: `(op, canonical arg)`.
///
/// `path` is the agent's own path with or without its leading slash — the same
/// string `it-ai-direct`'s `Op::path` carries and the same one the agent routes
/// on, which is what makes one rule serve both ends. `body` is the parsed JSON
/// request body where there is one.
///
/// `None` means the endpoint has no capability defined for it. The agent treats
/// that as a refusal on the LAN listener (there is no token that could authorize
/// it), so `/update`, `/dissolve`, `/persist`, `/wol` and `/schedule/*` are
/// reachable over the relay and loopback only — deliberately, since none of them
/// is on the direct path and inventing an op for them would widen the contract
/// past what the hub mints.
pub fn op_for(path: &str, body: Option<&serde_json::Value>) -> Option<(&'static str, String)> {
    let p = path.trim_start_matches('/');
    let str_field = |k: &str| {
        body.and_then(|v| v.get(k)).and_then(|x| x.as_str()).unwrap_or("").to_string()
    };
    match p {
        // The hub's deny-list distinguishes a foreground command from a detached
        // one, so the capability does too — a grant to `exec` does not authorize
        // the same command as a background `launch`.
        "exec" => {
            let detach = body.and_then(|v| v.get("detach")).and_then(|x| x.as_bool()).unwrap_or(false);
            Some((if detach { "launch" } else { "exec" }, str_field("cmd")))
        }
        // Bound to the event kind, which is exactly what `policy::enforce("input", …)`
        // inspects on the hub — so a grant for a pointer move does not also
        // authorize a keystroke.
        "input" => Some(("input", str_field("type"))),
        "frame" | "stream" => Some(("frame", String::new())),
        // A lease on the live screen (agent 3.76.0): an op each for watching and for the mouse and
        // keyboard, as the hub's rules for the two differ.
        "screen/live" => Some((if str_field("mode") == "view" { "live_view" } else { "live_control" }, String::new())),
        "camera" | "camstream" => Some(("camera", String::new())),
        // `list` and `file-status` are reads of the same file surface `download`
        // covers, including the reachability probe the controller opens with.
        "download" | "list" | "file-status" | "xfer-status" | "stat" | "hash" => Some(("download", String::new())),
        // Chunked transfer (3.21.0): starting one and each part it carries write
        // the same file surface `upload` covers.
        "upload" | "fetch-file" | "xfer-start" | "xfer-part" => Some(("upload", String::new())),
        // Background jobs (agent 3.30.0): a job's start carries its command, like `launch`; its
        // logs and list are reads; stopping one is its own grant. Only a hub that mints these
        // (3.49.0+) grants them, so an older hub's controllers keep the relay for jobs.
        "jobs/start" => Some(("job_start", str_field("cmd"))),
        "jobs/stop" => Some(("job_stop", String::new())),
        "jobs/logs" | "jobs/list" => Some(("logs", String::new())),
        _ if p.starts_with("shell/") => Some(("shell", String::new())),
        _ => None,
    }
}

/// The ed25519 algorithm name, as `alg` carries it and as [`ALGS`] lists it.
pub const ED25519: &str = "ed25519";

/// One signature algorithm a capability may declare: its `alg` name and how to
/// check a signature made with it.
pub struct Alg {
    pub name: &'static str,
    verify: fn(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CapError>,
}

/// The ML-DSA-65 (FIPS 204) algorithm name, as `alg` carries it and as [`ALGS`] lists it.
pub const ML_DSA_65: &str = "ml-dsa-65";

/// The algorithms this verifier supports — the one table every token is
/// dispatched through.
pub const ALGS: &[Alg] = &[Alg { name: ED25519, verify: verify_ed25519 }, Alg { name: ML_DSA_65, verify: verify_mldsa65 }];

fn verify_ed25519(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CapError> {
    if sig.len() != 64 {
        return Err(CapError::Malformed);
    }
    // `it_ai_crypto::ed25519_verify` rejects small-order public keys and signatures
    // (ed25519-dalek's `verify_strict`), the same hardening the update-signature check uses.
    if it_ai_crypto::ed25519_verify(key, msg, sig) { Ok(()) } else { Err(CapError::BadSignature) }
}

fn verify_mldsa65(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CapError> {
    if sig.len() != it_ai_crypto::MLDSA65_SIGNATURE_LEN {
        return Err(CapError::Malformed);
    }
    if it_ai_crypto::mldsa65_verify(key, msg, sig) { Ok(()) } else { Err(CapError::BadSignature) }
}

/// [`parse_and_verify_keys`] for a verifier that holds only the hub's ed25519
/// key — every agent today.
pub fn parse_and_verify(
    token: &str,
    pubkey: &[u8; 32],
    dev: &str,
    op: &str,
    arg: &str,
    now: u64,
) -> Result<Payload, CapError> {
    parse_and_verify_keys(token, &[(ED25519, pubkey)], dev, op, arg, now)
}

/// Split a token, verify its signature with the algorithm it declares against
/// the key `keys` holds for that algorithm (`(alg, public key)` pairs), and check
/// every field binds it to this request: the device, the operation, the argument
/// hash and the validity window. `now` is unix seconds.
///
/// Only the envelope (`v`, `alg`) is read before the signature is checked — it
/// has to be, to know which check to run. Every other field is checked after: a
/// forged token must not be able to produce a more specific error than "invalid
/// signature", which would otherwise let an attacker probe what the agent expects.
pub fn parse_and_verify_keys(
    token: &str,
    keys: &[(&str, &[u8])],
    dev: &str,
    op: &str,
    arg: &str,
    now: u64,
) -> Result<Payload, CapError> {
    verify_with(ALGS, token, keys, dev, op, arg, now)
}

fn declared_alg(v: &serde_json::Value) -> Result<&str, CapError> {
    match v.get("v").and_then(|x| x.as_u64()) {
        Some(1) if v.get("alg").is_none() => Ok(ED25519),
        Some(2) => v.get("alg").and_then(|x| x.as_str()).ok_or(CapError::Malformed),
        _ => Err(CapError::Malformed),
    }
}

fn verify_with(
    algs: &[Alg],
    token: &str,
    keys: &[(&str, &[u8])],
    dev: &str,
    op: &str,
    arg: &str,
    now: u64,
) -> Result<Payload, CapError> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (p64, s64) = token.split_once('.').ok_or(CapError::Malformed)?;
    let payload_bytes = b64.decode(p64).map_err(|_| CapError::Malformed)?;
    let sig_bytes = b64.decode(s64).map_err(|_| CapError::Malformed)?;

    let v: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|_| CapError::Malformed)?;
    let declared = declared_alg(&v)?;
    let alg = algs.iter().find(|a| a.name == declared).ok_or(CapError::UnsupportedAlg)?;
    let (_, key) = keys.iter().find(|(name, _)| *name == alg.name).ok_or(CapError::UnsupportedAlg)?;
    (alg.verify)(key, &payload_bytes, &sig_bytes)?;

    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from).ok_or(CapError::Malformed);
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).ok_or(CapError::Malformed);
    let p = Payload {
        alg: alg.name,
        dev: s("dev")?,
        op: s("op")?,
        arg: s("arg")?,
        iat: n("iat")?,
        exp: n("exp")?,
        nonce: s("nonce")?,
    };
    if p.nonce.len() != 32 {
        return Err(CapError::Malformed);
    }
    if now > p.exp.saturating_add(SKEW_SECS) {
        return Err(CapError::Expired);
    }
    if p.iat > now.saturating_add(SKEW_SECS) {
        return Err(CapError::NotYetValid);
    }
    if p.dev != dev {
        return Err(CapError::WrongDevice);
    }
    if p.op != op {
        return Err(CapError::WrongOp);
    }
    if p.arg != arg_hash(arg) {
        return Err(CapError::WrongArg);
    }
    Ok(p)
}

/// Nonces already spent, so a captured token cannot be used twice inside its
/// 60-second window.
///
/// Bounded two ways. Every insert first drops entries whose token has expired,
/// which is what normally keeps it small — a nonce is only interesting for as
/// long as the token it belongs to is valid, so steady-state size is "capabilities
/// minted in the last minute". `REPLAY_MAX` is the backstop for the case that
/// sweep cannot handle: reaching it means ~100k *hub-signed* capabilities arrived
/// inside one TTL, at which point the agent refuses further direct calls rather
/// than evicting live nonces and re-opening the replay window. Refusing is not an
/// outage — the controller falls back to the relay, which the hub authorizes
/// itself.
#[derive(Default)]
pub struct ReplayCache {
    seen: std::collections::HashMap<String, u64>,
}

impl ReplayCache {
    /// Record `nonce` as spent. `Err(Replayed)` if it was already here.
    pub fn claim(&mut self, nonce: &str, exp: u64, now: u64) -> Result<(), CapError> {
        self.seen.retain(|_, e| *e + SKEW_SECS > now);
        if self.seen.contains_key(nonce) {
            return Err(CapError::Replayed);
        }
        if self.seen.len() >= REPLAY_MAX {
            return Err(CapError::CacheFull);
        }
        self.seen.insert(nonce.to_string(), exp);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Decode the hub's `/relay/cap-key` / `/m/cap-key` response (64 lowercase hex
/// characters) into a raw ed25519 public key.
pub fn pubkey_from_hex(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Decode the hub's `/relay/cap-key-mldsa` / `/m/cap-key-mldsa` response (3904 hex
/// characters) into a raw ML-DSA-65 public key (1952 bytes).
pub fn mldsa65_pubkey_from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() != it_ai_crypto::MLDSA65_PUBLIC_KEY_LEN * 2 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
mod tests;
