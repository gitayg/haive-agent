// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Sealed approvals (docs/PQ-CHANNEL.md section 6). A device under a strict policy does not run a
// privileged request. It answers 428 with an approval request:
//
//   meta   (the hub sees it): {v, id, device, actor, ctl_fp, op, created, expires, policy_version,
//                              request_hash}, signed by the device ("itai/gov1/apr-request")
//   sealed (per approver):    {meta, method, path, detail, body_sha256, reason}, sealed to the
//                              approver's ML-KEM-768 key (channel "apr1", AAD = meta)
//
// `request_hash` binds the id, the device, the controller's key, the action and the exact request
// (method, path with its query, SHA-256 of the body), so an approval is for one request only. An
// approver opens the sealed half with `itai approvals show`, and `itai approvals approve` signs
//
//   decision: {v, id, request_hash, decision: approve|deny, approver, time} ("itai/gov1/decision")
//
// The controller sends the request again with meta, the device's signature, the decision and its
// signature in `X-IT-AI-Approval`. The device checks its own signature, recomputes the hash from
// the request in hand, checks the approver against the policy it holds, and runs it once.

use serde_json::{json, Value};

pub const HEADER: &str = "X-IT-AI-Approval";
pub const CHAN: &str = "apr1";
pub const REQUEST_CTX: &[u8] = b"itai/gov1/apr-request";
pub const DECISION_CTX: &[u8] = b"itai/gov1/decision";
/// How long an approval request stays good.
pub const TTL_SECS: u64 = 3600;

fn ctx(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = prefix.to_vec();
    m.extend_from_slice(body);
    m
}

/// The request in hand: what the hash binds.
pub struct Exact<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub body: &'a [u8],
}

/// Hex SHA-384 over the length-prefixed fields.
pub fn request_hash(
    id: &str,
    device: &str,
    ctl_fp: &str,
    op: &str,
    exact: &Exact,
    expires: u64,
    policy_version: u64,
) -> String {
    let body_sha = it_ai_crypto::sha256_hex(exact.body);
    let fields: [&[u8]; 9] = [
        id.as_bytes(),
        device.as_bytes(),
        ctl_fp.as_bytes(),
        op.as_bytes(),
        exact.method.as_bytes(),
        exact.path.as_bytes(),
        body_sha.as_bytes(),
        &expires.to_be_bytes(),
        &policy_version.to_be_bytes(),
    ];
    let mut t = b"itai/gov1/request-hash".to_vec();
    for f in fields {
        t.extend_from_slice(&(f.len() as u32).to_be_bytes());
        t.extend_from_slice(f);
    }
    it_ai_crypto::hex(&it_ai_crypto::pq::transcript_hash(&t))
}

/// The hub-visible half of a request.
#[derive(Clone, Debug, PartialEq)]
pub struct Meta {
    pub id: String,
    pub device: String,
    pub actor: String,
    pub ctl_fp: String,
    pub op: String,
    pub created: u64,
    pub expires: u64,
    pub policy_version: u64,
    pub request_hash: String,
}

impl Meta {
    pub fn to_body(&self) -> String {
        json!({
            "v": 1, "id": self.id, "device": self.device, "actor": self.actor, "ctl_fp": self.ctl_fp, "op": self.op,
            "created": self.created, "expires": self.expires, "policy_version": self.policy_version, "request_hash": self.request_hash,
        })
        .to_string()
    }

    pub fn from_body(s: &str) -> Option<Meta> {
        let v: Value = serde_json::from_str(s).ok()?;
        if v.get("v")?.as_u64()? != 1 {
            return None;
        }
        let st = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
        Some(Meta {
            id: st("id")?,
            device: st("device")?,
            actor: st("actor").unwrap_or_default(),
            ctl_fp: st("ctl_fp")?,
            op: st("op")?,
            created: v.get("created")?.as_u64()?,
            expires: v.get("expires")?.as_u64()?,
            policy_version: v.get("policy_version")?.as_u64()?,
            request_hash: st("request_hash")?,
        })
    }
}

/// A request as the device hands it out (and the hub stores it).
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    pub meta: String,
    pub sig: Vec<u8>,
    /// (approver name, sealed detail)
    pub sealed: Vec<(String, Vec<u8>)>,
}

impl Request {
    pub fn to_json(&self) -> Value {
        let sealed: Vec<Value> = self
            .sealed
            .iter()
            .map(|(n, b)| json!({"approver": n, "blob": it_ai_crypto::hex(b)}))
            .collect();
        json!({"meta": self.meta, "sig": it_ai_crypto::hex(&self.sig), "sealed": sealed})
    }

    pub fn from_json(v: &Value) -> Option<Request> {
        Some(Request {
            meta: v.get("meta")?.as_str()?.to_string(),
            sig: crate::policy::unhex(v.get("sig")?.as_str()?)?,
            sealed: v
                .get("sealed")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| {
                            Some((
                                s.get("approver")?.as_str()?.to_string(),
                                crate::policy::unhex(s.get("blob")?.as_str()?)?,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
    }

    /// Whether the device `device_key` signed it.
    pub fn signed_by(&self, device_key: &[u8]) -> bool {
        it_ai_crypto::mldsa65_verify(
            device_key,
            &ctx(REQUEST_CTX, self.meta.as_bytes()),
            &self.sig,
        )
    }
}

/// What an approver sees once the request is open.
#[derive(Clone, Debug, PartialEq)]
pub struct Detail {
    pub method: String,
    pub path: String,
    pub detail: String,
    pub body_sha256: String,
    pub reason: String,
}

/// Make a request for `exact` (the device's side): sealed to every approver of `policy`.
#[allow(clippy::too_many_arguments)]
pub fn make(
    device_key: &it_ai_crypto::pq::SigningKey,
    policy: &crate::policy::Policy,
    device: &str,
    actor: &str,
    ctl_fp: &str,
    op: &str,
    exact: &Exact,
    detail: &str,
    reason: &str,
    now: u64,
) -> Result<(Meta, Request), String> {
    let id = it_ai_crypto::hex(&it_ai_crypto::random_bytes::<12>()?);
    let expires = now + TTL_SECS;
    let request_hash = request_hash(&id, device, ctl_fp, op, exact, expires, policy.version);
    let meta = Meta {
        id,
        device: device.into(),
        actor: actor.chars().filter(|c| !c.is_control()).take(80).collect(),
        ctl_fp: ctl_fp.into(),
        op: op.into(),
        created: now,
        expires,
        policy_version: policy.version,
        request_hash,
    };
    let body = meta.to_body();
    let sig = device_key
        .sign(&ctx(REQUEST_CTX, body.as_bytes()))
        .map_err(|e| e.to_string())?;
    let inner = json!({
        "meta": body, "method": exact.method, "path": exact.path, "detail": detail,
        "body_sha256": it_ai_crypto::sha256_hex(exact.body), "reason": reason,
    })
    .to_string();
    let mut sealed = Vec::new();
    for a in &policy.approvers {
        let blob = it_ai_crypto::pq::seal_to(CHAN, &a.kem_key, body.as_bytes(), inner.as_bytes())
            .map_err(|e| e.to_string())?;
        sealed.push((a.name.clone(), blob));
    }
    Ok((
        meta,
        Request {
            meta: body,
            sig,
            sealed,
        },
    ))
}

/// Open `blob` (sealed to `key`) of `req`: the approver's side.
pub fn open(req: &Request, key: &it_ai_crypto::pq::KemKey, blob: &[u8]) -> Result<Detail, String> {
    let pt = it_ai_crypto::pq::open_from(CHAN, key, req.meta.as_bytes(), blob)
        .map_err(|e| format!("cannot open the sealed request: {e}"))?;
    let v: Value = serde_json::from_slice(&pt).map_err(|e| e.to_string())?;
    if v.get("meta").and_then(|x| x.as_str()) != Some(req.meta.as_str()) {
        return Err("the sealed request is for another request".into());
    }
    let st = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    Ok(Detail {
        method: st("method"),
        path: st("path"),
        detail: st("detail"),
        body_sha256: st("body_sha256"),
        reason: st("reason"),
    })
}

/// A signed decision.
#[derive(Clone, Debug, PartialEq)]
pub struct Decision {
    pub body: String,
    pub sig: Vec<u8>,
}

impl Decision {
    /// Sign a decision on `meta` (the approver's side).
    pub fn sign(
        key: &it_ai_crypto::pq::SigningKey,
        approver: &str,
        meta: &Meta,
        approve: bool,
        now: u64,
    ) -> Result<Decision, String> {
        let body = json!({
            "v": 1, "id": meta.id, "request_hash": meta.request_hash,
            "decision": if approve { "approve" } else { "deny" }, "approver": approver, "time": now,
        })
        .to_string();
        let sig = key
            .sign(&ctx(DECISION_CTX, body.as_bytes()))
            .map_err(|e| e.to_string())?;
        Ok(Decision { body, sig })
    }

    pub fn to_json(&self) -> Value {
        json!({"body": self.body, "sig": it_ai_crypto::hex(&self.sig)})
    }

    pub fn from_json(v: &Value) -> Option<Decision> {
        Some(Decision {
            body: v.get("body")?.as_str()?.to_string(),
            sig: crate::policy::unhex(v.get("sig")?.as_str()?)?,
        })
    }

    pub fn fields(&self) -> Option<(String, String, bool, String)> {
        let v: Value = serde_json::from_str(&self.body).ok()?;
        Some((
            v.get("id")?.as_str()?.to_string(),
            v.get("request_hash")?.as_str()?.to_string(),
            v.get("decision")?.as_str()? == "approve",
            v.get("approver")?.as_str()?.to_string(),
        ))
    }
}

/// The header a controller sends with the request again.
pub fn grant_header(req: &Request, d: &Decision) -> String {
    let v = json!({"meta": req.meta, "msig": it_ai_crypto::hex(&req.sig), "decision": d.body, "dsig": it_ai_crypto::hex(&d.sig)});
    it_ai_crypto::hex(v.to_string().as_bytes())
}

/// Check a grant header against the request in hand (the device's side). `Ok(meta)` when an
/// approver of `policy` approved exactly this request, for this controller, and it has not expired.
/// Single use is the caller's to enforce, by the meta's id.
#[allow(clippy::too_many_arguments)]
pub fn check(
    header: &str,
    policy: &crate::policy::Policy,
    device_key: &[u8],
    device: &str,
    ctl_fp: &str,
    op: &str,
    exact: &Exact,
    now: u64,
) -> Result<Meta, String> {
    let raw = crate::policy::unhex(header.trim()).ok_or("the approval header is not hex")?;
    let v: Value = serde_json::from_slice(&raw).map_err(|_| "the approval header is not JSON")?;
    let st = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let req = Request {
        meta: st("meta"),
        sig: crate::policy::unhex(&st("msig")).unwrap_or_default(),
        sealed: vec![],
    };
    if !req.signed_by(device_key) {
        return Err("the approval request was not made by this device".into());
    }
    let meta = Meta::from_body(&req.meta).ok_or("malformed approval request")?;
    if meta.device != device {
        return Err("the approval is for another device".into());
    }
    if meta.ctl_fp != ctl_fp {
        return Err("the approval is for another controller key".into());
    }
    if meta.op != op {
        return Err("the approval is for another action".into());
    }
    if now > meta.expires {
        return Err(format!("approval {} expired", meta.id));
    }
    if request_hash(
        &meta.id,
        &meta.device,
        &meta.ctl_fp,
        &meta.op,
        exact,
        meta.expires,
        meta.policy_version,
    ) != meta.request_hash
    {
        return Err(format!("approval {} is for a different request", meta.id));
    }
    let d = Decision {
        body: st("decision"),
        sig: crate::policy::unhex(&st("dsig")).unwrap_or_default(),
    };
    let (id, hash, approve, approver) = d.fields().ok_or("malformed decision")?;
    let a = policy.approver(&approver).ok_or_else(|| {
        format!(
            "'{approver}' is not an approver in policy version {}",
            policy.version
        )
    })?;
    if !it_ai_crypto::mldsa65_verify(&a.sig_key, &ctx(DECISION_CTX, d.body.as_bytes()), &d.sig) {
        return Err(format!(
            "the decision is not signed by approver '{approver}'"
        ));
    }
    if id != meta.id || hash != meta.request_hash {
        return Err("the decision is for another request".into());
    }
    if !approve {
        return Err(format!("approval {} was denied by {approver}", meta.id));
    }
    Ok(meta)
}
