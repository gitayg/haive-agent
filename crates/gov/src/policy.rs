// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The signed policy (docs/PQ-CHANNEL.md section 6). The hub builds it from policy.json and signs
// the exact bytes of its body with its ML-DSA-65 key:
//
//   {"body": "<the policy, a JSON text>", "sig": hex ML-DSA(hub, "itai/gov1/policy" || body),
//    "cosigs": [{"approver": name, "sig": hex ML-DSA(approver, "itai/gov1/policy-cosign" || body)}]}
//
// The body is signed as bytes, never re-serialized, so there is no canonical form to agree on.
//
// A device keeps the newest policy it accepted and never goes back to a lower version. Once it
// holds a strict policy, the hub's signature alone is not enough to change it: a new version must
// also be countersigned by one of the approvers the HELD policy names. A hub (or anyone holding
// its key) can then not lower a tier, drop an approver, swap the audit key or leave strict mode
// without an approver agreeing. The first strict policy a device sees is taken on the hub's
// signature (trust on first use, as the device takes the hub's key).

use std::collections::BTreeMap;

use serde_json::{json, Value};

pub const POLICY_CTX: &[u8] = b"itai/gov1/policy";
pub const COSIGN_CTX: &[u8] = b"itai/gov1/policy-cosign";
pub const STRICT: &str = "strict";

#[derive(Clone, Debug, PartialEq)]
pub struct Approver {
    pub name: String,
    /// ML-DSA-65 public key: signs decisions and policy countersignatures.
    pub sig_key: Vec<u8>,
    /// ML-KEM-768 public key: approval requests are sealed to it.
    pub kem_key: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    pub org: String,
    pub version: u64,
    /// `strict` or `hub-readable`.
    pub e2e: String,
    pub tiers: BTreeMap<String, String>,
    /// Per-token overrides: the hub's MCP token id (named in the session's capability) → action →
    /// tier. Checked before `tiers`, as the hub does.
    pub token_tiers: BTreeMap<String, BTreeMap<String, String>>,
    /// None: the default allowlist (`cmdsafety::DEFAULT_SAFE`).
    pub safe_commands: Option<Vec<String>>,
    pub deny_actions: Vec<String>,
    pub deny_patterns: Vec<String>,
    pub approvers: Vec<Approver>,
    /// ML-KEM-768 public key the audit records' sealed half is sealed to.
    pub audit_key: Option<Vec<u8>>,
    pub issued: u64,
}

#[derive(Debug, PartialEq)]
pub enum GovError {
    Malformed(String),
    BadSignature,
    Rollback { held: u64, offered: u64 },
    NeedsCosign,
}

impl std::fmt::Display for GovError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GovError::Malformed(m) => write!(f, "malformed policy: {m}"),
            GovError::BadSignature => write!(
                f,
                "the policy's signature does not verify against the hub's key"
            ),
            GovError::Rollback { held, offered } => write!(
                f,
                "policy version {offered} is older than the held version {held}"
            ),
            GovError::NeedsCosign => write!(
                f,
                "a change to a strict policy must be countersigned by one of its approvers"
            ),
        }
    }
}

impl std::error::Error for GovError {}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn ctx(prefix: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = prefix.to_vec();
    m.extend_from_slice(body);
    m
}

pub fn policy_message(body: &[u8]) -> Vec<u8> {
    ctx(POLICY_CTX, body)
}

pub fn cosign_message(body: &[u8]) -> Vec<u8> {
    ctx(COSIGN_CTX, body)
}

impl Policy {
    pub fn strict(&self) -> bool {
        self.e2e == STRICT
    }

    pub fn approver(&self, name: &str) -> Option<&Approver> {
        self.approvers.iter().find(|a| a.name == name)
    }

    /// The body as the hub signs it.
    pub fn to_body(&self) -> String {
        let approvers: Vec<Value> = self
            .approvers
            .iter()
            .map(|a| json!({"name": a.name, "sig_key": it_ai_crypto::hex(&a.sig_key), "kem_key": it_ai_crypto::hex(&a.kem_key)}))
            .collect();
        let mut v = json!({
            "v": 1, "org": self.org, "version": self.version, "e2e": self.e2e,
            "tiers": self.tiers, "safe_commands": self.safe_commands,
            "deny_actions": self.deny_actions, "deny_patterns": self.deny_patterns,
            "approvers": approvers, "audit_key": self.audit_key.as_ref().map(|k| it_ai_crypto::hex(k)),
            "issued": self.issued,
        });
        if !self.token_tiers.is_empty() {
            v["token_tiers"] = json!(self.token_tiers);
        }
        v.to_string()
    }

    pub fn from_body(body: &str) -> Result<Policy, GovError> {
        let v: Value =
            serde_json::from_str(body).map_err(|e| GovError::Malformed(e.to_string()))?;
        if v.get("v").and_then(|x| x.as_u64()) != Some(1) {
            return Err(GovError::Malformed("unknown policy format".into()));
        }
        let strs = |k: &str| -> Vec<String> {
            v.get(k)
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut approvers = Vec::new();
        for a in v
            .get("approvers")
            .and_then(|x| x.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let name = a
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let sig_key = a
                .get("sig_key")
                .and_then(|x| x.as_str())
                .and_then(unhex)
                .filter(|k| k.len() == it_ai_crypto::MLDSA65_PUBLIC_LEN);
            let kem_key = a
                .get("kem_key")
                .and_then(|x| x.as_str())
                .and_then(unhex)
                .filter(|k| k.len() == it_ai_crypto::pq::MLKEM768_PUBLIC_LEN);
            match (name.is_empty(), sig_key, kem_key) {
                (false, Some(sig_key), Some(kem_key)) => approvers.push(Approver {
                    name,
                    sig_key,
                    kem_key,
                }),
                _ => {
                    return Err(GovError::Malformed(format!(
                        "approver '{name}' has no valid ML-DSA-65 and ML-KEM-768 keys"
                    )))
                }
            }
        }
        let audit_key = match v.get("audit_key") {
            None | Some(Value::Null) => None,
            Some(k) => Some(
                k.as_str()
                    .and_then(unhex)
                    .filter(|k| k.len() == it_ai_crypto::pq::MLKEM768_PUBLIC_LEN)
                    .ok_or_else(|| {
                        GovError::Malformed("audit_key is not an ML-KEM-768 public key".into())
                    })?,
            ),
        };
        let p = Policy {
            org: v
                .get("org")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            version: v
                .get("version")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| GovError::Malformed("no version".into()))?,
            e2e: v
                .get("e2e")
                .and_then(|x| x.as_str())
                .unwrap_or("hub-readable")
                .to_string(),
            tiers: v
                .get("tiers")
                .and_then(|x| x.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, t)| t.as_str().map(|t| (k.clone(), t.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
            token_tiers: v
                .get("token_tiers")
                .and_then(|x| x.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(tok, a)| {
                            let a: BTreeMap<String, String> = a
                                .as_object()?
                                .iter()
                                .filter_map(|(k, t)| t.as_str().map(|t| (k.clone(), t.to_string())))
                                .collect();
                            Some((tok.clone(), a))
                        })
                        .collect()
                })
                .unwrap_or_default(),
            safe_commands: v.get("safe_commands").and_then(|x| x.as_array()).map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(|s| s.trim().to_ascii_lowercase()))
                    .filter(|s| !s.is_empty())
                    .collect()
            }),
            deny_actions: strs("deny_actions"),
            deny_patterns: strs("deny_patterns"),
            approvers,
            audit_key,
            issued: v.get("issued").and_then(|x| x.as_u64()).unwrap_or(0),
        };
        if p.strict() && p.approvers.is_empty() {
            return Err(GovError::Malformed(
                "a strict policy names no approver".into(),
            ));
        }
        Ok(p)
    }
}

/// A signed policy as it travels.
#[derive(Clone, Debug, PartialEq)]
pub struct Signed {
    pub body: String,
    pub sig: Vec<u8>,
    /// (approver name, signature)
    pub cosigs: Vec<(String, Vec<u8>)>,
}

impl Signed {
    pub fn to_json(&self) -> Value {
        let cosigs: Vec<Value> = self
            .cosigs
            .iter()
            .map(|(n, s)| json!({"approver": n, "sig": it_ai_crypto::hex(s)}))
            .collect();
        json!({"body": self.body, "sig": it_ai_crypto::hex(&self.sig), "cosigs": cosigs})
    }

    pub fn from_json(v: &Value) -> Result<Signed, GovError> {
        let body = v
            .get("body")
            .and_then(|x| x.as_str())
            .ok_or_else(|| GovError::Malformed("no body".into()))?
            .to_string();
        let sig = v
            .get("sig")
            .and_then(|x| x.as_str())
            .and_then(unhex)
            .ok_or_else(|| GovError::Malformed("no signature".into()))?;
        let cosigs = v
            .get("cosigs")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|c| {
                        Some((
                            c.get("approver")?.as_str()?.to_string(),
                            unhex(c.get("sig")?.as_str()?)?,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Signed { body, sig, cosigs })
    }

    /// The policy, if the hub's signature verifies under one of `hub_keys`.
    pub fn open(&self, hub_keys: &[Vec<u8>]) -> Result<Policy, GovError> {
        let m = policy_message(self.body.as_bytes());
        if !hub_keys
            .iter()
            .any(|k| it_ai_crypto::mldsa65_verify(k, &m, &self.sig))
        {
            return Err(GovError::BadSignature);
        }
        Policy::from_body(&self.body)
    }

    /// Whether one of `by`'s approvers countersigned this body.
    pub fn cosigned_by(&self, by: &Policy) -> bool {
        let m = cosign_message(self.body.as_bytes());
        self.cosigs.iter().any(|(name, sig)| {
            by.approver(name)
                .map(|a| it_ai_crypto::mldsa65_verify(&a.sig_key, &m, sig))
                .unwrap_or(false)
        })
    }
}

/// What a device does with an offered policy, given the one it holds.
#[derive(Debug, PartialEq)]
pub enum Update {
    /// The same version as held: nothing to do.
    Same,
    /// A newer policy to hold from now on.
    Newer(Box<Policy>),
}

/// Decide on `offered` (hub-signed under one of `hub_keys`) against `held` (the policy the device
/// holds and its body).
pub fn accept(
    held: Option<(&Policy, &str)>,
    offered: &Signed,
    hub_keys: &[Vec<u8>],
) -> Result<Update, GovError> {
    let p = offered.open(hub_keys)?;
    if let Some((h, body)) = held {
        if p.version < h.version {
            return Err(GovError::Rollback {
                held: h.version,
                offered: p.version,
            });
        }
        if p.version == h.version {
            return if offered.body == body {
                Ok(Update::Same)
            } else {
                Err(GovError::Malformed(format!(
                    "a different policy with the held version {}",
                    h.version
                )))
            };
        }
        if h.strict() && !offered.cosigned_by(h) {
            return Err(GovError::NeedsCosign);
        }
    }
    Ok(Update::Newer(Box::new(p)))
}
