// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The sealed audit chain (docs/PQ-CHANNEL.md section 6). Under a strict policy a device writes one
// record per end-to-end request it is asked to run, whatever the outcome:
//
//   plain  (the hub sees it): {v, seq, prev_hash, ts, device, actor, ctl_fp, op, tier, outcome,
//                              approval_id, policy_version, sealed_hash}
//   sealed (to the org's audit key, channel "aud1", AAD = device || seq):
//                             {method, path, detail, status, exit_code, output_sha256, bytes_in, bytes_out}
//   sig = ML-DSA(device, "itai/gov1/audit" || plain)
//
// `sealed_hash` (SHA-384 of the sealed bytes) puts the sealed half under the signature, and
// `prev_hash` (SHA-384 of the previous record's plain text) chains the records, so a record that
// is removed, reordered or altered breaks every check after it. Without an audit key in the
// policy the sealed half is empty and only the plain half is kept.

use serde_json::{json, Value};

pub const CHAN: &str = "aud1";
pub const AUDIT_CTX: &[u8] = b"itai/gov1/audit";
pub const GENESIS: &str = "genesis";

fn ctx(body: &[u8]) -> Vec<u8> {
    let mut m = AUDIT_CTX.to_vec();
    m.extend_from_slice(body);
    m
}

fn sha384_hex(b: &[u8]) -> String {
    it_ai_crypto::hex(&it_ai_crypto::pq::transcript_hash(b))
}

fn aad(device: &str, seq: u64) -> Vec<u8> {
    let mut a = device.as_bytes().to_vec();
    a.push(0);
    a.extend_from_slice(&seq.to_be_bytes());
    a
}

/// One record as it is stored and sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub plain: String,
    pub sealed: Vec<u8>,
    pub sig: Vec<u8>,
}

impl Record {
    pub fn to_json(&self) -> Value {
        json!({"plain": self.plain, "sealed": it_ai_crypto::hex(&self.sealed), "sig": it_ai_crypto::hex(&self.sig)})
    }

    pub fn from_json(v: &Value) -> Option<Record> {
        Some(Record {
            plain: v.get("plain")?.as_str()?.to_string(),
            sealed: crate::policy::unhex(v.get("sealed")?.as_str()?)?,
            sig: crate::policy::unhex(v.get("sig")?.as_str()?)?,
        })
    }

    pub fn fields(&self) -> Option<Value> {
        serde_json::from_str(&self.plain).ok()
    }

    pub fn seq(&self) -> u64 {
        self.fields()
            .and_then(|v| v.get("seq").and_then(|x| x.as_u64()))
            .unwrap_or(0)
    }

    /// The hash the next record names as its `prev_hash`.
    pub fn hash(&self) -> String {
        sha384_hex(self.plain.as_bytes())
    }

    /// Open the sealed half with the org's audit key.
    pub fn open(&self, key: &it_ai_crypto::pq::KemKey) -> Result<Value, String> {
        if self.sealed.is_empty() {
            return Ok(Value::Null);
        }
        let f = self.fields().ok_or("malformed record")?;
        let device = f.get("device").and_then(|x| x.as_str()).unwrap_or("");
        let pt = it_ai_crypto::pq::open_from(CHAN, key, &aad(device, self.seq()), &self.sealed)
            .map_err(|e| format!("record {}: {e}", self.seq()))?;
        serde_json::from_slice(&pt).map_err(|e| e.to_string())
    }
}

/// What happened, for the plain half.
pub struct Entry<'a> {
    pub ts: u64,
    pub device: &'a str,
    pub actor: &'a str,
    pub ctl_fp: &'a str,
    pub op: &'a str,
    pub tier: &'a str,
    /// `ran`, `refused`, `approval-required`, `denied`, …
    pub outcome: &'a str,
    pub approval_id: &'a str,
    pub policy_version: u64,
}

/// A device's position in its chain.
#[derive(Clone, Debug, PartialEq)]
pub struct Chain {
    pub seq: u64,
    pub last_hash: String,
}

impl Default for Chain {
    fn default() -> Self {
        Chain {
            seq: 0,
            last_hash: GENESIS.into(),
        }
    }
}

impl Chain {
    /// Continue after `last` (the last record written), or from the start.
    pub fn after(last: Option<&Record>) -> Chain {
        match last {
            Some(r) => Chain {
                seq: r.seq(),
                last_hash: r.hash(),
            },
            None => Chain::default(),
        }
    }

    /// Write the next record. `sealed` is the detail, sealed to `audit_key` when there is one.
    pub fn append(
        &mut self,
        key: &it_ai_crypto::pq::SigningKey,
        audit_key: Option<&[u8]>,
        e: &Entry,
        sealed: &Value,
    ) -> Result<Record, String> {
        let seq = self.seq + 1;
        let sealed = match audit_key {
            Some(k) => it_ai_crypto::pq::seal_to(
                CHAN,
                k,
                &aad(e.device, seq),
                sealed.to_string().as_bytes(),
            )
            .map_err(|e| e.to_string())?,
            None => Vec::new(),
        };
        let plain = json!({
            "v": 1, "seq": seq, "prev_hash": self.last_hash, "ts": e.ts, "device": e.device, "actor": e.actor,
            "ctl_fp": e.ctl_fp, "op": e.op, "tier": e.tier, "outcome": e.outcome, "approval_id": e.approval_id,
            "policy_version": e.policy_version,
            "sealed_hash": if sealed.is_empty() { String::new() } else { sha384_hex(&sealed) },
        })
        .to_string();
        let sig = key
            .sign(&ctx(plain.as_bytes()))
            .map_err(|e| e.to_string())?;
        let r = Record { plain, sealed, sig };
        self.seq = seq;
        self.last_hash = r.hash();
        Ok(r)
    }
}

/// Check `records` as a continuation of `from` (a device's chain as already checked; the default
/// for its first record): each signed by `device_key`, for `device`, numbered one after the other,
/// each naming the one before. Returns the chain after the last record, or the index of the first
/// bad record and why.
pub fn verify(
    records: &[Record],
    device_key: &[u8],
    device: &str,
    from: &Chain,
) -> Result<Chain, (usize, String)> {
    let mut c = from.clone();
    for (i, r) in records.iter().enumerate() {
        if !it_ai_crypto::mldsa65_verify(device_key, &ctx(r.plain.as_bytes()), &r.sig) {
            return Err((i, "bad signature".into()));
        }
        let f = r.fields().ok_or((i, "malformed record".to_string()))?;
        if f.get("device").and_then(|x| x.as_str()) != Some(device) {
            return Err((i, "record of another device".into()));
        }
        let seq = f.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
        if seq != c.seq + 1 {
            return Err((i, format!("gap: expected record {}, got {seq}", c.seq + 1)));
        }
        if f.get("prev_hash").and_then(|x| x.as_str()) != Some(c.last_hash.as_str()) {
            return Err((i, format!("record {seq} does not follow record {}", c.seq)));
        }
        let want = if r.sealed.is_empty() {
            String::new()
        } else {
            sha384_hex(&r.sealed)
        };
        if f.get("sealed_hash").and_then(|x| x.as_str()) != Some(want.as_str()) {
            return Err((i, format!("record {seq}'s sealed half was changed")));
        }
        c = Chain {
            seq,
            last_hash: r.hash(),
        };
    }
    Ok(c)
}
