// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Strict governance for controllers (docs/PQ-CHANNEL.md section 6).
//!
//! A device under a strict policy answers a privileged end-to-end request with 428 and an
//! approval request sealed to the org's approvers. The controller files it with the hub
//! (`POST /m/gov/approvals`), remembers it in `~/.it-ai/gov-pending.json` under the exact request,
//! and waits for an approver's signed decision (`GET /m/gov/approvals/get`) for as long as it was
//! told to (`Controller::with_gov_wait`; `itai --wait`). Approved, it sends the same request
//! again with the grant (`X-IT-AI-Approval`): the device checks it and runs it once. Not decided
//! in time, the call ends with the approval id; the same command run again later picks up the
//! decision from the pending file instead of asking again.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use it_ai_gov::approval::{self, Decision, Request};

use crate::op::Op;

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".it-ai")
}

fn pending_file() -> PathBuf {
    home().join("gov-pending.json")
}

/// The key a request is remembered under: the device and the exact request it would send.
pub fn request_key(target: &str, op: &Op) -> String {
    let (meta, body) = crate::e2e::inner_request(op, "", "", None);
    let mut h = it_ai_crypto::Sha256::new();
    for part in [
        target.as_bytes(),
        meta["m"].as_str().unwrap_or("").as_bytes(),
        meta["p"].as_str().unwrap_or("").as_bytes(),
        &body,
    ] {
        h.update(&(part.len() as u64).to_be_bytes());
        h.update(part);
    }
    it_ai_crypto::hex(&h.finalize())
}

fn load() -> serde_json::Map<String, serde_json::Value> {
    std::fs::read(pending_file())
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save(m: serde_json::Map<String, serde_json::Value>) {
    let _ = crate::e2e::write_private(
        &pending_file(),
        serde_json::Value::Object(m).to_string().as_bytes(),
    );
}

/// A request filed earlier for `key` that has not expired.
pub fn remembered(key: &str) -> Option<Request> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut m = load();
    let before = m.len();
    m.retain(|_, v| v.get("expires").and_then(|x| x.as_u64()).unwrap_or(0) > now);
    let r = m.get(key).and_then(|v| Request::from_json(&v["request"]));
    if m.len() != before {
        save(m);
    }
    r
}

pub fn remember(key: &str, req: &Request) {
    let Some(meta) = approval::Meta::from_body(&req.meta) else {
        return;
    };
    let mut m = load();
    m.insert(
        key.to_string(),
        serde_json::json!({"id": meta.id, "expires": meta.expires, "request": req.to_json()}),
    );
    save(m);
}

pub fn forget(key: &str) {
    let mut m = load();
    if m.remove(key).is_some() {
        save(m);
    }
}

/// Where an approval stands.
pub enum Status {
    Pending(String),
    Approved(String, Decision),
    Denied(String, String),
}

impl crate::Controller {
    /// File a device's approval request with the hub.
    pub async fn gov_file(&self, target: &str, req: &Request) -> Result<String, String> {
        let url = self.hub_url(
            "gov/approvals",
            &format!("target={}", crate::op::urlencode(target)),
        );
        let r = self
            .client()
            .post(url)
            .json(&serde_json::json!({"request": req.to_json()}))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let v: serde_json::Value = r.json().await.map_err(|e| e.to_string())?;
        match v.get("id").and_then(|x| x.as_str()) {
            Some(id) => Ok(id.to_string()),
            None => Err(format!(
                "the hub did not take the approval request: {}",
                v.get("error")
                    .and_then(|x| x.as_str())
                    .unwrap_or("no reason given")
            )),
        }
    }

    /// One approval from the hub: its stored request and, once there is one, the decision.
    pub async fn gov_approval(&self, id: &str) -> Result<serde_json::Value, String> {
        let url = self.hub_url(
            "gov/approvals/get",
            &format!("id={}", crate::op::urlencode(id)),
        );
        let v: serde_json::Value = self
            .client()
            .get(url)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
            return Err(v
                .get("error")
                .and_then(|x| x.as_str())
                .unwrap_or("no such approval")
                .to_string());
        }
        Ok(v)
    }

    pub async fn gov_status(&self, id: &str) -> Result<Status, String> {
        let v = self.gov_approval(id).await?;
        let Some(d) = v.get("decision").and_then(Decision::from_json) else {
            return Ok(Status::Pending(id.to_string()));
        };
        // The decision is checked by the device; the controller only reads which way it went.
        match d.fields() {
            Some((_, _, true, _)) => Ok(Status::Approved(id.to_string(), d)),
            Some((_, _, false, who)) => Ok(Status::Denied(id.to_string(), who)),
            None => Ok(Status::Pending(id.to_string())),
        }
    }

    /// Wait up to `wait` for a decision on `id`.
    pub async fn gov_wait(&self, id: &str, wait: Duration) -> Result<Status, String> {
        let until = Instant::now() + wait;
        loop {
            let s = self.gov_status(id).await?;
            if !matches!(s, Status::Pending(_)) || Instant::now() >= until {
                return Ok(s);
            }
            tokio::time::sleep(
                Duration::from_secs(2).min(until.saturating_duration_since(Instant::now())),
            )
            .await;
        }
    }
}

impl crate::Controller {
    /// The grant for a request filed earlier, once an approver has decided (waiting up to the
    /// controller's `gov_wait`).
    pub(crate) async fn gov_grant(&self, key: &str, req: &Request) -> Result<String, String> {
        let id = approval::Meta::from_body(&req.meta)
            .map(|m| m.id)
            .ok_or("malformed approval request")?;
        match self.gov_wait(&id, self.gov_wait).await? {
            Status::Approved(_, d) => Ok(approval::grant_header(req, &d)),
            Status::Denied(id, who) => {
                forget(key);
                Err(denied_text(&id, &who))
            }
            Status::Pending(id) => Err(pending_text(&id)),
        }
    }

    /// A device held `op` for an approver (428): file the request, wait, and send it again with
    /// the decision.
    pub(crate) async fn gov_held(
        &self,
        target: &str,
        dev: &crate::e2e::Device,
        op: &Op,
        key: &str,
        resp: reqwest::Response,
    ) -> Result<reqwest::Response, String> {
        let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        let Some(req) = v.get("request").and_then(Request::from_json) else {
            return Err(v
                .get("error")
                .and_then(|x| x.as_str())
                .unwrap_or("the device asked for an approval it did not describe")
                .to_string());
        };
        self.gov_file(target, &req).await?;
        remember(key, &req);
        let grant = self.gov_grant(key, &req).await?;
        // A capability is good for a minute; the wait may have been longer.
        let cap = match it_ai_cap::op_for(&op.path, op.json_body()) {
            Some((name, arg)) => self.mint_capability(target, name, &arg).await?,
            None => None,
        }
        .ok_or("the hub did not grant a capability for the approved request")?;
        match self
            .e2e
            .call(self, target, dev, op, &cap, Some(&grant))
            .await
        {
            Ok(r) => {
                forget(key);
                Ok(r)
            }
            Err(
                crate::e2e::Failed::NotSent(e)
                | crate::e2e::Failed::Unknown(e)
                | crate::e2e::Failed::Refused(e),
            ) => Err(e),
        }
    }
}

pub fn pending_text(id: &str) -> String {
    format!(
        "approval {id} is waiting for an approver (strict governance). An approver runs `itai approvals show {id}` and `itai approvals approve {id}`; then run the same command again."
    )
}

pub fn denied_text(id: &str, who: &str) -> String {
    format!("approval {id} was denied by {who}")
}
