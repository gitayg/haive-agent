// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Files between IT-AI instances (hub 3.62.0, agent 3.40.0): share_file makes a bundle on this
// hub; another instance's fetch_share has its device pull it, LAN-direct from the source device
// when they share a network, else through the source hub's link (it_ai_direct::share).
use it_ai_direct::op::urlencode;
use it_ai_direct::share;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{tool, tool_router, ErrorData};
use serde::Deserialize;
use serde_json::Value;

use crate::approval::{error, text, with_note};
use crate::{err, Srv};

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ShareArgs {
    device: String,
    /// full path of the file on the device
    path: String,
    /// how long the bundle works, in minutes, 5 to 10080 (default 60)
    #[serde(default)]
    minutes: Option<u64>,
    /// how many downloads it allows, 1 to 20 (default 3)
    #[serde(default)]
    uses: Option<u64>,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct FetchShareArgs {
    device: String,
    /// the share bundle another instance's share_file gave (itai-share:…)
    share: String,
    /// destination directory on the device (default: the agent's share folder, else the user's home)
    #[serde(default)]
    dir: Option<String>,
    /// file name to save as (default: the shared file's name)
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct RevokeArgs {
    /// the share id (shr_…)
    id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
pub struct NoArgs {}

fn failed(v: &Value, what: &str) -> String {
    match v {
        Value::String(s) => format!("[error] the hub did not {what} ({}); this needs hub 3.62.0", s.trim()),
        _ => format!("[error] {}", v["error"].as_str().unwrap_or("refused")),
    }
}

#[tool_router(router = share_router, vis = "pub(crate)")]
impl Srv {
    #[tool(description = "Share a file on a device with another IT-AI instance (a different hub: another team, the sandbox, a customer). Returns a share bundle (itai-share:…) to hand to the other instance's fetch_share: its device then pulls the file straight from this device over the LAN when both are on one network, else through this hub's link, and keeps it only if the sha256 matches. The bundle is a secret, good for `minutes` (default 60) and `uses` downloads (default 3); revoke_share ends it. Privileged by default: a human may need to approve it. Needs hub 3.62.0 and agent 3.40.0.")]
    async fn share_file(&self, Parameters(a): Parameters<ShareArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let mut q = format!("target={}&path={}", urlencode(&target), urlencode(&a.path));
        if let Some(m) = a.minutes {
            q.push_str(&format!("&minutes={m}"));
        }
        if let Some(u) = a.uses {
            q.push_str(&format!("&uses={u}"));
        }
        let r = self.hub(self.client().post(self.m("share", &q))).await?;
        let (v, note) = match self.settled(r).await {
            Ok(x) => x,
            Err(done) => return Ok(done),
        };
        Ok(match v["ok"] == true {
            true => text(with_note(note, share::created_text(&v))),
            false => error(with_note(note, failed(&v, "share the file"))),
        })
    }

    #[tool(description = "Have a device pull a file another IT-AI instance shared with share_file (its bundle, itai-share:…): straight from the source device over the LAN when they share a network, else from the source hub's link; saved only if the sha256 matches. Waits for it and says which way it came. Needs hub 3.62.0 and agent 3.40.0.")]
    async fn fetch_share(&self, Parameters(a): Parameters<FetchShareArgs>) -> Result<CallToolResult, ErrorData> {
        let bundle = match share::bundle_arg(&a.share) {
            Ok(b) => b,
            Err(e) => return Ok(error(format!("[error] {e}"))),
        };
        let target = self.resolve(&a.device).await.map_err(err)?;
        let mut q = format!("target={}", urlencode(&target));
        for (k, v) in [("dir", &a.dir), ("name", &a.name)] {
            if let Some(v) = v.as_deref().filter(|v| !v.is_empty()) {
                q.push_str(&format!("&{k}={}", urlencode(v)));
            }
        }
        let body = serde_json::json!({"share": bundle}).to_string();
        let r = self.hub(self.client().post(self.m("fetch-share", &q)).header("Content-Type", "application/json").body(body)).await?;
        let (v, note) = match self.settled(r).await {
            Ok(x) => x,
            Err(done) => return Ok(done),
        };
        if v["ok"] != true {
            return Ok(error(with_note(note, failed(&v, "start the pull"))));
        }
        let (job, dest) = (v["job"].as_str().unwrap_or("").to_string(), v["dest"].as_str().unwrap_or("the device").to_string());
        Ok(self.wait_fetch(&target, &job, &dest, note).await)
    }

    #[tool(description = "List the files you shared to other IT-AI instances (share_file): id, device, path, downloads used, and whether each is active, expired, used up or revoked.")]
    async fn list_shares(&self, Parameters(_a): Parameters<NoArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.client().get(self.m("shares", "")).send().await.map_err(err)?;
        let v: Value = r.json().await.unwrap_or_default();
        Ok(match v["ok"] == true {
            true => text(share::list_text(&v)),
            false => error(failed(&v, "list shares")),
        })
    }

    #[tool(description = "End a share (share_file) at once: its link stops working. A LAN-direct grant already handed out stays good for one download until the share would have expired.")]
    async fn revoke_share(&self, Parameters(a): Parameters<RevokeArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.client().post(self.m("share/revoke", &format!("id={}", urlencode(&a.id)))).send().await.map_err(err)?;
        let v: Value = r.json().await.unwrap_or_default();
        Ok(match v["ok"] == true {
            true => text(format!("share {} revoked", a.id)),
            false => error(failed(&v, "revoke the share")),
        })
    }
}
