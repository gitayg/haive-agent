// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// push_file before chunked transfer: stage the whole file on the hub, have the
// device pull it. Kept for a hub or agent that does not know `/xfer`.
use it_ai_direct::reply;
use rmcp::model::CallToolResult;
use rmcp::ErrorData;
use serde_json::Value;

use crate::approval::{text, with_note};
use crate::{err, urlencode, Srv};

fn dir_q(dir: &str) -> String {
    if dir.is_empty() {
        String::new()
    } else {
        format!("&dir={}", urlencode(dir))
    }
}

pub async fn dry_run(srv: &Srv, target: &str, name: &str, dir: &str) -> Result<CallToolResult, ErrorData> {
    let extra = format!("target={}&name={}{}&dry_run=1", urlencode(target), urlencode(name), dir_q(dir));
    let r = srv.hub(srv.client().post(srv.m("push-file", &extra))).await?;
    srv.finish(r, &reply::result_text).await
}

pub async fn push(srv: &Srv, target: &str, name: &str, dir: &str, local_path: &str) -> Result<CallToolResult, ErrorData> {
    let dir_q = dir_q(dir);
    let data = std::fs::read(local_path).map_err(err)?;
    // 1) Stage the bytes on the hub (owner-scoped, sha256-hashed, 1h TTL).
    let r = srv.hub(srv.client().post(srv.m("stage", "")).body(data)).await?;
    let (staged, _) = match srv.settled(r).await {
        Ok(v) => v,
        Err(done) => return Ok(done),
    };
    let token = staged["token"].as_str().unwrap_or("");
    if token.is_empty() {
        return Ok(text(format!("[error] stage failed: {}", staged["error"].as_str().unwrap_or("unknown"))));
    }
    // 2) Tell the device to pull it (out-of-band GET, not through the tunnel).
    let extra = format!("target={}&token={}&name={}{dir_q}", urlencode(target), urlencode(token), urlencode(name));
    let r = srv.hub(srv.client().post(srv.m("push-file", &extra))).await?;
    let (push, note) = match srv.settled(r).await {
        Ok(v) => v,
        Err(done) => return Ok(done),
    };
    if !push["ok"].as_bool().unwrap_or(false) {
        return Ok(text(format!("[error] {}", push["error"].as_str().unwrap_or("push failed"))));
    }
    let job = push["job"].as_str().unwrap_or("").to_string();
    // 3) Poll the device's job status until the pull completes (~10 min cap).
    let status_extra = format!("target={}&job={}&token={}", urlencode(target), urlencode(&job), urlencode(token));
    for _ in 0..300 {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let st: Value = match srv.client().get(srv.m("file-status", &status_extra)).send().await {
            Ok(r) => r.json().await.unwrap_or_else(|_| serde_json::json!({})),
            Err(_) => continue,
        };
        if st["done"].as_bool().unwrap_or(false) {
            let t = if st["success"].as_bool().unwrap_or(false) {
                format!("pushed {} bytes to {}", st["bytes"].as_u64().unwrap_or(0), st["path"].as_str().unwrap_or("device"))
            } else {
                format!("[error] transfer failed: {}", st["error"].as_str().unwrap_or("unknown"))
            };
            return Ok(text(with_note(note, t)));
        }
    }
    Ok(text("[error] transfer timed out after 10 minutes".to_string()))
}
