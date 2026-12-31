// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// extra_screen (hub 3.96.0, agent 3.65.0): the hub's `POST /m/extra-screen`, for a program that
// shows its own picture on the device's monitor (docs/EXTRA-SCREEN.md). A read, and on a device
// token only when the token was made with "Can use it as an extra screen".
use it_ai_direct::reply::{self, Reply};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{tool, tool_router, ErrorData};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{err, Srv};

#[derive(Deserialize, schemars::JsonSchema)]
pub struct ExtraScreenArgs {
    device: String,
    /// status | open | rate | close
    op: String,
    /// open and rate: an id from status's modes, e.g. 1920x1080@74.973
    #[serde(default)]
    mode: Option<String>,
}

pub fn body(target: &str, op: &str, mode: Option<&str>) -> Result<Value, String> {
    let mode = mode.filter(|m| !m.is_empty());
    match (op, mode) {
        ("status" | "close", _) => Ok(json!({"target": target, "op": op})),
        ("open", None) => Ok(json!({"target": target, "op": op})),
        ("open" | "rate", Some(m)) => Ok(json!({"target": target, "op": op, "mode": m})),
        ("rate", None) => Err("rate needs a mode: an id from status's modes".into()),
        _ => Err("op is status, open, rate or close".into()),
    }
}

#[tool_router(router = extra_screen_router, vis = "pub(crate)")]
impl Srv {
    #[tool(description = "Use the device's monitor as an extra screen for the computer that sends the picture. op=status: whether it is ready (or what is missing), its addresses on the local network, the monitor's modes (size and refresh rate) and which one is on. op=open: also gives a one-picture ticket and the certificate fingerprint; the sending program then connects straight to the device over the local network (TLS, the ticket, H.264: docs/EXTRA-SCREEN.md), never through the hub. op=rate: another mode, e.g. 75 Hz when 60 flickers. op=close: ends the picture and puts the monitor back. It shows a picture only: no shell, no files, no input, no view of the device's own screen. The device's owner turns it on first in the dashboard. Linux with GNOME or X11 (hub 3.96.0, agent 3.65.0) and Windows (hub 3.97.0, agent 3.66.0).")]
    async fn extra_screen(&self, Parameters(a): Parameters<ExtraScreenArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let b = match body(&target, &a.op, a.mode.as_deref()) {
            Ok(b) => b.to_string(),
            Err(e) => return Ok(CallToolResult::error(vec![ContentBlock::text(format!("[error] {e}"))])),
        };
        let r = self.hub(self.client().post(self.m("extra-screen", "")).header("Content-Type", "application/json").body(b)).await?;
        // A hub before 3.96.0 has no such route and answers in plain text.
        if let Reply::Done(Value::String(s)) = &r {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!("[error] {} (extra_screen needs hub 3.96.0)", s.trim()))]));
        }
        self.finish(r, &reply::result_text).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_fixed_fields_are_sent() {
        assert_eq!(body("relay://hc-1", "status", Some("x")).unwrap(), json!({"target": "relay://hc-1", "op": "status"}));
        assert_eq!(body("relay://hc-1", "rate", Some("1920x1080@75")).unwrap()["mode"], "1920x1080@75");
        assert!(body("relay://hc-1", "rate", None).is_err());
        assert!(body("relay://hc-1", "exec", None).is_err());
    }
}
