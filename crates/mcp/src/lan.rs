// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// `lan_check`: whether calls to a device go straight over the LAN, and if not, why
// (it_ai_direct::lancheck). push_file and the other device tools take the hub
// quietly when the LAN does not answer; this says which address was tried, from
// which local address, what failed, and what to look at.
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{tool, tool_router, ErrorData};
use serde::Deserialize;

use crate::approval::{error, text};
use crate::Srv;

#[derive(Deserialize, schemars::JsonSchema)]
pub struct LanArgs {
    /// device name, as list_devices shows it
    device: String,
}

#[tool_router(router = lan_router, vis = "pub(crate)")]
impl Srv {
    #[tool(description = "Check whether calls and file transfers to a device go LAN-direct (straight from this computer to the device on the local network) or through the hub, and if not LAN-direct, why: each LAN address the hub knows for the device, the local address this computer would use to reach it, the error (no route to host, timed out, refused, TLS), and a hint (macOS Local Network permission, a VPN or zero-trust client, client isolation on Wi-Fi, a firewall). Runs a fresh check and updates the route the other tools use. Read-only.")]
    async fn lan_check(&self, Parameters(a): Parameters<LanArgs>) -> Result<CallToolResult, ErrorData> {
        let target = match self.resolve(&a.device).await {
            Ok(t) => t,
            Err(e) => return Ok(error(format!("[error] {e}"))),
        };
        Ok(text(self.ctl.lan_check(&target).await.render(&a.device)))
    }
}
