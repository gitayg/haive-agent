// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// IT-AI — LAN remote control & screen sharing with an AI/MCP interface.
//
// IT-AI MCP server — exposes registered devices as MCP tools so an AI
// client can list_devices, screenshot, run_command, control input, and move
// files. Runs on your Mac; it drives devices entirely through the hub's /m API
// (token + owner authed), so it works against cloud/relay devices too — not
// just the LAN. Env:
//   HAIVE_HUB       hub base URL (default http://localhost:8770)
//   HIVE_MCP_TOKEN  token for the hub's /m API (matches the hub's MCP_TOKEN)
//   HIVE_OWNER      owner id to act as (per-user hub scoping)
//   HAIVE_CAFILE    optional PEM to verify a self-signed hub cert
mod approval;
mod approval_list;
mod fetch;
mod clipboard;
mod extrascreen;
mod fsread;
mod jobs;
mod lan;
mod moorai;
mod newer;
mod policy;
mod session;
mod share;
#[cfg(test)]
mod testmcp;
mod xfer;

use approval::text;
use base64::Engine;
use it_ai_direct::reply::{self, Reply, Wait};
use it_ai_direct::{Controller, Op};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock, ServerCapabilities, ServerInfo};
use rmcp::service::RequestContext;
use rmcp::{tool, tool_handler, tool_router, ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize, schemars::JsonSchema)]
struct DeviceArg {
    device: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct AgentArgs {
    device: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct MonitorArgs {
    device: String,
    /// true = show the monitor full screen on the device's display; false = close it
    on: bool,
    /// true = only ask the hub what this would do (tier, approval); nothing changes
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct MonitorNoteArgs {
    device: String,
    /// One or two plain sentences for whoever is watching the device's screen
    text: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct RunArgs {
    device: String,
    command: String,
    /// launch fire-and-forget (don't wait for output) — use for GUI apps or long tasks that would otherwise block
    #[serde(default)]
    detach: bool,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct DownloadArgs {
    device: String,
    remote_path: String,
    #[serde(default)]
    save_as: Option<String>,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct UploadArgs {
    device: String,
    local_path: String,
    #[serde(default)]
    remote_dir: Option<String>,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct PushArgs {
    device: String,
    local_path: String,
    #[serde(default)]
    remote_dir: Option<String>,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
    /// auto (default): zstd each part that shrinks by 10% or more, and stop trying when the first part does not; off: send the bytes as they are
    #[serde(default)]
    compress: xfer::Compress,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct ClickArgs {
    device: String,
    /// horizontal position as a fraction of the screen width, 0.0 (left) to 1.0 (right)
    x: f64,
    /// vertical position as a fraction of the screen height, 0.0 (top) to 1.0 (bottom)
    y: f64,
    /// "left" (default), "right", or "middle"
    #[serde(default)]
    button: Option<String>,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct TypeArgs {
    device: String,
    text: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct KeyArgs {
    device: String,
    /// key name, e.g. Enter, Tab, Escape, Backspace, ArrowDown, F5
    key: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct CameraArgs {
    device: String,
    /// camera index, default 0
    #[serde(default)]
    index: Option<u32>,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct ReportArgs {
    device: String,
    /// one of: hardware, av, encryption, firewall, processes, services, network, packages, devtools
    kind: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct ActionArgs {
    device: String,
    /// one of: reboot, shutdown, sleep, logoff, firewall_on, firewall_off, usb_lock, usb_unlock
    action: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct MessageArgs {
    device: String,
    text: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct PackageArgs {
    device: String,
    /// package id (winget id on Windows, brew formula on macOS, apt package on Linux)
    package: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct FleetRunArgs {
    /// shell command to run on every device you own, in parallel
    command: String,
    /// at most this many devices; the hub lowers it under its own cap, and a fleet bigger than this is refused, not trimmed
    #[serde(default)]
    max: Option<u32>,
    /// how many devices run first as a canary; if one fails the rest are skipped (the hub raises it to its own minimum)
    #[serde(default)]
    canary: Option<u32>,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct FleetReportArgs {
    /// one of: hardware, av, encryption, firewall, processes, services, network, packages
    kind: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct SearchScriptsArgs {
    /// search text matched against script name, description and category (e.g. "bitlocker", "cleanup temp", "defender")
    query: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct RunScriptArgs {
    device: String,
    /// the script filename returned by search_scripts (e.g. "Win_Bitlocker_Status.ps1")
    script: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct RunScriptFleetArgs {
    /// the script filename returned by search_scripts, to run on every device you own
    script: String,
    /// at most this many devices; the hub lowers it under its own cap, and a fleet bigger than this is refused, not trimmed
    #[serde(default)]
    max: Option<u32>,
    /// how many devices run first as a canary; if one fails the rest are skipped (the hub raises it to its own minimum)
    #[serde(default)]
    canary: Option<u32>,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct CveArgs {
    /// product or keyword to search NVD for (e.g. "openssl 3.0", "Google Chrome", "log4j")
    query: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
struct RunPluginArgs {
    device: String,
    /// the plugin id from list_plugins
    plugin: String,
    /// optional argument passed to the plugin's {{arg}} placeholder
    #[serde(default)]
    arg: String,
    /// true = only ask the hub what this would do (tier, approval, devices); nothing runs
    #[serde(default)]
    dry_run: bool,
}

#[derive(Clone)]
struct Srv {
    tool_router: ToolRouter<Srv>,
    hub: String,
    owner: String,
    /// Shared LAN-direct/relay transport. Owns the hub client, the per-device
    /// route cache, and the `/m` URL construction — `itai` drives the same one.
    ctl: std::sync::Arc<Controller>,
    /// How long a tool waits for a human to approve a privileged action.
    wait: Wait,
    session: std::sync::Arc<session::Session>,
    /// This call's hub answers, for the session token's 401 handling.
    seen: std::sync::Arc<session::Seen>,
    on_session: bool,
}

fn err(e: impl ToString) -> ErrorData {
    ErrorData::internal_error(jobs::redact_token(&e.to_string()), None)
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `&dry_run=1` when asked for.
fn dry(dry_run: bool) -> &'static str {
    if dry_run {
        "&dry_run=1"
    } else {
        ""
    }
}

/// `&max=N&canary=M` for the ones given.
fn fleet_limits(max: Option<u32>, canary: Option<u32>) -> String {
    let mut s = String::new();
    if let Some(m) = max {
        s.push_str(&format!("&max={m}"));
    }
    if let Some(c) = canary {
        s.push_str(&format!("&canary={c}"));
    }
    s
}

/// The hub client: `X-IT-AI-Client: mcp` on every request, so the hub attributes
/// a shared-token call to an AI agent, plus `extra` (a tool call's MoorAI headers).
fn build_client(extra: reqwest::header::HeaderMap) -> reqwest::Client {
    it_ai_direct::install_crypto_provider();
    let mut headers = reply::client_headers("mcp");
    headers.extend(extra);
    let mut b = reqwest::Client::builder().default_headers(headers);
    // Trust an explicitly-provided hub CA (for LAN-direct connections to an agent
    // carrying a hub-signed leaf cert). The public hub endpoint has a real,
    // CA-issued cert and verifies against the system roots with no cafile.
    if let Some(cert) = std::env::var("HAIVE_CAFILE")
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|p| reqwest::Certificate::from_pem(&p).ok())
    {
        b = b.add_root_certificate(cert);
    }
    // TLS verification is ON by default now. Previously it was silently DISABLED
    // whenever no cafile was set — a MITM of the entire control channel. Insecure
    // mode is now an explicit, logged opt-in for self-signed LAN use only.
    if std::env::var("HAIVE_INSECURE_TLS").ok().as_deref() == Some("1") {
        eprintln!("warning: TLS verification DISABLED (HAIVE_INSECURE_TLS=1) — LAN use only");
        b = b.danger_accept_invalid_certs(true);
    }
    b.build().expect("build http client")
}

/// A `/m/exec` answer, the way run_command shows it.
fn fmt_exec(out: &Value) -> String {
    if out["detached"].as_bool().unwrap_or(false) {
        format!("launched (pid {})", out["pid"].as_i64().unwrap_or(0))
    } else if out["ok"].as_bool().unwrap_or(false) {
        let s = format!("{}{}", out["stdout"].as_str().unwrap_or(""), out["stderr"].as_str().unwrap_or(""));
        if s.is_empty() {
            format!("(exit {})", out["code"].as_i64().unwrap_or(0))
        } else {
            s
        }
    } else {
        format!("[error] {}", out["error"].as_str().unwrap_or("failed"))
    }
}

/// A `/m/sys` or `/m/script` answer: the output, else the error.
fn fmt_output(v: &Value) -> String {
    v["output"].as_str().or_else(|| v["error"].as_str()).unwrap_or("failed").to_string()
}

impl Srv {
    fn new() -> Self {
        let hub = std::env::var("HAIVE_HUB").unwrap_or_else(|_| "http://localhost:8770".to_string());
        let public_hub = hub.clone();
        // HC1, docs/PQ-CHANNEL.md section 3: every hub call below goes through the post-quantum
        // channel when the hub has it (HIVE_PQ=off|prefer|require).
        let hub = it_ai_direct::hc1::hub_url(&hub, "mcp", std::env::var("HAIVE_CAFILE").ok().as_deref()).unwrap_or_else(|e| {
            eprintln!("it-ai-mcp: {e}");
            std::process::exit(1)
        });
        newer::spawn_check(hub.clone(), public_hub, build_client(Default::default()));
        Self::with(
            hub,
            std::env::var("HIVE_MCP_TOKEN").unwrap_or_default(),
            std::env::var("HIVE_OWNER").unwrap_or_default(),
            Wait::default(),
        )
    }

    fn with(hub: String, mtok: String, owner: String, wait: Wait) -> Self {
        let mut tool_router = Self::tool_router() + Self::extra_screen_router() + Self::job_router() + Self::approval_router() + Self::approval_list_router() + Self::fetch_router() + Self::fsread_router() + Self::clipboard_router() + Self::lan_router() + Self::share_router();
        policy::annotate(&mut tool_router);
        let session = std::sync::Arc::new(session::Session::new(hub.clone(), mtok, owner.clone(), build_client(Default::default())));
        let ctl = session.base();
        Self { tool_router, hub, owner, ctl, wait, session, seen: Default::default(), on_session: false }
    }

    /// This server for one tool call that runs with `tok`. A call whose hub
    /// requests all carry `headers` gets its own hub client, and so its own
    /// LAN-direct route cache.
    fn for_call(&self, tok: &session::Effective, headers: Option<reqwest::header::HeaderMap>) -> Self {
        let ctl = match headers {
            Some(h) => std::sync::Arc::new(Controller::new(self.hub.clone(), tok.token.clone(), self.owner.clone(), build_client(h)).with_actor(tok.ctl.actor())),
            None => tok.ctl.clone(),
        };
        Self { ctl, seen: Default::default(), on_session: tok.session, ..self.clone() }
    }

    /// After a failure that may hide a 401 (a device lookup, an approval poll,
    /// a refused capability), ask the hub whether the session token still works.
    async fn auth_check(&self) {
        if self.on_session {
            if let Ok(r) = self.client().get(self.m("agents", "")).timeout(std::time::Duration::from_secs(10)).send().await {
                self.seen.status(r.status().as_u16());
            }
        }
    }

    /// `Controller::call_device`, with the answer's status noted.
    async fn call_device(&self, target: &str, op: Op) -> Result<reqwest::Response, String> {
        let r = self.ctl.call_device(target, op).await;
        match &r {
            Ok(resp) => self.seen.status(resp.status().as_u16()),
            Err(_) => self.auth_check().await,
        }
        r
    }

    /// The hub client, for the `/m` actions the hub composes itself (fleet
    /// aggregation, the script library, staged pushes, CVE lookups). Those have no
    /// agent endpoint to shortcut to, so they stay hub-only.
    fn client(&self) -> &reqwest::Client {
        self.ctl.client()
    }

    /// Build a hub /m URL: `{hub}/m/{action}?mtok=…&owner=…[&extra]`.
    fn m(&self, action: &str, extra: &str) -> String {
        self.ctl.hub_url(action, extra)
    }

    async fn resolve(&self, name: &str) -> Result<String, String> {
        let r = self.ctl.resolve(name).await;
        if r.is_err() {
            self.auth_check().await;
        }
        r
    }

    /// Send one input event. `Some` = stop here and return this, because the hub
    /// did not simply run it (a dry run, a refusal, or an approval request). Input
    /// is not held while a human decides: the rest of the sequence is not sent.
    async fn input(&self, target: &str, ev: Value, dry_run: bool) -> Result<Option<CallToolResult>, ErrorData> {
        // The agent's /input takes the bare event; the hub wraps it as {target, ev}.
        let op = Op::post_json("input", ev.clone()).relay_json(serde_json::json!({"ev": ev}));
        Ok(match self.device_reply(target, op, dry_run).await? {
            Reply::Done(_) => None,
            Reply::Pending(p) => Some(text(format!(
                "{} Input is not held for approval: the rest of this input was not sent, and approving runs only this one event.",
                reply::pending_text(&p, &approval::check_hint(&p.id))
            ))),
            other => Some(approval::settled_result(self.ctl.settle(other, Wait::secs(0)).await, &reply::result_text)),
        })
    }

    /// A JPEG from the device (frame, camera), or the hub's answer when it is not one.
    async fn device_image(&self, target: &str, op: Op) -> Result<CallToolResult, ErrorData> {
        let resp = self.call_device(target, op).await.map_err(err)?;
        match reply::bytes_or_reply(resp).await.map_err(err)? {
            Ok(bytes) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                Ok(CallToolResult::success(vec![ContentBlock::image(b64, "image/jpeg")]))
            }
            Err(r) => self.finish(r, &reply::result_text).await,
        }
    }
}

#[tool_router]
impl Srv {
    #[tool(description = "List devices you own on the hub, with full details (OS, user, CPU, memory, live CPU load + free RAM, interfaces, cameras, mics, last-seen). Returns JSON.")]
    async fn list_devices(&self) -> Result<CallToolResult, ErrorData> {
        let r = self.hub(self.client().get(self.m("agents", ""))).await?;
        let fmt = |v: &Value| {
            let agents = v.get("agents").cloned().unwrap_or_else(|| serde_json::json!([]));
            // Surface the owner-scoping hint on an empty list so it self-diagnoses.
            if agents.as_array().map(|a| a.is_empty()).unwrap_or(true) {
                if self.owner.is_empty() {
                    return "No devices are registered on the hub yet.".to_string();
                }
                return format!(
                    "No devices visible for this owner ('{}'). HIVE_OWNER must match the email the device enrolled under (--owner …); unset HIVE_OWNER to see all devices for this token.",
                    self.owner
                );
            }
            serde_json::to_string_pretty(&agents).unwrap_or_else(|_| "[]".to_string())
        };
        self.finish(r, &fmt).await
    }

    #[tool(description = "Run a shell command on the named device and return its output. A command whose programs are all on the hub's read-only allowlist runs at once; anything else needs a human's approval in the IT-AI dashboard (the tool waits up to 60 s, then returns an approval id for approval_status). Windows caveat: the typed-input path can drop `$`, `%`, and quote characters (and cmd.exe expands `%VAR%`), so a PowerShell command with variables or quotes may echo instead of run — wrap it as `powershell -NoProfile -EncodedCommand <base64-UTF16LE-of-the-command>` (base64 contains none of those characters) to run it verbatim.")]
    async fn run_command(&self, Parameters(a): Parameters<RunArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let op = Op::post_json("exec", serde_json::json!({"cmd": a.command, "detach": a.detach}))
            .target_in_body()
            .timeout(std::time::Duration::from_secs(65));
        let r = self.device_reply(&target, op, a.dry_run).await?;
        self.finish(r, &fmt_exec).await
    }

    #[tool(description = "Capture the current screen of the named device as an image.")]
    async fn screenshot(&self, Parameters(a): Parameters<DeviceArg>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        self.device_image(&target, Op::get("frame")).await
    }

    #[tool(description = "Capture a photo from the device's camera (webcam). Optional index selects the camera (default 0).")]
    async fn camera_snapshot(&self, Parameters(a): Parameters<CameraArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let mut op = Op::get("camera");
        if let Some(i) = a.index {
            op = op.query("index", i.to_string());
        }
        self.device_image(&target, op).await
    }

    #[tool(description = "Update the agent on the device to the latest build hosted by the hub (self-replace + restart). Needs a human's approval in the IT-AI dashboard by default.")]
    async fn update_agent(&self, Parameters(a): Parameters<AgentArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let r = self.hub(self.client().get(self.m("update", &format!("target={}{}", urlencode(&target), dry(a.dry_run))))).await?;
        self.finish(r, &reply::result_text).await
    }

    #[tool(description = "Dissolve the agent on the device — stop it and remove its autostart (the binary is not deleted). Needs a human's approval in the IT-AI dashboard by default.")]
    async fn dissolve_agent(&self, Parameters(a): Parameters<AgentArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let r = self.hub(self.client().get(self.m("dissolve", &format!("target={}{}", urlencode(&target), dry(a.dry_run))))).await?;
        self.finish(r, &reply::result_text).await
    }

    #[tool(description = "Monitor mode (agent 3.26.0): on = the device's own display shows, full screen, everything AI agents do to it as it happens, for whoever is standing at it: each command with its output and exit code, file reads and writes, screen views and input, and notes from monitor_note, each labelled with the agent that did it (several agents on one device get their own colours), with CPU, RAM and network beside it. off = close it. Use it when a person will watch a device while you work on it (testing on a shared machine, a demo, a supervised fix). Needs a signed-in desktop on the device. A change: may need approval.")]
    async fn monitor(&self, Parameters(a): Parameters<MonitorArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let q = format!("target={}&on={}{}", urlencode(&target), if a.on { 1 } else { 0 }, dry(a.dry_run));
        let r = self.hub(self.client().get(self.m("monitor", &q))).await?;
        self.finish(r, &reply::result_text).await
    }

    #[tool(description = "Show a note on the device's monitor screen (see monitor), so whoever is watching knows what you are doing and why: e.g. 'Running the backend test suite for PR 673, about 5 minutes. CPU will be high.' Keep it to one or two plain sentences. Shown only while monitor mode is on; a read: never needs approval.")]
    async fn monitor_note(&self, Parameters(a): Parameters<MonitorNoteArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let body = serde_json::json!({"text": a.text}).to_string();
        let rb = self.client().post(self.m("monitor/note", &format!("target={}", urlencode(&target)))).header("Content-Type", "application/json").body(body);
        let r = self.hub(rb).await?;
        self.finish(r, &reply::result_text).await
    }

    #[tool(description = "Download a file from the device, saving it under the Downloads folder (set ITAI_DOWNLOAD_DIR to change it). Returns the local path. save_as is a file name or a relative path within that folder — it cannot write elsewhere on the Mac.")]
    async fn download_file(&self, Parameters(a): Parameters<DownloadArgs>) -> Result<CallToolResult, ErrorData> {
        // Resolve the destination BEFORE touching the device, and keep it inside the
        // downloads folder. This tool writes to the operator's own disk, so an
        // unconfined save_as (or a crafted remote_path file name) would let the model
        // — which may be acting on a malicious device's file contents — plant a file
        // at an arbitrary local path like ~/.ssh/authorized_keys or a login item.
        let local = Self::download_dest(a.save_as.as_deref(), &a.remote_path).map_err(err)?;
        let target = self.resolve(&a.device).await.map_err(err)?;
        let op = Op::get("download").query("path", a.remote_path.clone());
        let resp = self.call_device(&target, op).await.map_err(err)?;
        let bytes = match reply::bytes_or_reply(resp).await.map_err(err)? {
            Ok(b) => b,
            Err(r) => return self.finish(r, &reply::result_text).await,
        };
        if let Some(dir) = local.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        std::fs::write(&local, &bytes).map_err(err)?;
        Ok(text(format!("saved to {}", local.display())))
    }

    /// The local path a download is written to: always inside the downloads folder
    /// (`ITAI_DOWNLOAD_DIR`, else `$HOME/Downloads`). `save_as`, when given, is a file
    /// name or a relative sub-path within it; an absolute path or any `..` that would
    /// escape the folder is refused so the tool can never write outside it.
    fn download_dest(save_as: Option<&str>, remote_path: &str) -> Result<std::path::PathBuf, String> {
        use std::path::{Component, Path, PathBuf};
        let base = std::env::var("ITAI_DOWNLOAD_DIR").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| {
            let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_default();
            format!("{home}/Downloads")
        });
        let base = PathBuf::from(base);
        let rel = match save_as.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => s.to_string(),
            None => Path::new(remote_path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "download".to_string()),
        };
        let rp = Path::new(&rel);
        // Only plain sub-path components — no leading '/', drive/root prefix or '..'.
        if !rp.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(format!(
                "save_as must be a file name or a relative path within the downloads folder (no leading '/', drive letter or '..'); got {rel:?}"
            ));
        }
        Ok(base.join(rp))
    }

    #[tool(description = "Upload a local file (up to 100 MB) to the device. Returns the saved remote path. For files larger than 100 MB use push_file instead — this direct path is capped and will reject them.")]
    async fn upload_file(&self, Parameters(a): Parameters<UploadArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let name = std::path::Path::new(&a.local_path).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "upload.bin".to_string());
        if a.dry_run {
            // The hub decides on the request line; the file itself is not sent.
            let r = self.device_reply(&target, Op::post_file("upload", name, Vec::new()), true).await?;
            return self.finish(r, &reply::result_text).await;
        }
        // The hub caps direct /upload at 100 MB (it buffers the whole body in RAM and
        // the relay ships it as one message). Reject oversize files HERE, before a
        // doomed transfer — on a flaky tunnel the upload would otherwise die with an
        // opaque network error instead of this actionable guidance.
        const MAX_DIRECT_UPLOAD: u64 = 100 * 1024 * 1024;
        let size = std::fs::metadata(&a.local_path).map_err(err)?.len();
        if size > MAX_DIRECT_UPLOAD {
            return Ok(text(format!(
                "[error] {} is {:.1} MB, over the {} MB direct-upload limit. Use push_file instead — chunked and resumable, with no size limit: push_file(device, local_path, remote_dir).",
                a.local_path,
                size as f64 / 1_048_576.0,
                MAX_DIRECT_UPLOAD / 1_048_576
            )));
        }
        let data = std::fs::read(&a.local_path).map_err(err)?;
        let mut op = Op::post_file("upload", name, data);
        if let Some(dir) = a.remote_dir.filter(|d| !d.is_empty()) {
            op = op.field("dir", dir);
        }
        let r = self.device_reply(&target, op, false).await?;
        let fmt = |out: &Value| {
            if out["ok"].as_bool().unwrap_or(false) {
                out["saved"].as_str().unwrap_or("").to_string()
            } else {
                format!("[error] {}", out["error"].as_str().unwrap_or("failed"))
            }
        };
        self.finish(r, &fmt).await
    }

    #[tool(description = "Push a local file of any size to the device. Chunked and resumable: the file goes in 16 MiB parts, each sha256-checked, straight to the device over the LAN when it is reachable there, otherwise through the hub, which passes each part on as it arrives (no size limit, and a dropped connection resends only the missing parts). The whole file's sha256 is checked before it replaces the destination. Returns the saved remote path, the route (lan or hub), duration and speed. Falls back to stage-and-pull on a hub or agent older than 3.38.0 / 3.21.0.")]
    async fn push_file(&self, Parameters(a): Parameters<PushArgs>) -> Result<CallToolResult, ErrorData> {
        xfer::push(self, a).await
    }

    #[tool(description = "Click at a position on the device's screen. x and y are fractions 0.0-1.0 from the top-left.")]
    async fn click(&self, Parameters(a): Parameters<ClickArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let btn = match a.button.as_deref() { Some("right") => 2, Some("middle") => 1, _ => 0 };
        if let Some(r) = self.input(&target, serde_json::json!({"type":"down","button":btn,"x":a.x,"y":a.y}), a.dry_run).await? {
            return Ok(r);
        }
        if let Some(r) = self.input(&target, serde_json::json!({"type":"up","button":btn}), false).await? {
            return Ok(r);
        }
        Ok(text(format!("clicked at ({:.3}, {:.3})", a.x, a.y)))
    }

    #[tool(description = "Type text on the device as keystrokes.")]
    async fn type_text(&self, Parameters(a): Parameters<TypeArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        for c in a.text.chars() {
            let k = c.to_string();
            if let Some(r) = self.input(&target, serde_json::json!({"type":"key","action":"down","key":k}), a.dry_run).await? {
                return Ok(r);
            }
            if let Some(r) = self.input(&target, serde_json::json!({"type":"key","action":"up","key":k}), false).await? {
                return Ok(r);
            }
        }
        Ok(text(format!("typed {} chars", a.text.chars().count())))
    }

    #[tool(description = "Press a named key on the device (e.g. Enter, Tab, Escape, Backspace, ArrowDown).")]
    async fn press_key(&self, Parameters(a): Parameters<KeyArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        if let Some(r) = self.input(&target, serde_json::json!({"type":"key","action":"down","key":a.key}), a.dry_run).await? {
            return Ok(r);
        }
        if let Some(r) = self.input(&target, serde_json::json!({"type":"key","action":"up","key":a.key}), false).await? {
            return Ok(r);
        }
        Ok(text(format!("pressed {}", a.key)))
    }

    async fn sys(&self, device: &str, kind: &str, arg: &str, dry_run: bool) -> Result<Reply, ErrorData> {
        let target = self.resolve(device).await.map_err(err)?;
        let mut extra = format!("kind={}&target={}", urlencode(kind), urlencode(&target));
        if !arg.is_empty() {
            extra.push_str(&format!("&arg={}", urlencode(arg)));
        }
        extra.push_str(dry(dry_run));
        self.hub(self.client().get(self.m("sys", &extra))).await
    }

    #[tool(description = "Get a system report from a device. kind: hardware, av (antivirus status), encryption (disk encryption), firewall, processes, services, network (ARP neighbors), packages (installed software), devtools (agent 3.47.0+: editor extensions, nvm/uv/npm/pipx/cargo tools in home folders, SSH authorized_keys fingerprints, startup items and scheduled jobs; secrets in commands are masked).")]
    async fn system_report(&self, Parameters(a): Parameters<ReportArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, &a.kind, "", false).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Run a device action: reboot, shutdown, sleep, logoff, firewall_on, firewall_off, usb_lock, usb_unlock (USB storage lock is Windows-only). reboot, shutdown, logoff, firewall_off and usb_unlock need a human's approval in the IT-AI dashboard by default.")]
    async fn device_action(&self, Parameters(a): Parameters<ActionArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, &a.action, "", a.dry_run).await?;
        let fmt = |v: &Value| format!("{}: {}", a.action, fmt_output(v));
        self.finish(r, &fmt).await
    }

    #[tool(description = "Show a popup message to the logged-in user on the device.")]
    async fn message_user(&self, Parameters(a): Parameters<MessageArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, "message", &a.text, a.dry_run).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Install a software package on the device (winget on Windows, brew on macOS, apt on Linux).")]
    async fn install_package(&self, Parameters(a): Parameters<PackageArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, "install", &a.package, a.dry_run).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Uninstall a software package from the device (winget/brew/apt). Needs a human's approval in the IT-AI dashboard by default.")]
    async fn uninstall_package(&self, Parameters(a): Parameters<PackageArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, "uninstall", &a.package, a.dry_run).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Check for available OS/app updates on the device (winget upgrade / softwareupdate -l / apt upgradable). Use device_action 'update_all' to apply them.")]
    async fn check_updates(&self, Parameters(a): Parameters<DeviceArg>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, "updates", "", false).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Run a security compliance check on the device (disk encryption, firewall, antivirus, OS updates) and return a score/grade with per-check pass/fail.")]
    async fn compliance_posture(&self, Parameters(a): Parameters<DeviceArg>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, "posture", "", false).await?;
        let fmt = |v: &Value| {
            let mut s = format!("Compliance: {} ({}/100)\n", v["grade"].as_str().unwrap_or("?"), v["score"].as_i64().unwrap_or(0));
            if let Some(cs) = v["checks"].as_array() {
                for c in cs {
                    s.push_str(&format!("  [{}] {}\n", if c["pass"].as_bool().unwrap_or(false) { "PASS" } else { "FAIL" }, c["check"].as_str().unwrap_or("")));
                }
            }
            s
        };
        self.finish(r, &fmt).await
    }

    async fn fleet(&self, extra: &str) -> Result<CallToolResult, ErrorData> {
        let r = self.hub(self.client().get(self.m("fleet", extra))).await?;
        self.finish(r, &reply::fmt_fleet).await
    }

    #[tool(description = "Run a shell command on EVERY device you own, in parallel, and return each device's output. The hub caps the run (refusing a fleet bigger than its limit) and runs canary devices first: if a canary fails, the rest are skipped and listed. Needs a human's approval unless every program in the command is on the hub's read-only allowlist.")]
    async fn fleet_run(&self, Parameters(a): Parameters<FleetRunArgs>) -> Result<CallToolResult, ErrorData> {
        self.fleet(&format!("kind=exec&cmd={}{}{}", urlencode(&a.command), fleet_limits(a.max, a.canary), dry(a.dry_run))).await
    }

    #[tool(description = "Run a system report (hardware, av, encryption, firewall, processes, services, network, packages) on EVERY device you own, in parallel.")]
    async fn fleet_report(&self, Parameters(a): Parameters<FleetReportArgs>) -> Result<CallToolResult, ErrorData> {
        self.fleet(&format!("kind={}", urlencode(&a.kind))).await
    }

    #[tool(description = "Search the TacticalRMM community-scripts library (amidaware) for a maintenance/diagnostic script. Returns matching scripts with their filename, shell, platforms and name — pass a filename to run_script or run_script_fleet to execute it.")]
    async fn search_scripts(&self, Parameters(a): Parameters<SearchScriptsArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.hub(self.client().get(self.m("scripts", &format!("q={}", urlencode(&a.query))))).await?;
        let fmt = |v: &Value| {
            let list = v["scripts"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .take(40)
                        .map(|s| {
                            let plats = s["platforms"].as_array().map(|p| p.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                            format!("- {} ({}) — {}", s["filename"].as_str().unwrap_or(""), plats, s["name"].as_str().unwrap_or(""))
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            format!("{} of {} scripts match:\n{}", v["count"].as_i64().unwrap_or(0), v["total"].as_i64().unwrap_or(0), list)
        };
        self.finish(r, &fmt).await
    }

    #[tool(description = "Run a community script (from search_scripts) on the named device. Pass the script filename. It is fetched from GitHub and run on the device; its output is returned. Subject to a ~65s execution cap. Needs a human's approval in the IT-AI dashboard by default.")]
    async fn run_script(&self, Parameters(a): Parameters<RunScriptArgs>) -> Result<CallToolResult, ErrorData> {
        let target = self.resolve(&a.device).await.map_err(err)?;
        let r = self.hub(self.client().get(self.m("script", &format!("target={}&file={}{}", urlencode(&target), urlencode(&a.script), dry(a.dry_run))))).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Run the security-compliance posture check (disk encryption, firewall, antivirus, OS updates) on EVERY device you own, in parallel. Returns each device's grade + per-check pass/fail. Checks map to CIS / NIST 800-53 / PCI-DSS / HIPAA / ISO 27001 / Essential Eight controls.")]
    async fn fleet_compliance(&self) -> Result<CallToolResult, ErrorData> {
        let r = self.hub(self.client().get(self.m("compliance-fleet", ""))).await?;
        let fmt = |v: &Value| {
            v["results"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|d| {
                            let checks = d["checks"]
                                .as_array()
                                .map(|cs| cs.iter().map(|c| format!("{} {}", if c["pass"].as_bool().unwrap_or(false) { "PASS" } else { "FAIL" }, c["check"].as_str().unwrap_or(""))).collect::<Vec<_>>().join(", "))
                                .unwrap_or_default();
                            format!("{} — {} ({}/100): {}", d["device"].as_str().unwrap_or("?"), d["grade"].as_str().unwrap_or("?"), d["score"].as_i64().unwrap_or(0), checks)
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_else(|| match v["error"].as_str() {
                    Some(e) => format!("[error] {e}"),
                    None => "no devices".to_string(),
                })
        };
        self.finish(r, &fmt).await
    }

    #[tool(description = "Look up known CVEs for a product/keyword via the NVD database. Returns CVE id, CVSS score/severity and summary, highest severity first. A lookup, not an automated scan.")]
    async fn cve_lookup(&self, Parameters(a): Parameters<CveArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.hub(self.client().get(self.m("cve", &format!("q={}", urlencode(&a.query))))).await?;
        let fmt = |v: &Value| {
            let list = v["cves"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .take(20)
                        .map(|c| format!("{} [{} {}] {} — {}", c["id"].as_str().unwrap_or(""), c["severity"].as_str().unwrap_or("?"), c["score"].as_f64().map(|s| s.to_string()).unwrap_or_default(), c["published"].as_str().unwrap_or(""), c["summary"].as_str().unwrap_or("")))
                        .collect::<Vec<_>>()
                        .join("\n\n")
                })
                .unwrap_or_default();
            format!("{} CVEs:\n{}", v["count"].as_i64().unwrap_or(0), list)
        };
        self.finish(r, &fmt).await
    }

    #[tool(description = "List command-plugins registered on the hub — custom named actions added via JSON manifests. Returns each plugin's id, platforms and name. Run one with run_plugin.")]
    async fn list_plugins(&self) -> Result<CallToolResult, ErrorData> {
        let r = self.hub(self.client().get(self.m("plugins", ""))).await?;
        let fmt = |v: &Value| {
            let list = v["plugins"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|p| {
                            let plats = p["platforms"].as_array().map(|x| x.iter().filter_map(|y| y.as_str()).collect::<Vec<_>>().join(",")).unwrap_or_default();
                            format!("- {} ({}) — {}", p["id"].as_str().unwrap_or(""), plats, p["name"].as_str().unwrap_or(""))
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            format!("{} plugins:\n{}", v["count"].as_i64().unwrap_or(0), list)
        };
        self.finish(r, &fmt).await
    }

    #[tool(description = "Run a hub command-plugin (from list_plugins) on the named device. Pass the plugin id and an optional arg.")]
    async fn run_plugin(&self, Parameters(a): Parameters<RunPluginArgs>) -> Result<CallToolResult, ErrorData> {
        let r = self.sys(&a.device, &a.plugin, &a.arg, a.dry_run).await?;
        self.finish(r, &fmt_output).await
    }

    #[tool(description = "Run a community script (from search_scripts) on EVERY device you own, in parallel. Pass the script filename. Capped and canary-first like fleet_run; needs a human's approval in the IT-AI dashboard by default.")]
    async fn run_script_fleet(&self, Parameters(a): Parameters<RunScriptFleetArgs>) -> Result<CallToolResult, ErrorData> {
        let extra = format!("file={}{}{}", urlencode(&a.script), fleet_limits(a.max, a.canary), dry(a.dry_run));
        let r = self.hub(self.client().get(self.m("script-fleet", &extra))).await?;
        self.finish(r, &reply::fmt_fleet).await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Srv {
    async fn call_tool(&self, mut request: CallToolRequestParams, context: RequestContext<RoleServer>) -> Result<CallToolResult, ErrorData> {
        let headers = moorai::take(&request.name, &mut request.arguments);
        let client = context.peer.peer_info().map(|i| i.client_info.name.clone());
        let mut retries = 0;
        loop {
            let tok = self.session.token(client.as_deref()).await;
            let srv = self.for_call(&tok, headers.clone());
            let r = self.tool_router.call(ToolCallContext::new(&srv, request.clone(), context.clone())).await;
            if tok.session && srv.seen.unauthorized() {
                // Retried only when nothing in the call got past the hub's auth.
                if self.session.rejected(&tok.token).await && srv.seen.first_unauthorized() && retries < 2 {
                    retries += 1;
                    continue;
                }
            } else if tok.session && srv.seen.through() {
                self.session.proven(&tok.token).await;
            }
            return r.map(|mut res| {
                if let Some(n) = newer::take() {
                    res.content.push(ContentBlock::text(n));
                }
                res
            });
        }
    }

    fn get_info(&self) -> ServerInfo {
        let mut info = ServerInfo::default();
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info.instructions = Some(
            "Control IT-AI devices by hub name: list_devices, screenshot, run_command, click/type_text/press_key, clipboard_read/clipboard_write (the desktop's clipboard; paste=true is better than type_text for long text), download_file, upload_file, push_file (any size: chunked, resumable, LAN-direct when possible; lan_check says whether a device is reachable LAN-direct and why not), net_check (is the device itself on the internet, and if not, where it stops), share_file/fetch_share (move a file to a device on another IT-AI instance, LAN-direct when they share a network), fetch_url (the device downloads a published https file itself, sha256-checked — preferred for release assets and CI artifacts), list_dir/file_info/file_hash (read folders, path details and sha256 without a shell or an approval — prefer them over run_command for that), camera_snapshot, update_agent, dissolve_agent, monitor/monitor_note (show a person at the device what you are doing, full screen on its display), job_start/job_logs/job_stop/job_list (background commands past run_command's ~65s limit). The hub tiers every action: read and change run, blocked is refused, and privileged waits for a human's approval in the IT-AI dashboard — a tool waits up to 60 s, then returns an approval id to check with approval_status; list_approvals shows what is waiting; withdraw_approval takes back one you no longer want, rather than leaving it for a human to deny. Never route around a pending or blocked action. Change tools take dry_run=true to see the hub's verdict without running anything.".to_string(),
        );
        info
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    it_ai_crypto::startup_gate();
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("it-ai-mcp {}", env!("CARGO_PKG_VERSION"));
        if it_ai_crypto::FIPS {
            println!("fips: true");
        }
        return Ok(());
    }
    let service = Srv::new().serve((tokio::io::stdin(), tokio::io::stdout())).await?;
    service.waiting().await?;
    Ok(())
}
