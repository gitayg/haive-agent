// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// IT-AI — LAN remote control & screen sharing with an AI/MCP interface.
//
// itai — run commands and transfer files against a registered device by
// its hub name. The device is resolved through the hub, so no IP is needed.
//
// Transport is the shared LAN-direct hybrid (`it-ai-direct`): when the device
// answers on its LAN address it is driven directly, otherwise through the hub's
// relay. That is the same module and the same per-device route cache the MCP
// server uses — neither binary carries its own copy of the decision.
use std::process::exit;

mod approval;
mod gov;
mod jobs;
mod live;
mod setup;
mod shell;
mod socks;
mod viewer;

use approval::Step;
use clap::{Parser, Subcommand};
use it_ai_direct::reply::{self, Wait};
use it_ai_direct::{Controller, Op};
use reqwest::Client;

const VERSION: &str = if it_ai_crypto::FIPS { "2.9.0\nfips: true" } else { "2.9.0" };

#[derive(Parser)]
#[command(name = "itai", version = VERSION,
    about = "Drive a IT-AI device from the Mac (resolved by hub name).")]
struct Cli {
    /// hub URL (else the one `itai login` saved)
    #[arg(long, env = "HAIVE_HUB", default_value = "")]
    hub: String,
    /// token for the hub's /m API (matches the hub's MCP_TOKEN)
    #[arg(long, env = "HIVE_MCP_TOKEN", default_value = "")]
    mtok: String,
    /// owner id to act as (per-user hub scoping)
    #[arg(long, env = "HIVE_OWNER", default_value = "")]
    owner: String,
    /// agent password, if one was set
    #[arg(long, env = "SCREEN_PW")]
    password: Option<String>,
    /// agent cert.pem to verify TLS against (else unverified — LAN only)
    #[arg(long, env = "HAIVE_CAFILE")]
    cafile: Option<String>,
    /// seconds to wait for a human to approve a privileged action in the IT-AI
    /// dashboard (default 60; `itai approval` waits only when this is given)
    #[arg(long, global = true, value_name = "SECS")]
    wait: Option<u64>,
    /// ask the hub what exec / put / job start / job stop would do (tier, approval,
    /// devices) without running anything
    #[arg(long, global = true)]
    dry_run: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// save the hub's address and your token, and let the dashboard open live screens in itai
    Login {
        /// the hub's address, as https://hub.example.com
        hub: String,
    },
    /// forget what login saved
    Logout,
    /// open an itai:// link (the dashboard's "Open in itai" does this)
    #[command(hide = true)]
    Open { link: String },
    /// list registered devices
    List,
    /// run a command on a device
    Exec {
        device: String,
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// an interactive shell on a device, end to end (never through the hub relay);
    /// Ctrl-] ends it
    Shell { device: String },
    /// browse through a device: a SOCKS5 proxy on this computer whose connections come out of the
    /// device's network, end to end encrypted through the hub (nothing to install or open there)
    Socks {
        device: String,
        /// local port to listen on (127.0.0.1 only)
        #[arg(long, default_value_t = 1080)]
        port: u16,
        /// how long the device serves it, 5 to 720
        #[arg(long, default_value_t = 480)]
        minutes: u64,
        /// send everything through the hub, never straight to the device
        #[arg(long)]
        relay: bool,
    },
    /// see a device's screen and use its mouse, keyboard and clipboard, end to end: the hub cannot see
    /// it. Opens in the local browser
    Screen {
        device: String,
        /// only look: no mouse, keyboard or clipboard
        #[arg(long)]
        view_only: bool,
        #[command(flatten)]
        view: ViewArgs,
    },
    /// watch a device's camera, end to end (never through the hub relay), in a local page
    Camera {
        device: String,
        /// which camera
        #[arg(long, default_value_t = 0)]
        index: u32,
        #[command(flatten)]
        view: ViewArgs,
    },
    /// download a file from a device
    Get {
        device: String,
        remote: String,
        local: Option<String>,
    },
    /// upload a file to a device
    Put {
        device: String,
        local: String,
        remote_dir: Option<String>,
    },
    /// background jobs that outlive one exec: start, logs, stop, list
    Job {
        #[command(subcommand)]
        cmd: jobs::JobCmd,
    },
    /// check an approval request (the id a privileged action printed)
    Approval { id: String },
    /// monitor mode: show, full screen on the device's display, what AI agents do to it (on), or close it (off)
    Monitor {
        device: String,
        /// on or off
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
    /// share a device's file with another IT-AI instance: prints a bundle (itai-share:…) for its `itai fetch-share`
    Share {
        device: String,
        path: String,
        /// how long the bundle works, 5 to 10080 (default 60)
        #[arg(long)]
        minutes: Option<u64>,
        /// downloads it allows, 1 to 20 (default 3)
        #[arg(long)]
        uses: Option<u64>,
    },
    /// pull a file another IT-AI instance shared (its bundle) onto a device: LAN-direct when possible
    FetchShare {
        device: String,
        bundle: String,
        #[arg(long)]
        dir: Option<String>,
        #[arg(long)]
        name: Option<String>,
    },
    /// the files you shared to other instances
    Shares,
    /// end a share now
    Unshare { id: String },
    /// whether calls to a device go LAN-direct, and if not, why (each address, the error, a hint)
    Lan { device: String },
    /// whether a device itself is on the internet, and if not, where it stops (gateway, DNS, TCP, HTTPS, proxy, VPN)
    Net { device: String },
    /// take back your own pending approval request (you changed your mind), so nobody has to deny it
    Withdraw {
        id: String,
        /// why, in a few words (shown in the dashboard)
        #[arg(default_value = "")]
        reason: String,
    },
    /// strict governance: sealed approval requests (for approvers)
    Approvals {
        #[command(subcommand)]
        cmd: gov::ApprovalsCmd,
    },
    /// strict governance: a device's sealed, signed audit chain
    Audit {
        #[command(subcommand)]
        cmd: gov::AuditCmd,
    },
    /// strict governance: the hub-signed policy
    Policy {
        #[command(subcommand)]
        cmd: gov::PolicyCmd,
    },
}

#[derive(clap::Args)]
struct ViewArgs {
    /// snapshots per second to ask for (0.1–15): the camera, or a screen that has no live view
    #[arg(long, default_value_t = 4.0)]
    fps: f64,
    /// local port for the page (default: any free one)
    #[arg(long, default_value_t = 0)]
    port: u16,
    /// do not open a browser; print the page's address
    #[arg(long)]
    no_open: bool,
    /// take one frame, write it to FILE (JPEG) and exit
    #[arg(long, value_name = "FILE")]
    save: Option<String>,
}

impl ViewArgs {
    fn opts(&self) -> viewer::Opts {
        viewer::Opts { fps: self.fps, port: self.port, open: !self.no_open, save: self.save.clone() }
    }
}

/// How an action call treats the hub's tiers.
#[derive(Clone, Copy)]
pub struct Opts {
    pub wait: Wait,
    pub dry_run: bool,
}

type R = Result<(), Box<dyn std::error::Error>>;

/// The hub client: `X-IT-AI-Client: cli` on every request, so the hub attributes
/// a shared-token call to the CLI rather than an AI agent.
fn build_client(cafile: &Option<String>) -> Client {
    let mut b = Client::builder().default_headers(reply::client_headers("cli"));
    // Add an explicit hub CA as a trusted root (for self-signed LAN-direct agents).
    // The public hub endpoint verifies against the system roots with no cafile.
    if let Some(path) = cafile {
        match std::fs::read(path).ok().and_then(|p| reqwest::Certificate::from_pem(&p).ok()) {
            Some(cert) => b = b.add_root_certificate(cert),
            None => eprintln!("warning: could not read cafile {path}; using system roots"),
        }
    }
    // TLS verification is ON by default. Insecure mode is an explicit, logged opt-in
    // (self-signed LAN use only) — it used to be the silent default with no cafile.
    if std::env::var("HAIVE_INSECURE_TLS").ok().as_deref() == Some("1") {
        eprintln!("warning: TLS verification DISABLED (HAIVE_INSECURE_TLS=1) — LAN use only");
        b = b.danger_accept_invalid_certs(true);
    }
    b.build().expect("build http client")
}

async fn cmd_list(ctl: &Controller) -> R {
    for a in ctl.agents().await? {
        println!("{:24} {}", a.name, a.target());
    }
    Ok(())
}

/// Run `op` on the device (or only ask the hub about it) and settle the answer.
pub(crate) async fn device_step(ctl: &Controller, target: &str, op: Op, o: Opts) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let resp = if o.dry_run { ctl.dry_run(target, op).await } else { ctl.call_device(target, op).await }?;
    let r = reply::read(resp).await?;
    match approval::resolve(ctl, r, o.wait, &mut std::io::stderr()).await {
        Step::Run(v) => Ok(v),
        Step::Stop { text, code } => approval::stop(&text, code),
    }
}

/// Monitor mode through the hub's `/m/monitor` (as the MCP `monitor` tool): the agent mints a
/// fresh page key each time, so there is no URL to carry over an agent restart.
async fn cmd_monitor(ctl: &Controller, target: &str, on: bool, o: Opts) -> R {
    let q = format!("target={}&on={}{}", it_ai_direct::op::urlencode(target), on as u8, if o.dry_run { "&dry_run=1" } else { "" });
    let resp = ctl.client().get(ctl.hub_url("monitor", &q)).send().await?;
    let r = reply::read(resp).await?;
    match approval::resolve(ctl, r, o.wait, &mut std::io::stderr()).await {
        Step::Run(v) => match v["message"].as_str() {
            Some(m) if v["ok"] != false => {
                println!("{m}");
                Ok(())
            }
            Some(m) => Err(m.to_string().into()),
            None => Err(reply::result_text(&v).into()),
        },
        Step::Stop { text, code } => approval::stop(&text, code),
    }
}

async fn cmd_share(ctl: &Controller, device: &str, path: &str, minutes: Option<u64>, uses: Option<u64>, o: Opts) -> R {
    let t = ctl.resolve(device).await?;
    let mut q = format!("target={}&path={}", it_ai_direct::op::urlencode(&t), it_ai_direct::op::urlencode(path));
    for (k, v) in [("minutes", minutes), ("uses", uses)] {
        if let Some(v) = v {
            q.push_str(&format!("&{k}={v}"));
        }
    }
    let v = hub_step(ctl, ctl.client().post(ctl.hub_url("share", &q)), o).await?;
    println!("{}", it_ai_direct::share::created_text(&v));
    Ok(())
}

/// `itai shares` (no id) or `itai unshare <id>`.
async fn cmd_shares(ctl: &Controller, revoke: Option<&str>) -> R {
    let v: serde_json::Value = match revoke {
        None => ctl.client().get(ctl.hub_url("shares", "")).send().await?.json().await.unwrap_or_default(),
        Some(id) => ctl.client().post(ctl.hub_url("share/revoke", &format!("id={}", it_ai_direct::op::urlencode(id)))).send().await?.json().await.unwrap_or_default(),
    };
    if v["ok"] != true {
        return Err(v["error"].as_str().unwrap_or("the hub refused (it needs hub 3.62.0)").to_string().into());
    }
    match revoke {
        None => println!("{}", it_ai_direct::share::list_text(&v)),
        Some(id) => println!("share {id} revoked"),
    }
    Ok(())
}

async fn cmd_net(ctl: &Controller, device: &str) -> R {
    let t = ctl.resolve(device).await?;
    let resp = ctl.client().get(ctl.hub_url("net-check", &format!("target={}", it_ai_direct::op::urlencode(&t)))).send().await?;
    let status = resp.status().as_u16();
    let v: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({"ok": false, "error": format!("the hub answered HTTP {status} (net-check needs hub 3.63.0 and agent 3.41.0)")}));
    println!("{}", it_ai_direct::netcheck::net_text(device, &v));
    if v["online"] == true { Ok(()) } else { std::process::exit(1) }
}

/// Send a hub request, settle an approval, and hand back the JSON when it says ok.
async fn hub_step(ctl: &Controller, rb: reqwest::RequestBuilder, o: Opts) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let r = reply::read(rb.send().await?).await?;
    match approval::resolve(ctl, r, o.wait, &mut std::io::stderr()).await {
        Step::Run(v) if v["ok"] == true => Ok(v),
        Step::Run(v) => Err(v["error"].as_str().map(String::from).unwrap_or_else(|| reply::result_text(&v)).into()),
        Step::Stop { text, code } => approval::stop(&text, code),
    }
}

async fn cmd_fetch_share(ctl: &Controller, target: &str, bundle: &str, dir: &Option<String>, name: &Option<String>, o: Opts) -> R {
    let mut q = format!("target={}", it_ai_direct::op::urlencode(target));
    for (k, v) in [("dir", dir), ("name", name)] {
        if let Some(v) = v.as_deref().filter(|v| !v.is_empty()) {
            q.push_str(&format!("&{k}={}", it_ai_direct::op::urlencode(v)));
        }
    }
    let body = serde_json::json!({"share": bundle}).to_string();
    let v = hub_step(ctl, ctl.client().post(ctl.hub_url("fetch-share", &q)).header("Content-Type", "application/json").body(body), o).await?;
    let job = v["job"].as_str().unwrap_or("").to_string();
    let sq = format!("target={}&job={}", it_ai_direct::op::urlencode(target), it_ai_direct::op::urlencode(&job));
    eprintln!("pulling to {}…", v["dest"].as_str().unwrap_or("the device"));
    for _ in 0..(16 * 30) {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let st: serde_json::Value = match ctl.client().get(ctl.hub_url("file-status", &sq)).send().await {
            Ok(r) => r.json().await.unwrap_or_default(),
            Err(_) => continue,
        };
        if st["done"] == true {
            if st["success"] != true {
                return Err(format!("fetch failed: {}", st["error"].as_str().unwrap_or("unknown")).into());
            }
            let via = st["via"].as_str().filter(|x| !x.is_empty()).map(|x| format!(", via {x}")).unwrap_or_default();
            println!("fetched {} bytes to {} (sha256 verified){via}", st["bytes"].as_u64().unwrap_or(0), st["path"].as_str().unwrap_or("the device"));
            return Ok(());
        }
        if st["error"] == "unknown job" {
            return Err("the device forgot the job (its agent restarted?)".into());
        }
    }
    Err(format!("still pulling after 16 minutes (job {job})").into())
}

async fn cmd_exec(ctl: &Controller, target: &str, command: &[String], o: Opts) -> R {
    let op = Op::post_json("exec", serde_json::json!({"cmd": command.join(" ")}))
        .target_in_body()
        .timeout(std::time::Duration::from_secs(65));
    let out = device_step(ctl, target, op, o).await?;
    if let serde_json::Value::String(s) = &out {
        return Err(s.clone().into());
    }
    if !out["ok"].as_bool().unwrap_or(false) {
        return Err(out["error"].as_str().unwrap_or("failed").into());
    }
    print!("{}", out["stdout"].as_str().unwrap_or(""));
    eprint!("{}", out["stderr"].as_str().unwrap_or(""));
    exit(out["code"].as_i64().unwrap_or(0) as i32);
}

async fn cmd_get(ctl: &Controller, target: &str, remote: &str, local: &Option<String>) -> R {
    let resp = ctl.call_device(target, Op::get("download").query("path", remote)).await?;
    let bytes = match reply::bytes_or_reply(resp).await? {
        Ok(b) => b,
        Err(r) => match approval::step(ctl.settle(r, Wait::secs(0)).await, &mut std::io::stderr()) {
            Step::Run(v) => return Err(reply::result_text(&v).into()),
            Step::Stop { text, code } => approval::stop(&text, code),
        },
    };
    let local = local.clone().unwrap_or_else(|| {
        std::path::Path::new(remote)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "download".to_string())
    });
    std::fs::write(&local, &bytes)?;
    println!("saved → {local}");
    Ok(())
}

async fn cmd_put(ctl: &Controller, target: &str, local: &str, remote_dir: &Option<String>, o: Opts) -> R {
    let name = std::path::Path::new(local)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "upload.bin".to_string());
    // A dry run asks about the request; the file itself is not sent.
    let data = if o.dry_run { Vec::new() } else { std::fs::read(local)? };
    let mut op = Op::post_file("upload", name, data);
    if let Some(dir) = remote_dir {
        op = op.field("dir", dir.clone());
    }
    let out = device_step(ctl, target, op, o).await?;
    if out["ok"].as_bool().unwrap_or(false) {
        println!("{}", out["saved"].as_str().unwrap_or(""));
    } else {
        return Err(out["error"].as_str().unwrap_or("failed").into());
    }
    Ok(())
}

fn main() {
    // Windows gives a program's first thread 1 MB of stack, which this one's commands do not fit in.
    let t = std::thread::Builder::new().stack_size(8 << 20).spawn(|| tokio::runtime::Builder::new_current_thread().enable_all().build().expect("async runtime").block_on(command()));
    if t.expect("main thread").join().is_err() {
        std::process::exit(101);
    }
}

async fn command() {
    it_ai_crypto::startup_gate();
    it_ai_direct::install_crypto_provider();
    let cli = Cli::parse();
    let mut cli = cli;
    match &cli.cmd {
        Cmd::Login { hub } => setup::done(setup::login(hub, &cli.mtok, &cli.owner, build_client(&cli.cafile)).await),
        Cmd::Logout => setup::done(setup::logout()),
        _ => {}
    }
    setup::fill(&mut cli.hub, &mut cli.mtok, &mut cli.owner);
    let hub = it_ai_direct::hc1::hub_url(&cli.hub, "cli", cli.cafile.as_deref()).unwrap_or_else(|e| {
        eprintln!("itai: {e}");
        std::process::exit(1)
    });
    let ctl = Controller::new(hub, cli.mtok, cli.owner, build_client(&cli.cafile))
        .with_password(cli.password)
        .with_gov_wait(std::time::Duration::from_secs(cli.wait.unwrap_or(60)));
    let o = Opts { wait: Wait::secs(cli.wait.unwrap_or(60)), dry_run: cli.dry_run };
    let result = match &cli.cmd {
        Cmd::Login { .. } | Cmd::Logout => Ok(()),
        Cmd::Open { link } => setup::open(&ctl, link).await,
        Cmd::List => cmd_list(&ctl).await,
        Cmd::Approval { id } => match approval::check(&ctl, id, Wait::secs(cli.wait.unwrap_or(0)), &mut std::io::stderr()).await {
            Ok(Step::Stop { text, code }) => approval::stop(&text, code),
            Ok(Step::Run(_)) => Ok(()),
            Err(e) => Err(e.into()),
        },
        Cmd::Monitor { device, state } => match ctl.resolve(device).await {
            Ok(t) => cmd_monitor(&ctl, &t, state == "on", o).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Share { device, path, minutes, uses } => cmd_share(&ctl, device, path, *minutes, *uses, o).await,
        Cmd::FetchShare { device, bundle, dir, name } => match it_ai_direct::share::bundle_arg(bundle) {
            Ok(b) => match ctl.resolve(device).await {
                Ok(t) => cmd_fetch_share(&ctl, &t, &b, dir, name, o).await,
                Err(e) => Err(e.into()),
            },
            Err(e) => Err(e.into()),
        },
        Cmd::Shares => cmd_shares(&ctl, None).await,
        Cmd::Unshare { id } => cmd_shares(&ctl, Some(id)).await,
        Cmd::Lan { device } => match ctl.resolve(device).await {
            Ok(t) => {
                let c = ctl.lan_check(&t).await;
                print!("{}", c.render(device));
                if c.direct.is_some() { Ok(()) } else { std::process::exit(1) }
            }
            Err(e) => Err(e.into()),
        },
        Cmd::Net { device } => cmd_net(&ctl, device).await,
        Cmd::Withdraw { id, reason } => match ctl.withdraw_approval(id, reason).await {
            Ok(v) => {
                println!("{}", reply::withdrawn_text(v["id"].as_str().unwrap_or(id), v["approver"].as_str().unwrap_or("")));
                Ok(())
            }
            Err(e) => Err(e.into()),
        },
        Cmd::Approvals { cmd } => gov::approvals(&ctl, cmd).await,
        Cmd::Audit { cmd } => gov::audit_cmd(&ctl, cmd).await,
        Cmd::Policy { cmd } => gov::policy_cmd(&ctl, cmd).await,
        Cmd::Exec { device, command } => match ctl.resolve(device).await {
            Ok(t) => cmd_exec(&ctl, &t, command, o).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Shell { device } => match ctl.resolve(device).await {
            Ok(t) => shell::run(&ctl, &t, o).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Socks { device, port, minutes, relay } => match ctl.resolve(device).await {
            // Someone has to approve it, usually the person who just typed this.
            Ok(t) => socks::run(&ctl, &t, device, *port, *minutes, *relay, Opts { wait: Wait::secs(cli.wait.unwrap_or(300)), ..o }).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Screen { device, view_only, view } => match ctl.resolve(device).await {
            Ok(t) => live::screen(&ctl, &t, device, live::Opts { port: view.port, open: !view.no_open, view_only: *view_only, page_first: false }, view.opts()).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Camera { device, index, view } => match ctl.resolve(device).await {
            Ok(t) => viewer::run(&ctl, &t, viewer::Source::Camera(*index), view.opts()).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Get { device, remote, local } => match ctl.resolve(device).await {
            Ok(t) => cmd_get(&ctl, &t, remote, local).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Put { device, local, remote_dir } => match ctl.resolve(device).await {
            Ok(t) => cmd_put(&ctl, &t, local, remote_dir, o).await,
            Err(e) => Err(e.into()),
        },
        Cmd::Job { cmd } => match ctl.resolve(cmd.device()).await {
            Ok(t) => jobs::run(&ctl, &t, cmd, o).await,
            Err(e) => Err(e.into()),
        },
    };
    if let Err(e) = result {
        eprintln!("error: {}", jobs::redact_token(&e.to_string()));
        exit(1);
    }
}
