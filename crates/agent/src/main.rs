// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// IT-AI — LAN remote control & screen sharing with an AI/MCP interface.
mod agenthome;
mod analysis;
mod appbundle;
mod asset;
mod capture;
mod clipboard;
mod cursor;
mod config;
mod devcheck;
mod discovery;
mod e2edev;
mod gov;
mod elevate;
mod entryclean;
mod entrytoken;
mod h264;
mod http;
mod hubmove;
#[cfg(unix)]
mod instance;
mod input;
mod jobs;
mod kvm;
mod lanpass;
mod isolate;
mod netscan;
mod identify;
mod doing;
mod live;
mod machine;
mod fingerprint;
mod snmp;
mod logfile;
mod logsearch;
mod opchat;
mod sshcli;
mod persistence;
mod wakelock;
mod workspace;
mod fetchfile;
mod firewall;
mod freemem;
mod presence;
mod reap;
mod relay;
mod relay_batch;
mod relay_body;
mod relay_redirect;
mod relaycred;
mod restart;
mod runas;
mod selfheal;
mod updatecheck;
mod updatelock;
mod updatesig;
mod vpn;
mod xfer;
#[cfg(windows)]
mod tray;
#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
mod assist;
mod schedule;
mod screen;
mod screenguard;
mod securedesk;
mod shell;
mod socks;
mod sharespent;
mod webrtc;
mod tls;
#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "screen"), path = "wayland_headless.rs")]
mod wayland;
mod wingetflags;
mod winservice;
mod wol;
#[cfg(windows)]
mod winsession;
#[cfg(windows)]
mod winprobe;
#[cfg(windows)]
mod winbootstrap;
#[cfg(windows)]
mod winupdate;
mod enrollprompt;
mod monitor;
mod extrascreen;
mod appnotify;
mod netname;
mod pqhub;

use std::sync::{mpsc, Arc};
use std::time::Duration;

use clap::Parser;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const CLI_VERSION: &str = if it_ai_crypto::FIPS { concat!(env!("CARGO_PKG_VERSION"), "\nfips: true") } else { VERSION };

#[derive(Parser)]
#[command(name = "IT-AI", version = CLI_VERSION,
    about = "IT-AI agent — screen + control + shell over HTTPS on the LAN")]
struct Args {
    /// the id shown by the Mac hub
    mac_id: Option<String>,
    /// optional — if set, connecting prompts for it
    password: Option<String>,
    /// friendly device name shown in the hub (default: hostname)
    #[arg(long)]
    name: Option<String>,
    /// hub Mac ID for mDNS fallback when the target is a direct IP
    #[arg(long)]
    id: Option<String>,
    /// install autostart so it survives reboot (per-user: Run key / LaunchAgent)
    #[arg(long, conflicts_with = "ttl")]
    persist: bool,
    /// install as a boot service (Windows service / LaunchDaemon / systemd);
    /// more robust than --persist and restarts the agent if it dies. Run elevated.
    #[arg(long, conflicts_with = "ttl")]
    install: bool,
    /// run for MIN minutes, then auto-exit (dissolve)
    #[arg(long, value_name = "MIN")]
    ttl: Option<f64>,
    /// remove autostart and exit
    #[arg(long)]
    uninstall: bool,
    /// dial OUT to a (possibly cloud) hub relay URL (e.g. https://hub.example.com),
    /// so the hub can reach this device through NAT
    #[arg(long, value_name = "URL")]
    relay: Option<String>,
    /// token required by a token-protected relay (or set HIVE_RELAY_TOKEN)
    #[arg(long, value_name = "TOKEN")]
    relay_token: Option<String>,
    /// owner id this device belongs to (multi-user hub); or set HIVE_OWNER
    #[arg(long, value_name = "ID")]
    owner: Option<String>,
    /// re-launch detached and exit, so you can close this window
    #[arg(long)]
    background: bool,
    /// internal: the home folder `--install` takes this device's identity from. Windows only.
    #[arg(long, hide = true, value_name = "DIR")]
    install_from: Option<String>,
    /// internal: started by Windows as its service.
    #[arg(long, hide = true)]
    service_run: bool,
    /// internal: grab one screen frame to this file (JPEG) and exit. Used by the
    /// Windows session-0 service to capture from the active user's session.
    #[arg(long, hide = true, value_name = "FILE")]
    capture_once: Option<String>,
    /// internal: run as the Windows SYSTEM screen helper inside the console
    /// session (spawned by the session-0 service). Windows only.
    #[arg(long, hide = true, value_name = "SPEC")]
    screen_helper: Option<String>,
    /// internal: encode a few seconds of the screen to this Annex-B .h264 file
    /// with the OS encoder, print a summary and exit (field check of h264.rs).
    #[arg(long, hide = true, value_name = "FILE")]
    h264_selftest: Option<String>,
}

/// Where a detached agent's stdout/stderr land, so "it just vanished" is always
/// answerable. Lives beside the agent's certs in ~/.it-ai.
pub(crate) fn log_path() -> std::path::PathBuf {
    logfile::path_in(std::path::Path::new(&persistence::home()))
}

/// If `--background` was given, re-spawn ourselves detached (no console, stdio to
/// ~/.it-ai/agent.log) and return true so the caller exits — leaving the real agent
/// running after this window closes. HAIVE_DETACHED guards against re-spawning.
fn relaunch_detached() -> bool {
    if std::env::var("HAIVE_DETACHED").is_ok() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else { return false };
    let rest: Vec<String> = std::env::args().skip(1).collect();
    // The relay token rides in the child's environment, not its argv.
    let mut c = relaycred::child_command(&exe, rest);
    c.env("HAIVE_DETACHED", "1")
        .stdin(std::process::Stdio::null());
    // Detached output used to go to /dev/null, so an agent that died right after
    // printing "running in the background" left NO trace — a panic, a failed bind
    // and a rejected token all looked identical (the device just never appeared).
    // Point stdout+stderr at ~/.it-ai/agent.log so a silent death is self-diagnosing.
    logfile::redirect(&mut c, &log_path());
    let spawned;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB.
        // Breakaway is the fix for the child dying the instant the launching shell
        // exits: Windows OpenSSH sessions (and some terminals) run the shell inside a
        // kill-on-close job object, and a merely "detached" child is still a member of
        // that job — so it gets terminated with the shell. Breaking away escapes it.
        // If the job forbids breakaway, fall back to a plain detached spawn.
        const BASE: u32 = 0x0000_0008 | 0x0000_0200;
        c.creation_flags(BASE | 0x0100_0000);
        spawned = match c.spawn() {
            Ok(ch) => Some(ch),
            Err(_) => {
                c.creation_flags(BASE);
                c.spawn().ok()
            }
        };
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::process::CommandExt;
        // Unix analog of the Windows job-breakaway above. A plain spawn leaves the
        // child in the launching shell's session, so closing the window/SSH — which
        // the success message literally tells the user to do — sends SIGHUP to the
        // whole session and kills the "backgrounded" agent before it stays
        // registered. setsid() makes the child its own session leader, detached from
        // the controlling terminal, so SIGHUP never reaches it. pre_exec runs
        // post-fork/pre-exec in the child (not a group leader there), so setsid
        // always succeeds.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        spawned = c.spawn().ok();
    }
    if spawned.is_some() {
        println!("IT-AI is now running in the background — you can close this window.");
        println!("  log: {}", log_path().display());
        true
    } else {
        false
    }
}

/// A stable per-machine suffix (deterministic hash of hostname + user + OS), so a
/// restart keeps the SAME relay id — the hub reuses the device's entry (and its
/// retained analysis) instead of piling up a new ghost per launch. DefaultHasher
/// uses fixed keys, so this is stable across runs.
pub(crate) fn agent_direct_token(relay_token: &str, relay_id: &str) -> String {
    let mut h = it_ai_crypto::Sha256::new();
    h.update(relay_token.as_bytes());
    h.update(b":");
    h.update(relay_id.as_bytes());
    h.update(b":haive-direct");
    it_ai_crypto::hex(&h.finalize())
}

/// A stable, machine-UNIQUE identifier: the OS's own machine id where available
/// (unique per install, survives renames), falling back to hostname+os. Used so
/// the device id is tied to the box, not its name.
fn machine_id() -> String {
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(s) = std::fs::read_to_string(p) {
                let s = s.trim();
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(o) = std::process::Command::new("ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output() {
            let text = String::from_utf8_lossy(&o.stdout);
            if let Some(line) = text.lines().find(|l| l.contains("IOPlatformUUID")) {
                if let Some(uuid) = line.split('"').nth(3) {
                    if !uuid.is_empty() {
                        return uuid.to_string();
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;
        if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SOFTWARE\Microsoft\Cryptography") {
            if let Ok(g) = k.get_value::<String, _>("MachineGuid") {
                if !g.is_empty() {
                    return g;
                }
            }
        }
    }
    format!("{}:{}", hostname(), std::env::consts::OS)
}

/// A stable per-machine suffix — hash of the machine id, so a box gets ONE device
/// id regardless of which account/session/NAME runs the agent. Machine-unique
/// (avoids hostname collisions) and name-INDEPENDENT (renaming or re-enrolling
/// under a different --name no longer creates a second inventory row).
fn stable_suffix() -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    machine_id().hash(&mut h);
    format!("{:08x}", h.finish() as u32)
}

/// The device's relay id. Name-independent: `hc-<machinehash>`, so the same box is
/// always the same id (the friendly name is carried separately, for display only).
fn relay_id() -> String {
    format!("hc-{}", stable_suffix())
}

/// The args to persist for autostart: the current invocation minus the one-shot
/// persistence/detach flags, so the installed command re-runs in the same mode
/// (relay or LAN) without re-triggering install or backgrounding.
/// The relay token is never persisted into the entry: see `prepare_persist_cred`.
pub(crate) fn persist_args() -> Vec<String> {
    relaycred::strip_persist_args(std::env::args().skip(1))
}

/// Whether this process is the restart after a self-update (`relaycred::ENV_RESTART`),
/// read and cleared from the environment at startup so shells it spawns don't inherit it.
static SELF_RESTART: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Called before any autostart/service entry is written. The entry no longer
/// carries the relay token, so store `{hub, enroll}` in `relay.cred` for a reboot
/// before the first hello. `cli` = `--persist`/`--install` on this invocation:
/// with an enrollment token supplied, that re-enrolls, replacing a stored device
/// secret. A self-update restart (same argv + env as the original start) and
/// POST /persist never do. `home` is the home the ENTRY will run with: the
/// user's for an autostart, the service account's for a service.
pub(crate) fn prepare_persist_cred(home: &std::path::Path, cli: bool) {
    let Ok(args) = Args::try_parse_from(std::env::args()) else { return };
    let Some(hub) = args.relay else { return };
    let enroll = args.relay_token.or_else(|| std::env::var(relaycred::ENV_TOKEN).ok());
    let path = relaycred::path_in(home);
    let reenroll = cli && !SELF_RESTART.load(std::sync::atomic::Ordering::Relaxed);
    if let Err(e) = relaycred::save_enroll_for_persist(&path, &hub, enroll.as_deref(), reenroll) {
        eprintln!("warn: could not save the relay credential to {} ({e}) — the autostart entry will not be able to enroll", path.display());
    }
}

/// `lanpass::resolve` for this start. Also called before a `--background` relaunch, so a
/// password generated now is printed in the terminal that started the agent; the detached
/// agent then reads it back without printing it.
fn lan_password(args: &Args) -> String {
    let given = args.password.clone().or_else(|| std::env::var("SCREEN_PW").ok());
    lanpass::resolve(given, args.relay.is_some(), &lanpass::default_path(), &mut std::io::stdout())
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn hostname() -> String {
    let mut hc = std::process::Command::new("hostname");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        hc.creation_flags(0x0800_0000);
    }
    if let Ok(o) = hc.output() {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "device".to_string())
}

fn collect_sysinfo() -> serde_json::Value {
    use sysinfo::System;
    let mut sys = System::new_all();
    sys.refresh_memory();
    let os = System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string());
    let host = System::host_name().unwrap_or_default();
    let cpu = sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_default();
    let cores = sys.cpus().len();
    let mem_gb = ((sys.total_memory() as f64 / 1_073_741_824.0) * 10.0).round() / 10.0;
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default();
    let nets = sysinfo::Networks::new_with_refreshed_list();
    let mut interfaces: Vec<serde_json::Value> = Vec::new();
    for (name, data) in &nets {
        for ipn in data.ip_networks().iter().filter(|n| !netscan::beside::borrowing(n.addr)) {
            interfaces.push(serde_json::json!({"name": name, "addr": ipn.addr.to_string()}));
        }
    }
    let (cameras, cameras_present, microphones) = media_devices();
    let mut info = serde_json::json!({
        "os": os,
        "arch": std::env::consts::ARCH,
        "platform": std::env::consts::OS,
        "install_mode": persistence::current_mode(),
        "agent_version": VERSION,
        "hostname": host,
        "user": user,
        "cpu": cpu,
        "cores": cores,
        "mem_gb": mem_gb,
        "interfaces": interfaces,
        "cameras": cameras,
        "cameras_present": cameras_present,
        "microphones": microphones,
        "screen": screen::capabilities(),
    });
    if let Some(b) = machine::os_build() {
        info["os_build"] = serde_json::json!(b);
    }
    if let Some(m) = machine::report() {
        info["machine"] = m;
    }
    if it_ai_crypto::FIPS {
        info["fips"] = serde_json::json!(true);
    }
    info
}

/// Live, per-cycle metrics (re-sampled on every re-registration): CPU load % and
/// free RAM. Kept separate from the static sysinfo gathered once at startup.
pub(crate) fn live_metrics() -> serde_json::Value {
    use sysinfo::System;
    let mut sys = System::new();
    sys.refresh_cpu_all();
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_cpu_all();
    let cpus = sys.cpus();
    let cpu_pct = if cpus.is_empty() {
        0.0
    } else {
        (cpus.iter().map(|c| c.cpu_usage() as f64).sum::<f64>() / cpus.len() as f64 * 10.0).round() / 10.0
    };
    sys.refresh_memory();
    let free = freemem::free_bytes(sys.total_memory(), sys.available_memory(), freemem::memorystatus_level());
    let free_gb = (free as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;
    let mut m = serde_json::json!({ "cpu_pct": cpu_pct, "free_gb": free_gb });
    // Disk free/total of the system volume, for the hub's disk-full forecast (#31).
    // Prefer the OS mount ("/" or "C:\"), else the largest disk.
    let disks = sysinfo::Disks::new_with_refreshed_list();
    if let Some(d) = disks
        .list()
        .iter()
        .filter(|d| d.total_space() > 0)
        .max_by_key(|d| {
            let m = d.mount_point().to_string_lossy().to_string();
            (m == "/" || m.eq_ignore_ascii_case("C:\\"), d.total_space())
        })
    {
        let gb = |b: u64| (b as f64 / 1_073_741_824.0 * 10.0).round() / 10.0;
        if let Some(obj) = m.as_object_mut() {
            obj.insert("disk_free_gb".into(), serde_json::json!(gb(d.available_space())));
            obj.insert("disk_total_gb".into(), serde_json::json!(gb(d.total_space())));
        }
    }
    // Monitor mode, and what can take a watched screen away (a pending reboot, update pop-ups).
    if let (Some(obj), Some(u)) = (m.as_object_mut(), monitor::upkeep_json().as_object()) {
        for (k, v) in u {
            obj.insert(k.clone(), v.clone());
        }
    }
    if let (Some(obj), Some(k)) = (m.as_object_mut(), kvm::report()) {
        obj.insert("kvm".into(), k);
    }
    // Merge in who's-at-the-machine (logged_in / session_user / idle_secs / active).
    if let (Some(obj), Some(p)) = (m.as_object_mut(), presence::snapshot().as_object()) {
        for (k, v) in p {
            obj.insert(k.clone(), v.clone());
        }
    }
    m
}

/// Cameras + microphones, enumerated NATIVELY — no shelling out to PowerShell,
/// system_profiler, or arecord. Returns `(capturable, present, microphones)`:
///
/// * `capturable` — cameras the capture backend (nokhwa: MediaFoundation on
///   Windows, AVFoundation on macOS, v4l2 on Linux) can actually OPEN. This is
///   the index-stable list the snapshot/live path indexes into — do not reorder
///   or pad it.
/// * `present` — every physical camera the OS reports, annotated with live state.
///   A webcam that EXISTS but is turned off (closed privacy shutter / kill-switch
///   / disabled in Device Manager) is invisible to the capture backend, so
///   `capturable` is empty and the dashboard would otherwise say "no camera" on a
///   laptop that plainly has one. This list keeps it visible as "Camera — off (…)".
///   Windows-only; empty elsewhere (nokhwa already reflects presence there).
/// * microphones — cpal's default host (WASAPI / CoreAudio / ALSA).
fn media_devices() -> (Vec<String>, Vec<String>, Vec<String>) {
    let (capturable, present) = cameras();
    (capturable, present, mics())
}

/// `(capturable, present)` — see `media_devices`.
fn cameras() -> (Vec<String>, Vec<String>) {
    let mut capturable: Vec<String> = nokhwa::query(nokhwa::utils::ApiBackend::Auto)
        .map(|list| list.into_iter().map(|c| c.human_name()).collect())
        .unwrap_or_default();
    capturable.retain(|n| !n.trim().is_empty());
    capturable.dedup();
    let present = camera_presence(&capturable);
    (capturable, present)
}

/// Display-only list of ALL physical cameras with their live state, so an off
/// webcam still shows instead of collapsing to "no camera". Pure Windows probe
/// (Win32_PnPEntity via WMI); empty on other OSes where nokhwa already reflects
/// presence. Never indexed by the snapshot path — that uses `capturable`.
#[cfg(windows)]
fn camera_presence(capturable: &[String]) -> Vec<String> {
    // Normalise for fuzzy matching between nokhwa's friendly name and the PnP
    // device name (they differ in spacing/case): keep alphanumerics, lowercase.
    fn norm(s: &str) -> String {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect()
    }
    let cap_norm: Vec<String> = capturable.iter().map(|s| norm(s)).collect();
    let mut out: Vec<String> = Vec::new();
    for (name, code) in crate::winprobe::camera_devices() {
        let n = norm(&name);
        let matched = cap_norm.iter().any(|c| c == &n || c.contains(&n) || n.contains(c));
        if code == 0 && matched {
            out.push(name); // present, enabled, and capturable
        } else if code != 0 {
            out.push(format!("{name} — off ({})", crate::winprobe::cm_error_reason(code)));
        } else {
            // Enabled but the backend can't open it: another app holds it, or
            // "let desktop apps access your camera" is off.
            out.push(format!("{name} — unavailable (in use or camera access blocked)"));
        }
    }
    out.dedup();
    out
}

#[cfg(not(windows))]
fn camera_presence(_capturable: &[String]) -> Vec<String> {
    Vec::new()
}

/// Microphone names via cpal's default host (WASAPI on Windows, CoreAudio on
/// macOS). NOT compiled on Linux — cpal links libasound.so.2 there, a hard
/// load-time dependency that breaks minimal hosts; see the Linux variant below.
#[cfg(not(target_os = "linux"))]
fn mics() -> Vec<String> {
    use cpal::traits::{DeviceTrait, HostTrait};
    let mut names: Vec<String> = match cpal::default_host().input_devices() {
        Ok(it) => it.filter_map(|d| d.name().ok()).collect(),
        Err(_) => Vec::new(),
    };
    names.retain(|n| !n.trim().is_empty());
    names.dedup();
    names
}

/// Microphone names on Linux WITHOUT cpal, so the binary carries no
/// libasound.so.2 dependency and starts on WSL/containers/headless hosts. Reads
/// the kernel's ALSA proc interface (populated by the snd driver, independent of
/// the userspace libasound package): each `/proc/asound/pcm` line is
/// `NN-MM: <id> : <name> : playback P : capture C` — we keep the capture-capable
/// ones. No sound driver (typical WSL) → the file is absent → empty list, and the
/// agent runs fine with no microphones reported.
#[cfg(target_os = "linux")]
fn mics() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(pcm) = std::fs::read_to_string("/proc/asound/pcm") {
        for line in pcm.lines() {
            if !line.contains("capture") {
                continue;
            }
            let fields: Vec<&str> = line.split(':').map(|s| s.trim()).collect();
            if let Some(name) = fields.get(1).filter(|s| !s.is_empty()) {
                names.push((*name).to_string());
            }
        }
    }
    names.retain(|n| !n.trim().is_empty());
    names.dedup();
    names
}

fn main() {
    #[cfg(windows)]
    if std::env::args().nth(1).as_deref() == Some(winservice::RUN) {
        winservice::run();
    }
    agent_main()
}

pub(crate) fn agent_main() {
    it_ai_crypto::startup_gate();
    it_ai_crypto::tls::install_default();
    if std::env::var_os(relaycred::ENV_RESTART).is_some() {
        SELF_RESTART.store(true, std::sync::atomic::Ordering::Relaxed);
        std::env::remove_var(relaycred::ENV_RESTART);
    }
    // #43 `it-ai ssh …` — an interactive terminal to a device over the shell relay.
    // Intercepted before clap, which does not know this subcommand.
    if std::env::args().nth(1).as_deref() == Some("ssh") {
        std::process::exit(sshcli::run(&std::env::args().skip(2).collect::<Vec<_>>()));
    }
    // The icon for the person at the computer, and the app menu's entry for it.
    #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
    if let Some(code) = assist::main(std::env::args().nth(1).as_deref()) {
        std::process::exit(code);
    }
    if let Some(code) = extrascreen::helper(std::env::args().nth(1).as_deref()) {
        std::process::exit(code);
    }
    // Root's half of `elevate`; its arguments are the agent's own after the first two.
    let mut raw = std::env::args().skip(1);
    if raw.next().as_deref() == Some("--root-setup") {
        let home = raw.next().unwrap_or_default();
        std::process::exit(elevate::root_setup(&home, raw.collect()));
    }
    let mut args = Args::parse();
    #[cfg(windows)]
    if args.install && !args.uninstall {
        let port = env_or("SCREEN_PORT", "8765").parse().unwrap_or(8765);
        let token = args.relay_token.clone().or_else(|| std::env::var(relaycred::ENV_TOKEN).ok());
        std::process::exit(winservice::setup(persist_args(), args.install_from.clone(), args.relay.clone(), token, args.mac_id.is_some(), port));
    }
    // A device moved to another hub from its dashboard still has the first hub in its
    // autostart entry (`hubmove`).
    if !args.uninstall && args.capture_once.is_none() && args.screen_helper.is_none() && args.h264_selftest.is_none() {
        hubmove::apply(&mut args.relay, &mut args.relay_token, SELF_RESTART.load(std::sync::atomic::Ordering::Relaxed));
    }
    // A launchd-started agent logs into agent.log through launchd's own handle and
    // never goes through `log_file`, so trim it here too.
    logfile::cap(&log_path());
    // An app update (IT-AI.app) leaves the replaced bundle beside the new one.
    appbundle::cleanup_leftovers();

    // Nothing to enroll with (downloaded from the dashboard and double-clicked, or
    // `--relay` without a token): ask for it, and run again with it (enrollprompt.rs).
    let internal = args.uninstall || args.capture_once.is_some() || args.screen_helper.is_some() || args.h264_selftest.is_some();
    if !internal && std::env::var_os("HAIVE_DETACHED").is_none() && !SELF_RESTART.load(std::sync::atomic::Ordering::Relaxed) {
        let lan = args.mac_id.is_some() || std::env::var_os("SCREEN_HUB").is_some();
        let env_tok = std::env::var(relaycred::ENV_TOKEN).ok();
        let has_cred = args.relay.as_deref().is_some_and(|r| relaycred::resolve(r, None, None, relaycred::load(&relaycred::default_path()).as_ref()).is_some());
        if let Some(need) = enrollprompt::need(args.relay.as_deref(), lan, args.relay_token.as_deref(), env_tok.as_deref(), has_cred) {
            if let Some(code) = enrollprompt::run(need) {
                std::process::exit(code);
            }
        }
    }

    if args.background && !args.uninstall {
        lan_password(&args);
    }
    if args.background && relaunch_detached() {
        return;
    }

    if args.uninstall {
        persistence::uninstall();
        println!("IT-AI autostart removed.");
        return;
    }

    // One-shot capture mode: grab a single frame to a file and exit. The Windows
    // session-0 service invokes this inside the active user's session (which can
    // reach the desktop) and reads back the file.
    if let Some(out) = args.h264_selftest.clone() {
        match h264::selftest(&out) {
            Ok(summary) => {
                println!("{summary}");
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("h264 selftest failed: {e}");
                std::process::exit(1);
            }
        }
    }

    #[cfg(windows)]
    if let Some(spec) = args.screen_helper.clone() {
        winsession::run_screen_helper(&spec);
    }

    if let Some(file) = args.capture_once.clone() {
        let quality: u8 = env_or("SCREEN_QUALITY", "60").parse().unwrap_or(60);
        let max_width: u32 = env_or("SCREEN_MAXW", "1600").parse().unwrap_or(1600);
        let monitor: usize = env_or("SCREEN_MONITOR", "0").parse().unwrap_or(0);
        let g = capture::Grabber { index: monitor };
        match g.grab(quality, max_width) {
            Ok(bytes) => {
                let _ = std::fs::write(&file, bytes);
                std::process::exit(0);
            }
            // Exit 2 = "there is no display to capture", so the session-0 service
            // that spawned us can report that precisely instead of a bare
            // "helper exited 1". Any other failure stays exit 1.
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(if e == capture::NO_DISPLAY { 2 } else { 1 });
            }
        }
    }

    let mac_id = args.mac_id.clone().or_else(|| std::env::var("SCREEN_HUB").ok());
    if mac_id.is_none() && args.relay.is_none() {
        eprintln!("usage: IT-AI <mac-id> [password] [--name N] [--persist | --ttl MIN] [--relay HOST[:PORT]]");
        std::process::exit(2);
    }
    let mac_id_disp = mac_id.clone().unwrap_or_default();

    // Keep the host reachable: stop the OS idle-sleeping while the agent runs.
    // Applies on every real run (including a plain --background enroll), needs no
    // elevation, and clears when we exit. Persist-mode adds a powercfg/pmset scheme
    // change on top for lid-close/hibernate coverage.
    wakelock::hold();

    let password = lan_password(&args);
    let port: u16 = env_or("SCREEN_PORT", "8765").parse().unwrap_or(8765);
    webrtc::set_port(port);
    let quality: u8 = env_or("SCREEN_QUALITY", "60").parse().unwrap_or(60);
    let max_width: u32 = env_or("SCREEN_MAXW", "1600").parse().unwrap_or(1600);
    let monitor: usize = env_or("SCREEN_MONITOR", "0").parse().unwrap_or(0);
    let exec_enabled = env_or("SCREEN_EXEC", "1") != "0";
    let mut tls = env_or("SCREEN_TLS", "1") != "0";
    let share = env_or("SCREEN_SHARE", "");
    let name = args
        .name
        .clone()
        .or_else(|| std::env::var("SCREEN_NAME").ok())
        .unwrap_or_else(hostname);

    let grabber = capture::Grabber { index: monitor };
    let geo = grabber.geometry();

    if args.install {
        // Install the elevated logon task, start it now (so it's running without
        // waiting for the next logon), then EXIT — the task owns the long-running
        // agent from here. Staying to also run in the foreground blocked the shell
        // and left two instances fighting over the tunnel.
        persistence::install_service(&persist_args(), port);
        println!("IT-AI installed as an elevated service — starts at logon, self-restarting, and started now. You can close this window.");
        return;
    }
    // Installed again for one user, or an autostart left behind: the service is this computer's agent.
    #[cfg(windows)]
    if !winservice::running() && !SELF_RESTART.load(std::sync::atomic::Ordering::Relaxed) && winservice::scm::is_running() {
        println!("The IT-AI service already runs on this computer, so this start exits. To enroll it again use --install as administrator; to remove it, --uninstall.");
        return;
    }
    // From here this process is the long-running agent. Started without a
    // terminal and not into a file or a systemd service's journal (a desktop
    // autostart's Exec=, a nohup), its output would go nowhere anyone looks:
    // send it to agent.log.
    #[cfg(unix)]
    logfile::adopt_stdio(&log_path());
    let lifetime = if args.persist {
        persistence::install(&persist_args(), true);
        // launchd now runs the agent from the entry it just (re)loaded; staying would
        // make two of them.
        if cfg!(target_os = "macos") {
            println!("IT-AI installed with autostart at login; launchd runs it now. You can close this window.");
            return;
        }
        "persistent (autostart at login)".to_string()
    } else if let Some(mins) = args.ttl {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs_f64(mins * 60.0));
            persistence::uninstall();
            std::process::exit(0);
        });
        format!("{mins} min then auto-exit")
    } else {
        "one-time (until closed)".to_string()
    };

    // One long-running agent per user (`instance`), and none tied to the folder it
    // was started from: an install command run inside a temporary folder left an
    // agent whose working directory had been deleted.
    #[cfg(unix)]
    let _instance = instance::claim();
    #[cfg(unix)]
    let _ = std::env::set_current_dir("/");
    workspace::sweep_at_startup();

    let mut cert = if tls {
        let dir = format!("{}/.it-ai", persistence::home());
        let c = tls::ensure_cert(&dir, &discovery::local_ip(), &[hostname(), "it-ai.local".to_string()]);
        if c.is_none() {
            eprintln!("cert generation failed; falling back to plain HTTP");
            tls = false;
        }
        c
    } else {
        None
    };
    let mut cert_mldsa = None;
    let scheme: &'static str = if tls { "https" } else { "http" };

    let (tx, rx) = mpsc::channel::<input::Ev>();
    std::thread::spawn(move || input::run(rx, geo));

    let mut sysinfo = collect_sysinfo();
    if let Some(owner) = args.owner.clone().or_else(|| std::env::var("HIVE_OWNER").ok()).filter(|s| !s.is_empty()) {
        if let Some(o) = sysinfo.as_object_mut() {
            o.insert("owner".into(), serde_json::json!(owner));
        }
    }
    if let Some(mid) = mac_id.clone() {
        let (primary, fid, nm, si) = (mid.clone(), args.id.clone(), name.clone(), sysinfo.clone());
        let tok = args.relay_token.clone().or_else(|| std::env::var(relaycred::ENV_TOKEN).ok()).filter(|t| !t.is_empty());
        std::thread::spawn(move || discovery::register_loop(primary, fid, nm, port, scheme, si, tok));
        let asset = asset::agent_asset();
        let fid = args.id.clone();
        std::thread::spawn(move || discovery::auto_update_loop(mid, fid, asset));
    }
    let mut direct_token = String::new();
    // The hub monitor mode names (monitor.rs).
    if let Some(h) = args.relay.as_deref().or(mac_id.as_deref()) {
        monitor::set_hub(h);
    }
    // Monitor mode was on when this agent last ran (a reboot, an update): turn it on again.
    monitor::restore_later();
    extrascreen::start();
    // #22 — if isolation was left on, revert it (deadline passed) or re-arm the watchdog.
    isolate::arm_on_start();
    if let Some(relay_addr) = args.relay.clone() {
        let rid = relay_id();
        let (nm, mut si) = (name.clone(), sysinfo.clone());
        let cred_path = relaycred::default_path();
        let resolved = relaycred::resolve(
            &relay_addr,
            args.relay_token.as_deref(),
            std::env::var(relaycred::ENV_TOKEN).ok().as_deref(),
            relaycred::load(&cred_path).as_ref(),
        );
        // A token is mandatory: the agent will not enroll un-owned. The hub also
        // rejects a tokenless /relay/hello, but refuse up front so it fails loudly
        // here instead of silently never appearing on the hub.
        let Some(resolved) = resolved else {
            eprintln!(
                "error: relay mode requires an enrollment token.\n\
                 pass --relay-token htok_… (or set HIVE_RELAY_TOKEN). Mint one from the\n\
                 hub dashboard's \"Register a device\" panel — the device enrolls under your account."
            );
            std::process::exit(2);
        };
        if resolved.is_device {
            println!("   relay: using this device's own credential");
        }
        // ONE credential for every relay caller, so a device secret issued
        // mid-run reaches all of them at once.
        let cred = Arc::new(relaycred::RelayCred::new(&relay_addr, &rid, cred_path, resolved));
        // Every relay call from here on goes through the post-quantum channel when the hub has it.
        pqhub::start(&cred);
        // An entry an agent older than 3.7.0 wrote still has the enrollment token
        // on its command line; drop it now that this device has its own secret,
        // and tell the hub whether any entry still has it.
        let autostart_token = entryclean::run(&relay_addr, cred.file(), cred.is_device());
        if let Some(o) = si.as_object_mut() {
            o.insert("autostart_token".into(), serde_json::json!(autostart_token));
        }
        direct_token = cred.direct_token().to_string();
        // The hub cannot derive this token for a device enrolled with a personal
        // token or holding a device secret, so it learns it, and our port, from the
        // authenticated hello and hands them to this owner's controllers (/m/direct).
        if let Some(o) = si.as_object_mut() {
            o.insert("direct".into(), serde_json::json!({"token": direct_token, "port": port}));
        }
        // LAN-direct authorization: the hub's capability public key. Without it
        // every privileged request arriving on the LAN listener is refused (the
        // controller then uses the relay, where the hub applies the same checks
        // itself), so a fetch failure costs the shortcut, never correctness.
        // From hub 3.43.0 there is an ML-DSA-65 key as well (docs/PQ-SIGNATURES.md): holding
        // it, the agent accepts ML-DSA-65 tokens only and says so in its hello (`cap_algs`),
        // so the hub mints those for it. Without it, ed25519 as before, and nothing is said.
        let (ed, mldsa) = (config::fetch_cap_key(&cred), config::fetch_cap_key_mldsa(&cred));
        let algs = http::set_capability_keys(&rid, ed.as_deref(), mldsa.as_deref());
        if algs.is_empty() {
            eprintln!(
                "warn: could not fetch the hub capability key — LAN-direct requests will be refused; \
                 controllers fall back to the relay"
            );
        } else {
            println!("   lan-direct: capability keys loaded ({})", algs.join(", "));
        }
        if let (Some(v), Some(o)) = (http::hello_cap_algs(&algs), si.as_object_mut()) {
            o.insert("cap_algs".into(), v);
        }
        // E2E1 (e2edev.rs): this device's ML-DSA-65 identity, announced in every hello so the
        // hub can bind it to this relay id for controllers.
        match cred.file().parent().map(|d| e2edev::init(d, &rid)) {
            Some(Ok(fp)) => {
                println!("   e2e1: device key {fp}");
                // Strict governance (gov.rs) signs with the same key.
                if let Some(d) = cred.file().parent() {
                    gov::start(d, cred.clone());
                }
                if let (Some(k), Some(o)) = (e2edev::public_hex(), si.as_object_mut()) {
                    o.insert("e2e_key".into(), serde_json::json!(k));
                }
            }
            Some(Err(e)) => eprintln!("warn: e2e1: {e}; end-to-end sessions are refused"),
            None => {}
        }
        // LAN-direct: get a hub-signed leaf cert (SANs = our LAN IPs + a stable
        // name) so a same-LAN controller can validate a direct connection to us
        // against the hub CA. Falls back to the self-signed cert on failure.
        if tls {
            let mut sans: Vec<String> = sysinfo
                .get("interfaces")
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|i| i.get("addr").and_then(|s| s.as_str()))
                        .filter(|a| a.parse::<std::net::Ipv4Addr>().map(|ip| !ip.is_loopback() && !ip.is_link_local()).unwrap_or(false))
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            sans.push(format!("{rid}.it-ai.lan"));
            if let Some(c) = config::fetch_hub_cert(&cred, sans.clone()) {
                println!("   lan-direct: using hub-signed cert");
                cert = Some(c);
            }
            // Hub 3.43.0+: an ML-DSA-65 leaf too, for 3.24+ controllers (they ask for it with
            // ALPN `itai-pq/1`); older controllers keep getting the ECDSA chain above.
            cert_mldsa = config::fetch_hub_cert_mldsa(&cred, sans);
            if cert_mldsa.is_some() {
                println!("   lan-direct: holding an ML-DSA-65 cert for post-quantum controllers");
            }
        }
        println!("   relay: dialing {relay_addr} as {rid}");
        config::start_poll(Arc::clone(&cred));
        analysis::start(Arc::clone(&cred));
        let asset = asset::agent_asset();
        discovery::auto_update_relay(relay_addr.clone(), asset);
        // Give the loopback /ai/chat handler what it needs to reach the hub's
        // relay AI endpoint on the user's behalf (the tray chat talks to this).
        http::set_ai_relay(Arc::clone(&cred));
        // VPN exit: names itself to the hub's UDP relay by this id, and brings a
        // previously enabled exit back after a reboot.
        vpn::start(rid.clone());
        hubmove::start(Arc::clone(&cred), nm.clone(), si.clone(), ed);
        std::thread::spawn(move || relay::relay_loop(nm, si, cred));
    }

    let registering = if mac_id.is_some() { format!("registering to '{mac_id_disp}'") } else { "relay-only".to_string() };
    println!("IT-AI {VERSION} — serving '{name}' on {scheme}://…:{port}, {registering}");
    println!("   lifetime: {lifetime}");
    println!(
        "   tls: {} | password: {} | exec: {}",
        if tls { "on" } else { "off" },
        if password.is_empty() { "none" } else { "required" },
        if exec_enabled { "enabled" } else { "disabled" }
    );

    let cfg = Arc::new(http::Config {
        password,
        port,
        quality,
        max_width,
        exec_enabled,
        tls,
        share,
        grabber,
        cert,
        cert_mldsa,
        direct_token,
    });
    schedule::run_scheduler();
    // Tray icon + chat window. Waits for the loopback server (below) to bind; without a
    // desktop there is none. macOS and Linux run it as a process of its own (assist.rs), and
    // only an enrolled agent has the hub that answers it.
    #[cfg(windows)]
    tray::spawn();
    #[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
    if http::ai_ready() {
        assist::spawn();
    }
    http::serve(cfg, tx);
}
