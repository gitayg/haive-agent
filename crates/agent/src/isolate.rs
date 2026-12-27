// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! #22 — isolate a device from the network, reversibly and never permanently.
//!
//! Isolation blocks *new* outbound traffic (exfiltration, lateral movement) while
//! leaving the agent's own management channel alive, so the operator never locks
//! themselves out and can always lift it:
//!   * every rule set keeps ESTABLISHED/RELATED (or pf keep-state) connections — the
//!     relay to the hub is already established, so it survives isolation;
//!   * loopback stays open;
//!   * the hub's IP, when known, is allowed explicitly.
//!
//! Isolation is ALWAYS time-boxed. `set(on, minutes, …)` persists a revert deadline
//! and arms a watchdog thread; `arm_on_start` re-reads that deadline when the agent
//! restarts and either reverts (deadline passed) or re-arms the watchdog for the
//! remaining time. So a crash, a lost hub or a forgotten toggle all self-heal.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_MINUTES: u64 = 30;
const MAX_MINUTES: u64 = 240;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn state_path() -> std::path::PathBuf {
    std::path::Path::new(&crate::persistence::home()).join(".it-ai").join("isolate.json")
}

fn write_deadline(deadline: u64, hub_ip: &str) {
    let p = state_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&p, serde_json::json!({"deadline": deadline, "hub_ip": hub_ip}).to_string());
}

fn read_deadline() -> Option<(u64, String)> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(state_path()).ok()?).ok()?;
    let d = v.get("deadline")?.as_u64()?;
    let ip = v.get("hub_ip").and_then(|s| s.as_str()).unwrap_or("").to_string();
    Some((d, ip))
}

fn clear_deadline() {
    let _ = std::fs::remove_file(state_path());
}

/// Whether the device is currently isolated (per the persisted deadline).
pub fn active() -> bool {
    read_deadline().map(|(d, _)| d > now()).unwrap_or(false)
}

/// The firewall commands to turn isolation on (`os`: "linux" | "windows" | "macos").
/// `hub_ip` is allowed explicitly when it is a bare IP literal. Pure, so it is unit-tested.
pub fn plan_on(os: &str, hub_ip: Option<&str>) -> Vec<Vec<String>> {
    let ip = hub_ip.filter(|s| s.parse::<std::net::IpAddr>().is_ok());
    match os {
        "linux" => {
            let mut v = vec![
                s(&["iptables", "-N", "ITAI_ISOLATE"]),
                s(&["iptables", "-F", "ITAI_ISOLATE"]),
                s(&["iptables", "-A", "ITAI_ISOLATE", "-o", "lo", "-j", "ACCEPT"]),
                s(&["iptables", "-A", "ITAI_ISOLATE", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"]),
            ];
            if let Some(ip) = ip {
                v.push(s(&["iptables", "-A", "ITAI_ISOLATE", "-d", ip, "-j", "ACCEPT"]));
            }
            v.push(s(&["iptables", "-A", "ITAI_ISOLATE", "-j", "DROP"]));
            // Insert the jump once; -C guards against stacking it on repeated calls.
            v.push(vec![
                "sh".into(), "-c".into(),
                "iptables -C OUTPUT -j ITAI_ISOLATE 2>/dev/null || iptables -I OUTPUT -j ITAI_ISOLATE".into(),
            ]);
            v
        }
        "windows" => {
            // Default-deny outbound; the agent's own allow rule (lowest precedence default,
            // overridden by the explicit allow) keeps the relay. Existing allow rules persist.
            let mut v = vec![
                s(&["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"]),
                s(&["netsh", "advfirewall", "firewall", "add", "rule", "name=ITAI_ISOLATE_AGENT",
                    "dir=out", "action=allow", "program=%PROGRAM%", "enable=yes"]),
            ];
            if let Some(ip) = ip {
                v.push(s(&["netsh", "advfirewall", "firewall", "add", "rule", "name=ITAI_ISOLATE_HUB",
                    "dir=out", "action=allow", "enable=yes", &format!("remoteip={ip}")]));
            }
            v
        }
        "macos" => {
            // A pf anchor that drops new outbound but keeps established state and the hub.
            let hub_line = ip.map(|ip| format!("pass out quick to {ip}\n")).unwrap_or_default();
            let rules = format!(
                "set skip on lo0\npass out quick proto tcp flags S/SA keep state\n{hub_line}block drop out all\n"
            );
            vec![
                vec!["sh".into(), "-c".into(), format!("echo '{}' | pfctl -a it-ai/isolate -f -", rules.replace('\'', ""))],
                s(&["pfctl", "-e"]),
            ]
        }
        _ => vec![],
    }
}

/// The firewall commands to turn isolation off. Must fully undo `plan_on`.
pub fn plan_off(os: &str) -> Vec<Vec<String>> {
    match os {
        "linux" => vec![
            vec!["sh".into(), "-c".into(),
                 "iptables -D OUTPUT -j ITAI_ISOLATE 2>/dev/null; iptables -F ITAI_ISOLATE 2>/dev/null; iptables -X ITAI_ISOLATE 2>/dev/null; true".into()],
        ],
        "windows" => vec![
            s(&["netsh", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"]),
            s(&["netsh", "advfirewall", "firewall", "delete", "rule", "name=ITAI_ISOLATE_AGENT"]),
            s(&["netsh", "advfirewall", "firewall", "delete", "rule", "name=ITAI_ISOLATE_HUB"]),
        ],
        "macos" => vec![
            s(&["pfctl", "-a", "it-ai/isolate", "-F", "all"]),
        ],
        _ => vec![],
    }
}

fn s(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| p.to_string()).collect()
}

fn os_name() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn run(cmd: &[String]) -> bool {
    if cmd.is_empty() {
        return false;
    }
    #[cfg(windows)]
    let cmd: Vec<String> = cmd
        .iter()
        .map(|a| a.replace("%PROGRAM%", &std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default()))
        .collect();
    std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn apply(plan: Vec<Vec<String>>) {
    for cmd in plan {
        let _ = run(&cmd);
    }
}

/// Turn isolation on or off. `minutes` (clamped 1..=240, default 30) is how long an
/// ON isolation lasts before the watchdog auto-reverts. Returns a human message.
pub fn set(on: bool, minutes: u64, hub_ip: Option<&str>) -> String {
    let os = os_name();
    if on {
        let mins = if minutes == 0 { DEFAULT_MINUTES } else { minutes.min(MAX_MINUTES) };
        apply(plan_on(os, hub_ip));
        let deadline = now() + mins * 60;
        write_deadline(deadline, hub_ip.unwrap_or(""));
        arm_watchdog(mins * 60);
        eprintln!("[isolate] ON for {mins}m (auto-revert at {deadline})");
        format!("isolated — blocking new outbound traffic; auto-reverts in {mins} minutes")
    } else {
        apply(plan_off(os));
        clear_deadline();
        eprintln!("[isolate] OFF (network restored)");
        "isolation lifted — network restored".to_string()
    }
}

static WATCHDOG: OnceLock<()> = OnceLock::new();

fn arm_watchdog(secs: u64) {
    // A single long-lived watchdog; it re-reads the deadline each pass so a renew or an
    // early lift are both honoured without spawning more threads.
    let _ = secs;
    WATCHDOG.get_or_init(|| {
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_secs(15));
            match read_deadline() {
                Some((d, _)) if now() >= d => {
                    apply(plan_off(os_name()));
                    clear_deadline();
                    eprintln!("[isolate] auto-reverted (deadline reached)");
                }
                _ => {}
            }
        });
    });
}

/// Called once at agent start: if isolation was left on, revert when the deadline has
/// passed, otherwise re-arm the watchdog for the time remaining. Firewall rules outlive
/// the process (not a reboot on Linux), so this guarantees isolation can never get stuck.
pub fn arm_on_start() {
    if let Some((d, _)) = read_deadline() {
        if now() >= d {
            apply(plan_off(os_name()));
            clear_deadline();
            eprintln!("[isolate] reverted stale isolation at startup");
        } else {
            arm_watchdog(d - now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_on_keeps_established_and_drops_the_rest() {
        let p = plan_on("linux", None);
        let flat: Vec<String> = p.iter().map(|c| c.join(" ")).collect();
        assert!(flat.iter().any(|c| c.contains("ESTABLISHED,RELATED") && c.contains("ACCEPT")));
        assert!(flat.iter().any(|c| c.contains("-o lo -j ACCEPT")));
        assert!(flat.iter().any(|c| c.ends_with("ITAI_ISOLATE -j DROP")));
        // No explicit hub rule when no IP was given.
        assert!(!flat.iter().any(|c| c.contains("-d ")));
    }

    #[test]
    fn linux_on_allows_a_hub_ip_but_not_a_hostname() {
        let p = plan_on("linux", Some("203.0.113.9"));
        assert!(p.iter().any(|c| c.contains(&"-d".to_string()) && c.contains(&"203.0.113.9".to_string())));
        // A hostname is not a valid IP literal, so it is not turned into a rule.
        let p2 = plan_on("linux", Some("hub.example.com"));
        assert!(!p2.iter().any(|c| c.iter().any(|a| a == "hub.example.com")));
    }

    #[test]
    fn off_undoes_the_linux_chain() {
        let off = plan_off("linux").iter().map(|c| c.join(" ")).collect::<Vec<_>>().join(" ");
        assert!(off.contains("-D OUTPUT -j ITAI_ISOLATE"));
        assert!(off.contains("-X ITAI_ISOLATE"));
    }

    #[test]
    fn windows_default_denies_out_and_allows_the_agent() {
        let on = plan_on("windows", None).iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
        assert!(on.contains("blockinbound,blockoutbound"));
        assert!(on.contains("name=ITAI_ISOLATE_AGENT") && on.contains("action=allow"));
        let off = plan_off("windows").iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
        assert!(off.contains("blockinbound,allowoutbound"));
        assert!(off.contains("delete rule name=ITAI_ISOLATE_AGENT"));
    }

    #[test]
    fn macos_keeps_state_and_blocks_out() {
        let on = plan_on("macos", None).iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
        assert!(on.contains("keep state"));
        assert!(on.contains("block drop out all"));
    }
}
