// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The Windows inbound rule for LAN-direct (agent 3.21.0). `--install` adds it,
//! uninstall removes it. Port-scoped, not program-scoped: the installed exe name
//! changes on every update. `profile=domain,private` keeps it off public Wi-Fi.
//! netsh refuses without elevation; that is one log line, and the hub route still
//! works. Linux and macOS get no firewall change.

pub const RULE: &str = "IT-AI LAN direct";

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn delete_args() -> Vec<String> {
    ["advfirewall", "firewall", "delete", "rule"]
        .iter()
        .map(|s| s.to_string())
        .chain([format!("name=\"{RULE}\"")])
        .collect()
}

#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub fn add_args(port: u16) -> Vec<String> {
    let mut a: Vec<String> = ["advfirewall", "firewall", "add", "rule"].iter().map(|s| s.to_string()).collect();
    a.push(format!("name=\"{RULE}\""));
    a.extend(["dir=in", "action=allow", "protocol=TCP"].iter().map(|s| s.to_string()));
    a.push(format!("localport={port}"));
    a.extend(["remoteip=localsubnet", "profile=domain,private"].iter().map(|s| s.to_string()));
    a
}

/// netsh with each argument passed verbatim (`name="IT-AI LAN direct"` must reach it
/// with its quotes, as netsh documents it), and no console window.
#[cfg(windows)]
fn netsh(args: &[String]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    let mut c = std::process::Command::new("netsh");
    for a in args {
        c.raw_arg(a);
    }
    c.creation_flags(0x0800_0000).output() // CREATE_NO_WINDOW
}

#[cfg(windows)]
pub fn allow_lan_direct(port: u16) {
    let _ = netsh(&delete_args());
    match netsh(&add_args(port)) {
        Ok(o) if o.status.success() => println!("firewall: rule \"{RULE}\" allows TCP {port} from the local subnet"),
        Ok(o) => {
            let why = String::from_utf8_lossy(&o.stdout);
            eprintln!(
                "firewall: could not add rule \"{RULE}\" (not elevated?): {} — LAN-direct may be blocked, the hub route still works",
                why.trim()
            );
        }
        Err(e) => eprintln!("firewall: could not run netsh: {e} — LAN-direct may be blocked, the hub route still works"),
    }
}

#[cfg(windows)]
pub fn remove_lan_direct() {
    let _ = netsh(&delete_args());
}

#[cfg(test)]
mod tests;
