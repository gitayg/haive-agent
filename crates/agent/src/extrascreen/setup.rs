// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What the owner's "turn on" puts on this computer: the player, from its own package manager, and
//! the port in its firewall. Fixed commands: nothing in them comes from a request.
use super::desk::in_path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const PLAYER: &str = "mpv";

pub(super) fn player() -> Option<std::path::PathBuf> {
    in_path(PLAYER)
}

fn root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// The package manager's commands that install the player.
fn install(has: impl Fn(&str) -> bool) -> Option<Vec<Vec<&'static str>>> {
    if has("apt-get") {
        let get = |a: &[&'static str]| [&["apt-get", "-o", "DPkg::Lock::Timeout=300", "-q", "-y"], a].concat();
        return Some(vec![get(&["update"]), get(&["install", "--no-install-recommends", PLAYER])]);
    }
    for (pm, args) in [("dnf", &["-y", "install", PLAYER][..]), ("zypper", &["--non-interactive", "install", PLAYER]), ("pacman", &["-S", "--noconfirm", "--needed", PLAYER])] {
        if has(pm) {
            return Some(vec![[&[pm], args].concat()]);
        }
    }
    None
}

fn by_hand() -> String {
    match install(|p| in_path(p).is_some()).and_then(|v| v.last().map(|c| c[0])) {
        Some("apt-get") => format!("sudo apt install {PLAYER}"),
        Some("pacman") => format!("sudo pacman -S {PLAYER}"),
        Some(pm) => format!("sudo {pm} install {PLAYER}"),
        None => format!("install {PLAYER}"),
    }
}

/// What the set-up still lacks. `trouble`: why the last "turn on" did not manage it.
pub(super) fn missing(on: bool, installing: bool, trouble: &str) -> Option<String> {
    if player().is_some() {
        return (on && !trouble.is_empty()).then(|| trouble.to_string());
    }
    Some(match (on, installing) {
        (_, true) => "the video player (mpv) is being installed".into(),
        (true, false) if !trouble.is_empty() => format!("the video player (mpv) could not be installed: {trouble}"),
        _ => format!("the video player: {}", by_hand()),
    })
}

/// Before the port opens: nothing to do here.
pub(super) fn before_the_port() {}

/// Runs a command to its end; its last words when it fails.
fn run(argv: &[&str], limit: Duration) -> Result<String, String> {
    let log = std::env::temp_dir().join(format!("it-ai-xs-{}-{}", std::process::id(), it_ai_crypto::hex(&it_ai_crypto::random_bytes::<8>()?)));
    let f = std::fs::OpenOptions::new().write(true).create_new(true).open(&log).map_err(|e| e.to_string())?;
    let g = f.try_clone().map_err(|e| e.to_string())?;
    let r = (|| {
        let mut c = Command::new(argv[0]).args(&argv[1..]).env("DEBIAN_FRONTEND", "noninteractive").env("LC_ALL", "C").stdin(Stdio::null()).stdout(f).stderr(g).spawn().map_err(|e| format!("{}: {e}", argv[0]))?;
        let end = Instant::now() + limit;
        loop {
            match c.try_wait() {
                Ok(Some(s)) => return Ok(s.success()),
                Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
                _ => {
                    let _ = c.kill();
                    let _ = c.wait();
                    return Err(format!("{} took too long", argv[0]));
                }
            }
        }
    })();
    let text = std::fs::read(&log).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    if r? {
        return Ok(text);
    }
    let last = text.lines().rev().find(|l| l.starts_with("E: ")).or_else(|| text.lines().rev().find(|l| !l.trim().is_empty())).unwrap_or("it failed");
    Err(format!("{}: {}", argv[0], last.chars().take(200).collect::<String>()))
}

/// Installs the player when it is missing. Only a root agent can.
pub(super) fn ensure_player() -> Result<(), String> {
    if player().is_some() || !root() {
        return Ok(());
    }
    let cmds = install(|p| in_path(p).is_some()).ok_or("no known package manager on this computer")?;
    let mut last = Ok(());
    for c in &cmds {
        // A repository that can't be refreshed does not have to stop the install.
        last = run(c, Duration::from_secs(900)).map(|_| ());
    }
    match player() {
        Some(_) => Ok(()),
        None => last.and(Err("mpv was not installed".into())),
    }
}

/// Lets the port through a firewall that is on, or closes it again.
pub(super) fn firewall(port: u16, open: bool) -> Result<(), String> {
    if !root() {
        return Ok(());
    }
    let p = format!("{port}/tcp");
    let t = Duration::from_secs(30);
    if in_path("ufw").is_some() && run(&["ufw", "status"], t).is_ok_and(|s| s.contains("Status: active")) {
        let r = if open { run(&["ufw", "allow", &p, "comment", "IT-AI extra screen"], t) } else { run(&["ufw", "--force", "delete", "allow", &p], t) };
        r?;
    }
    if in_path("firewall-cmd").is_some() && run(&["firewall-cmd", "--state"], t).is_ok() {
        let a = format!("--{}-port={p}", if open { "add" } else { "remove" });
        run(&["firewall-cmd", &a], t)?;
        run(&["firewall-cmd", "--permanent", &a], t)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_players_package_by_each_package_manager() {
        let only = |n: &'static str| move |p: &str| p == n;
        assert_eq!(install(only("apt-get")).unwrap().last().unwrap()[5..], ["install", "--no-install-recommends", "mpv"]);
        assert_eq!(install(only("dnf")).unwrap()[0], ["dnf", "-y", "install", "mpv"]);
        assert_eq!(install(only("pacman")).unwrap()[0][0], "pacman");
        assert!(install(|_| false).is_none());
    }

    #[test]
    fn a_failed_command_says_why() {
        assert_eq!(run(&["sh", "-c", "echo a; echo 'E: no such package' >&2; exit 100"], Duration::from_secs(5)).unwrap_err(), "sh: E: no such package");
        assert!(run(&["sleep", "9"], Duration::from_millis(150)).unwrap_err().contains("too long"));
    }
}
