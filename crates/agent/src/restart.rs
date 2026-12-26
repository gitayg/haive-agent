// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! `GET /restart`: would this agent come back? `POST /restart`: restart it (3.51.0).
//!
//! The agent starts its own replacement, so it comes back whatever started it. What can go wrong:
//! - its program is gone or does not start any more: checked first, and then it is not restarted;
//! - the new one ends later: only a service manager starts it again (`watched`);
//! - the computer restarts: that needs autostart (`after_boot`), and one that waits for a
//!   sign-in leaves the device offline until then.
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

/// What starts this agent again. `after_boot`: `boot`, `signin` or `never`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Again {
    after_boot: &'static str,
    watched: bool,
}

static LAST: Mutex<Option<Again>> = Mutex::new(None);

/// When this run started, in ms: how the hub sees that a restart happened.
fn started() -> u64 {
    static AT: OnceLock<u64> = OnceLock::new();
    *AT.get_or_init(|| SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0))
}

/// For the hello. Looked up once, and again whenever the hub asks (`get_ep`).
pub(crate) fn report() -> Value {
    let a = *LAST.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(look);
    as_json(a)
}

fn as_json(a: Again) -> Value {
    json!({"at": started(), "after_boot": a.after_boot, "watched": a.watched})
}

/// Look again: autostart was just changed, or the hub is about to rely on the answer.
pub(crate) fn refresh() -> Again {
    let a = look();
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(a);
    a
}

pub(crate) fn get_ep() -> (Value, u16) {
    let mut v = as_json(refresh());
    v["ok"] = json!(true);
    v["problem"] = json!(problem());
    (v, 200)
}

pub(crate) fn post_ep() -> (Value, u16) {
    if let Some(p) = problem() {
        return (json!({"ok": false, "error": format!("not restarted, because it would not come back: {p}")}), 409);
    }
    if crate::updatelock::try_begin().is_none() {
        return (json!({"ok": false, "error": "the agent is updating, which restarts it too"}), 409);
    }
    let v = as_json(refresh());
    std::thread::spawn(|| {
        // The answer goes out first.
        std::thread::sleep(Duration::from_millis(700));
        let Some(slot) = crate::updatelock::try_begin() else {
            return eprintln!("restart: an update has begun, which restarts the agent too");
        };
        println!("restart: asked for by the hub");
        if crate::http::restart_agent(slot) {
            std::process::exit(0);
        }
        eprintln!("restart: failed; this agent keeps running");
    });
    (json!({"ok": true, "start": v}), 200)
}

fn problem() -> Option<String> {
    match std::env::current_exe() {
        Ok(p) => cannot_start(&p),
        Err(e) => Some(format!("it cannot tell where its program is ({e})")),
    }
}

/// Why `exe` would not start now, by running it with `--version`.
fn cannot_start(exe: &Path) -> Option<String> {
    let name = exe.display();
    if !exe.is_file() {
        return Some(format!("its program file is gone ({name})"));
    }
    let mut c = Command::new(exe);
    c.arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no console window
    let mut child = match c.spawn() {
        Ok(c) => c,
        Err(e) => return Some(format!("its program does not start ({name}: {e})")),
    };
    let t = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return None,
            Ok(Some(s)) => return Some(format!("its program does not start ({name}: {s})")),
            Err(e) => return Some(format!("its program could not be checked ({name}: {e})")),
            Ok(None) if t.elapsed() > Duration::from_secs(15) => {
                let _ = child.kill();
                let _ = child.wait();
                return Some(format!("its program does not start ({name}: no answer in 15 s)"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(30)),
        }
    }
}

#[cfg(windows)]
fn look() -> Again {
    let by_mode = if crate::persistence::current_mode() == "autostart" { "signin" } else { "never" };
    if crate::winservice::running() {
        return Again { after_boot: if crate::winservice::scm::starts_with_windows() { "boot" } else { "never" }, watched: true };
    }
    Again { after_boot: by_mode, watched: false }
}

#[cfg(target_os = "macos")]
fn look() -> Again {
    let after_boot = match crate::persistence::current_mode() {
        "service" => "boot",
        "autostart" => "signin",
        _ => "never",
    };
    Again { after_boot, watched: crate::persistence::is_launchd_job() }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn look() -> Again {
    let say = |args: &[&str]| {
        let o = Command::new("systemctl").args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    // A shell of cron or ssh is in that service's group too: only its main process is the service.
    let unit = unit_in(&cgroup).filter(|u| say(&["show", "-p", "MainPID", "--value", u]) == Some(std::process::id().to_string()));
    let on = |u: &str| say(&["is-enabled", u]).is_some_and(|s| s.starts_with("enabled"));
    let watched = unit.as_deref().is_some_and(|u| say(&["show", "-p", "Restart", "--value", u]).is_some_and(|r| r != "no"));
    let ours = crate::persistence::unit_path().exists() && on("it-ai.service");
    let after_boot = if ours || unit.as_deref().is_some_and(on) {
        "boot"
    } else if crate::persistence::desktop_path().exists() {
        "signin"
    } else {
        "never"
    };
    Again { after_boot, watched }
}

/// The system service a `/proc/self/cgroup` is of.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
fn unit_in(cgroup: &str) -> Option<String> {
    cgroup.lines().find_map(|l| {
        let rest = l.splitn(3, ':').nth(2)?.strip_prefix("/system.slice/")?;
        rest.split('/').find(|p| p.ends_with(".service")).map(String::from)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_in_a_cgroup() {
        assert_eq!(unit_in("0::/system.slice/it-ai.service\n").as_deref(), Some("it-ai.service"));
        assert_eq!(unit_in("1:name=systemd:/system.slice/system-x.slice/x@1.service\n").as_deref(), Some("x@1.service"));
        assert_eq!(unit_in("0::/user.slice/user-1000.slice/user@1000.service/app.slice/a.scope\n"), None);
        assert_eq!(unit_in("0::/\n"), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_program_that_would_not_start_is_told() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("itai-restart-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let put = |n: &str, text: &str, mode: u32| {
            let p = d.join(n);
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            p
        };
        let good = put("good", "#!/bin/sh\n[ \"$1\" = --version ]\n", 0o755);
        // Another test's fork can hold the just-written file open for a moment (ETXTBSY).
        let t = Instant::now();
        while cannot_start(&good).is_some() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(cannot_start(&good), None);
        assert!(cannot_start(&put("bad", "#!/bin/sh\nexit 3\n", 0o755)).unwrap().contains("does not start"));
        assert!(cannot_start(&put("empty", "\0\0", 0o644)).unwrap().contains("does not start"));
        assert!(cannot_start(&d.join("none")).unwrap().contains("gone"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_hello_says_when_it_started() {
        let v = report();
        assert!(v["at"].as_u64().unwrap() > 1_700_000_000_000);
        assert!(["boot", "signin", "never"].contains(&v["after_boot"].as_str().unwrap()));
        assert_eq!(report()["at"], v["at"]);
    }
}
