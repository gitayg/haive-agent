// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The assistant for the person at the computer, on macOS and Linux (3.61.0; tray.rs is the
//! Windows one): an icon in the menu bar or tray with "Ask AI…" and "Request Admin…".
//!
//! The icon has to live in the signed-in person's desktop session, and the agent may be a root
//! service, so it is a second process of this binary (`--assistant-helper`), as that person:
//! - the agent starts it, and again when it ends or somebody else signs in at the screen;
//! - it gets the pages' addresses, with this start's page key (`http::page_url`), on its stdin,
//!   never in its arguments, which other accounts can read;
//! - it ends when that pipe closes, so none outlives its agent;
//! - it has no rights of its own: the pages it opens are the agent's.
//!
//! A line `open chat` or `open admin` on the pipe opens that window.
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) mod icon;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use mac as os;

/// Runs the helper.
pub const HELPER: &str = "--assistant-helper";
/// Opens the chat of the helper that is already running (the app menu's entry on Linux).
pub const OPEN: &str = "--assistant";

pub(crate) const ASK: &str = "Ask AI\u{2026}";
pub(crate) const ADMIN: &str = "Request Admin\u{2026}";

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Pages {
    pub chat: String,
    pub admin: String,
}

/// `--assistant-helper` or `--assistant` as the first argument: run that, and its exit code.
pub fn main(first: Option<&str>) -> Option<i32> {
    match first {
        Some(HELPER) => {
            if unsafe { libc::geteuid() } == 0 {
                eprintln!("assistant: not started as root");
                return Some(2);
            }
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
            match serde_json::from_str::<Pages>(&line) {
                Ok(p) if local(&p.chat) && local(&p.admin) => Some(os::helper(p)),
                _ => {
                    eprintln!("assistant: started by the agent, not by hand");
                    Some(2)
                }
            }
        }
        Some(OPEN) => Some(os::open_running()),
        _ => None,
    }
}

fn local(url: &str) -> bool {
    url.starts_with("http://127.0.0.1:")
}

/// The helper's stdin after its first line: each `open …`, then the end of its agent.
pub(crate) fn follow(mut on: impl FnMut(&str)) {
    for l in std::io::stdin().lines() {
        match l {
            Ok(l) => {
                if let Some(what) = l.strip_prefix("open ") {
                    on(what.trim())
                }
            }
            Err(_) => return,
        }
    }
}

/// The person whose desktop the icon belongs on.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Person {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    /// The agent is root and has to change to them.
    pub change: bool,
}

struct Running {
    who: Person,
    child: Child,
    since: Instant,
}

impl Running {
    /// Its pipe closed, it ends by itself; a helper that hangs is killed.
    fn end(mut self) {
        drop(self.child.stdin.take());
        for _ in 0..30 {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(who: &Person, pages: &Pages) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut c: Command = os::command(&exe, who);
    let mut child = c.stdin(Stdio::piped()).stdout(Stdio::null()).spawn().map_err(|e| format!("{} as {}: {e}", exe.display(), who.name))?;
    let line = serde_json::to_string(pages).map_err(|e| e.to_string())?;
    if let Some(i) = child.stdin.as_mut() {
        writeln!(i, "{line}").and_then(|_| i.flush()).map_err(|e| e.to_string())?;
    }
    Ok(child)
}

/// How long to wait before the next start after one that ended `up` after it began.
fn pause(last: Duration, up: Duration) -> Duration {
    if up > Duration::from_secs(120) { LOOK } else { (last * 2).clamp(LOOK, Duration::from_secs(600)) }
}

const LOOK: Duration = Duration::from_secs(15);

/// Keep the icon in the session of whoever is signed in at the screen.
pub fn spawn() {
    std::thread::spawn(|| {
        while crate::http::loopback_port() == 0 {
            std::thread::sleep(Duration::from_millis(200));
        }
        let port = crate::http::loopback_port();
        let pages = Pages { chat: crate::http::page_url(port, "/chat"), admin: crate::http::page_url(port, "/request-admin") };
        let mut run: Option<Running> = None;
        let (mut wait, mut not_before) = (Duration::ZERO, Instant::now());
        let mut said = String::new();
        loop {
            let who = crate::runas::at_the_desktop();
            if let Some(mut r) = run.take() {
                match r.child.try_wait() {
                    Ok(None) if who.as_ref() == Some(&r.who) => run = Some(r),
                    Ok(None) => r.end(),
                    _ => {
                        wait = pause(wait, r.since.elapsed());
                        not_before = Instant::now() + wait;
                    }
                }
            }
            if let (None, Some(w)) = (&run, who) {
                if Instant::now() >= not_before {
                    match start(&w, &pages) {
                        Ok(child) => run = Some(Running { who: w, child, since: Instant::now() }),
                        Err(e) => {
                            // Once per reason: a program folder that person cannot read stays so.
                            if e != said {
                                eprintln!("assistant: could not start its icon: {e}");
                                said = e;
                            }
                            wait = pause(wait, Duration::ZERO);
                            not_before = Instant::now() + wait;
                        }
                    }
                }
            }
            std::thread::sleep(LOOK);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_helper_that_keeps_ending_is_started_ever_less_often() {
        let mut w = Duration::ZERO;
        let mut seen = vec![];
        for _ in 0..8 {
            w = pause(w, Duration::from_secs(1));
            seen.push(w.as_secs());
        }
        assert_eq!(seen, [15, 30, 60, 120, 240, 480, 600, 600]);
        assert_eq!(pause(w, Duration::from_secs(3600)), LOOK);
    }

    #[test]
    fn only_this_computers_pages_are_opened() {
        assert!(local("http://127.0.0.1:8766/chat#k=ab"));
        for u in ["http://127.0.0.1.example.com/", "https://127.0.0.1:1/", "file:///etc/passwd", ""] {
            assert!(!local(u), "{u}");
        }
    }

    #[test]
    fn other_arguments_are_the_agents_own() {
        assert_eq!(main(None), None);
        assert_eq!(main(Some("--relay")), None);
    }
}
