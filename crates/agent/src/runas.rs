// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Commands as a regular user (3.52.0): `/exec` and `/jobs/start` with `"as_user": true`, which
//! the hub sets for a token that may not act as administrator. Never falls back to this agent's
//! own account when that is an administrator: it refuses.
//!
//! - an agent that is not root or an administrator runs it as itself;
//! - root on Linux: the person signed in at the screen, else the limited account `it-ai-user`,
//!   made when it is first needed. Only the account's own group is kept, so `docker` or `sudo`
//!   membership does not count, and set-user-id programs (sudo, su, pkexec) give nothing;
//! - root on macOS: the person signed in at the screen, else refused;
//! - Windows: the signed-in person's token without its administrator rights, else refused.
use std::fs::File;
use std::io::Read;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as os;
#[cfg(windows)]
mod win;
#[cfg(windows)]
use win as os;

pub(crate) use os::Proc;
#[cfg(all(windows, feature = "screen"))]
pub(crate) use win::{at_the_screen, own_sid, someone_in};

const MAX_OUTPUT: usize = 256 * 1024;

pub(crate) fn wanted(v: &Value) -> bool {
    // Anything but an explicit false asks for the limits.
    !matches!(v.get("as_user"), None | Some(Value::Null) | Some(Value::Bool(false)))
}

/// For the hello: the account such a command runs as now, or why there is none. Its presence
/// tells the hub that this agent has the feature.
pub(crate) fn report() -> Value {
    match os::who() {
        Ok(name) => json!({"as": name}),
        Err(e) => json!({"problem": e}),
    }
}

#[cfg(any(target_os = "macos", all(target_os = "linux", feature = "screen")))]
pub(crate) use unix::at_the_desktop;

/// Start `cmd` with its output in `out` and `err`. Returns it and the account it runs as.
pub(crate) fn spawn(cmd: &str, cwd: Option<&str>, out: File, err: File) -> Result<(Proc, String), String> {
    os::spawn(cmd, cwd, out, err)
}

/// What a command wrote so far, read as it comes and kept up to MAX_OUTPUT.
#[derive(Clone, Default)]
struct Output(Arc<Mutex<(Vec<u8>, bool)>>);

impl Output {
    /// The end for the command, whose output is then collected here until nobody has it open.
    fn open() -> std::io::Result<(File, Output, JoinHandle<()>)> {
        let (mut r, w) = std::io::pipe()?;
        let o = Output::default();
        let to = o.0.clone();
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 16384];
            while let Ok(n) = r.read(&mut b) {
                if n == 0 {
                    break;
                }
                let mut o = to.lock().unwrap_or_else(|e| e.into_inner());
                let room = MAX_OUTPUT.saturating_sub(o.0.len()).min(n);
                o.0.extend_from_slice(&b[..room]);
                o.1 |= room < n;
            }
        });
        #[cfg(unix)]
        let w = File::from(std::os::fd::OwnedFd::from(w));
        #[cfg(windows)]
        let w = File::from(std::os::windows::io::OwnedHandle::from(w));
        Ok((w, o, t))
    }

    fn text(&self) -> (String, bool) {
        let o = self.0.lock().unwrap_or_else(|e| e.into_inner());
        (String::from_utf8_lossy(&o.0).into_owned(), o.1)
    }
}

/// Wait for the rest of the output, but not for a background program that keeps it open.
fn settle(threads: [JoinHandle<()>; 2]) {
    let t = Instant::now();
    while threads.iter().any(|h| !h.is_finished()) && t.elapsed() < Duration::from_secs(1) {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `/exec` for a regular user, in its usual answer plus `ran_as`. The agent's own `it-ai:`
/// commands are not served here: some of them need, and use, administrator rights.
pub(crate) fn exec(cmd: &str, detach: bool, timeout: u64) -> (Value, u16) {
    let fail = |e: String, st: u16| (json!({"ok": false, "error": e}), st);
    if cmd.starts_with("it-ai:") {
        return fail("this command is not available to a regular user".into(), 403);
    }
    let ((cout, out, t1), (cerr, err, t2)) = match Output::open().and_then(|o| Ok((o, Output::open()?))) {
        Ok(o) => o,
        Err(e) => return fail(format!("could not keep the output: {e}"), 500),
    };
    let (mut p, who) = match spawn(cmd, None, cout, cerr) {
        Ok(p) => p,
        Err(e) => return fail(e, 409),
    };
    let pid = p.pid();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(p.wait());
    });
    if detach {
        return (json!({"ok": true, "detached": true, "pid": pid, "ran_as": who}), 200);
    }
    match rx.recv_timeout(Duration::from_secs(timeout)) {
        Ok(code) => {
            settle([t1, t2]);
            let ((o, a), (e, b)) = (out.text(), err.text());
            (json!({"ok": true, "code": code, "stdout": o, "stderr": e, "truncated": a || b, "ran_as": who}), 200)
        }
        Err(_) => {
            os::kill_tree(pid);
            (json!({"ok": false, "timed_out": true, "ran_as": who, "error": format!("command exceeded {timeout}s and was terminated (use detach for GUI apps / long tasks)")}), 200)
        }
    }
}

#[cfg(test)]
mod tests;
