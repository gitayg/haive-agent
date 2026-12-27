// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! #50 Two-way chat. A small message log between the operator (through the hub) and
//! the person at the device. The operator pushes a line (`/chat/push`, governed);
//! the agent stores it and raises a desktop notification so the user sees it. The
//! user reads and replies from the loopback `/opchat` page (`/chat/reply`, local
//! only). Both sides poll `/chat/log?since=`. The log is in memory, capped — this is
//! a live conversation, not a record.

use std::sync::{Mutex, OnceLock};

const CAP: usize = 200;

#[derive(Clone, serde::Serialize)]
pub struct Msg {
    /// "operator" or "user".
    pub from: String,
    pub text: String,
    /// Unix seconds.
    pub ts: u64,
    /// Monotonic sequence, so a poller can ask for everything after what it has.
    pub seq: u64,
}

struct Log {
    msgs: Vec<Msg>,
    next_seq: u64,
}

fn log() -> &'static Mutex<Log> {
    static L: OnceLock<Mutex<Log>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(Log { msgs: Vec::new(), next_seq: 1 }))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn add(from: &str, text: &str) -> Msg {
    let mut l = log().lock().unwrap();
    let seq = l.next_seq;
    l.next_seq += 1;
    let m = Msg { from: from.to_string(), text: text.to_string(), ts: now(), seq };
    l.msgs.push(m.clone());
    let over = l.msgs.len().saturating_sub(CAP);
    if over > 0 {
        l.msgs.drain(0..over);
    }
    m
}

/// The operator sent a line (from the hub). Stored and surfaced to the user.
pub fn push_operator(text: &str) -> Msg {
    let m = add("operator", text);
    notify_user(text);
    m
}

/// The person at the device replied (from the loopback page).
pub fn push_user(text: &str) -> Msg {
    add("user", text)
}

/// Messages with `seq` greater than `since`.
pub fn since(since: u64) -> Vec<Msg> {
    log().lock().unwrap().msgs.iter().filter(|m| m.seq > since).cloned().collect()
}

/// Best-effort desktop notification so the user notices an operator message. Never
/// blocks or fails the request; the text is passed as an argument, not through a shell.
fn notify_user(text: &str) {
    let text = text.to_string();
    std::thread::spawn(move || {
        let body = format!("IT-AI support: {text}");
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("notify-send").arg("IT-AI support").arg(&text).spawn();
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("osascript")
            .arg("-e")
            .arg(format!("display notification {} with title \"IT-AI support\"", applescript_quote(&text)))
            .spawn();
        #[cfg(windows)]
        let _ = std::process::Command::new("msg").arg("*").arg(&body).spawn();
        let _ = body;
    });
}

/// Quote a string as an AppleScript literal (wrap in quotes, escape `\` and `"`).
#[cfg(any(target_os = "macos", test))]
fn applescript_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_orders_and_filters_by_seq() {
        let a = push_user("hi");
        let b = push_user("there");
        assert!(b.seq > a.seq);
        let after_a = since(a.seq);
        assert_eq!(after_a.len(), 1);
        assert_eq!(after_a[0].text, "there");
        assert_eq!(since(0).len() >= 2, true);
    }

    #[test]
    fn operator_and_user_are_distinguished() {
        let m = push_operator("are you there?");
        assert_eq!(m.from, "operator");
        assert_eq!(push_user("yes").from, "user");
    }

    #[test]
    fn applescript_quote_escapes() {
        assert_eq!(applescript_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    }
}
