// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! #33 System log search. A read-only endpoint (`/logsearch?q=&n=`) that pulls a
//! bounded slice of the OS log and returns the lines matching `q`. The query is
//! NEVER interpolated into the command — we fetch recent log lines by fixed argv
//! (no shell) and match `q` as a case-insensitive substring in Rust, so there is no
//! command- or predicate-injection surface.

use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// How many recent log lines to pull before filtering.
const FETCH_LINES: usize = 3000;
/// Default / maximum matches returned.
const DEFAULT_N: usize = 200;
const MAX_N: usize = 1000;

/// The program and fixed arguments that dump recent OS log lines, per platform.
/// `q` is deliberately absent — matching happens in Rust.
pub fn plan(os: &str) -> (&'static str, Vec<&'static str>) {
    match os {
        "windows" => ("wevtutil", vec!["qe", "System", "/c:3000", "/rd:true", "/f:text"]),
        "macos" => ("log", vec!["show", "--last", "2h", "--style", "compact"]),
        _ => ("journalctl", vec!["--no-pager", "-n", "3000", "--output=short"]),
    }
}

/// Lines of `haystack` that contain `needle` (case-insensitive), newest-first for
/// journald/log-show style output is preserved as given, capped at `n`.
pub fn filter(haystack: &str, needle: &str, n: usize) -> Vec<String> {
    let needle = needle.to_lowercase();
    let mut out: Vec<String> = haystack
        .lines()
        .filter(|l| needle.is_empty() || l.to_lowercase().contains(&needle))
        .map(|l| l.trim_end().to_string())
        .collect();
    // Prefer the most recent lines when there are more than n.
    if out.len() > n {
        out = out.split_off(out.len() - n);
    }
    out
}

/// Run the platform log command and return its combined output, bounded by a timeout.
fn fetch() -> Result<String, String> {
    let (prog, args) = plan(std::env::consts::OS);
    let child = Command::new(prog)
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(Ok(o)) => {
            let mut s = String::from_utf8_lossy(&o.stdout).to_string();
            if s.trim().is_empty() {
                s.push_str(&String::from_utf8_lossy(&o.stderr));
            }
            Ok(s)
        }
        Ok(Err(e)) => Err(format!("{prog}: {e}")),
        Err(_) => Err(format!("{prog}: timed out")),
    }
}

/// Answer `/logsearch`: `q` is the substring to match, `n` the cap (default 200).
pub fn search(q: &str, n: Option<usize>) -> serde_json::Value {
    let n = n.unwrap_or(DEFAULT_N).clamp(1, MAX_N);
    let _ = FETCH_LINES;
    match fetch() {
        Ok(text) => {
            let hits = filter(&text, q, n);
            serde_json::json!({"ok": true, "query": q, "count": hits.len(), "lines": hits})
        }
        Err(e) => serde_json::json!({"ok": false, "error": e}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_is_shell_free_and_omits_the_query() {
        for os in ["windows", "macos", "linux"] {
            let (prog, args) = plan(os);
            assert!(!prog.is_empty());
            assert!(!args.iter().any(|a| a.contains("$") || a.contains(";") || a.contains("`")), "{os}: argv must be literal");
        }
    }

    #[test]
    fn filter_is_case_insensitive_and_capped() {
        let logs = "Jan 1 sshd accepted\nJan 2 kernel oops\nJan 3 SSHD failed\nJan 4 cron ran";
        let hits = filter(logs, "sshd", 10);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits.iter().all(|l| l.to_lowercase().contains("sshd")));
        // cap keeps the most recent
        let all = filter(logs, "", 2);
        assert_eq!(all, vec!["Jan 3 SSHD failed".to_string(), "Jan 4 cron ran".to_string()]);
    }

    #[test]
    fn empty_query_returns_recent_lines() {
        assert_eq!(filter("a\nb\nc", "", 10).len(), 3);
    }
}
