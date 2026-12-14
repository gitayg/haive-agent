// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Spent share capabilities, on disk (agent 3.40.0). A share capability (`/share`) lives as
//! long as its share, hours rather than the 60 seconds of a LAN-direct call, so the in-memory
//! replay cache is not enough: an agent restart would forget it and a captured capability could
//! be used again. Each spent nonce is kept with its expiry in `~/.it-ai/share-spent` until then.

use std::path::Path;
use std::sync::Mutex;

static LOCK: Mutex<()> = Mutex::new(());

/// The file's live entries, without the expired ones, and whether `nonce` is among them.
pub fn sweep(text: &str, nonce: &str, now: u64) -> (Vec<(String, u64)>, bool) {
    let live: Vec<(String, u64)> = text
        .lines()
        .filter_map(|l| {
            let (n, e) = l.split_once(' ')?;
            Some((n.to_string(), e.trim().parse().ok()?))
        })
        .filter(|(_, e)| *e + it_ai_cap::SKEW_SECS >= now)
        .collect();
    let seen = live.iter().any(|(n, _)| n == nonce);
    (live, seen)
}

/// Spend `nonce` (valid until `exp`): Err when it was spent before, or cannot be recorded
/// (then the share is refused: one use must stay one use).
pub fn claim(dir: &Path, nonce: &str, exp: u64, now: u64) -> Result<(), &'static str> {
    let _g = LOCK.lock().unwrap();
    let path = dir.join("share-spent");
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let (mut live, seen) = sweep(&text, nonce, now);
    if seen {
        return Err("this share link was already used");
    }
    if live.len() >= 10_000 {
        return Err("too many share links are in use on this device");
    }
    live.push((nonce.to_string(), exp));
    let out: String = live.iter().map(|(n, e)| format!("{n} {e}\n")).collect();
    let _ = std::fs::create_dir_all(dir);
    std::fs::write(&path, out).map_err(|_| "could not record the share link as used")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_capability_is_spent_once_even_across_a_restart() {
        let d = std::env::temp_dir().join(format!("itai-share-spent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        assert!(claim(&d, "a".repeat(32).as_str(), 2000, 1000).is_ok());
        // a new process reads the same file
        assert_eq!(claim(&d, "a".repeat(32).as_str(), 2000, 1500), Err("this share link was already used"));
        assert!(claim(&d, "b".repeat(32).as_str(), 2000, 1500).is_ok());
        // expired entries are dropped
        let (live, _) = sweep(&std::fs::read_to_string(d.join("share-spent")).unwrap(), "x", 5000);
        assert!(live.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }
}
