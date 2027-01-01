// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! How far the sweep that is running has got, stopping it, and its result when it ran in the
//! background: an extended one takes minutes, longer than a request through the hub may.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde_json::{json, Value};

#[derive(Default)]
struct Now {
    id: u64,
    running: bool,
    phase: String,
    done: u64,
    of: u64,
    found: usize,
    /// Found in the steps before this one.
    before: usize,
    /// Of the last one that ran in the background, until the next begins.
    result: Option<Value>,
}

static NOW: Mutex<Now> = Mutex::new(Now { id: 0, running: false, phase: String::new(), done: 0, of: 0, found: 0, before: 0, result: None });
static STOP: AtomicBool = AtomicBool::new(false);

fn now() -> std::sync::MutexGuard<'static, Now> {
    NOW.lock().unwrap_or_else(|e| e.into_inner())
}

/// The one sweep that may run; it is over when this is dropped.
pub struct Running(pub u64);

impl Running {
    pub fn begin() -> Option<Running> {
        let mut n = now();
        if n.running {
            return None;
        }
        STOP.store(false, Ordering::Relaxed);
        *n = Now { id: n.id + 1, running: true, phase: "starting".into(), ..Default::default() };
        Some(Running(n.id))
    }

    pub fn finish(self, result: Value) {
        now().result = Some(result);
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        now().running = false;
    }
}

pub fn phase(what: &str, of: u64) {
    let mut n = now();
    (n.phase, n.done, n.of) = (what.into(), 0, of);
}

pub fn step(by: u64) {
    let mut n = now();
    n.done = (n.done + by).min(n.of);
}

pub fn found(in_all: usize) {
    let mut n = now();
    (n.found, n.before) = (in_all, in_all);
}

/// Found in this step so far, on top of what was before it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn found_here(here: usize) {
    let mut n = now();
    n.found = n.before + here;
}

pub fn stop() -> bool {
    STOP.store(true, Ordering::Relaxed);
    now().running
}

pub fn stopped() -> bool {
    STOP.load(Ordering::Relaxed)
}

pub fn status() -> Value {
    let n = now();
    json!({"ok": true, "id": n.id, "running": n.running, "phase": n.phase, "done": n.done, "of": n.of, "found": n.found, "result": if n.running { None } else { n.result.as_ref() }})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_at_a_time_followed_and_stopped() {
        let r = Running::begin().unwrap();
        assert!(Running::begin().is_none());
        found(3);
        phase("looking", 10);
        step(4);
        found_here(2);
        let s = status();
        assert_eq!((&s["running"], &s["done"], &s["of"], &s["found"], &s["result"]), (&json!(true), &json!(4), &json!(10), &json!(5), &Value::Null));
        assert!(!stopped() && stop() && stopped());
        let id = r.0;
        r.finish(json!({"ok": true}));
        assert_eq!((status()["running"].clone(), status()["result"]["ok"].clone()), (json!(false), json!(true)));
        // The next one starts afresh, and the stop was not for it.
        let r = Running::begin().unwrap();
        assert!(r.0 == id + 1 && !stopped() && status()["found"] == 0);
    }
}
