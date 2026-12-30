// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What this agent is asking a device on the network right now, in words, for the hub's Network
//! page (`GET /identify/status?ip=`, 3.62.0).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

static NOW: Mutex<BTreeMap<Ipv4Addr, String>> = Mutex::new(BTreeMap::new());
thread_local!(static ON: Cell<Option<Ipv4Addr>> = const { Cell::new(None) });

/// Until it is dropped, `step` on this thread speaks of `ip`.
pub struct Doing(Ipv4Addr);

impl Doing {
    pub fn with(ip: Ipv4Addr) -> Doing {
        ON.set(Some(ip));
        Doing(ip)
    }
}

impl Drop for Doing {
    fn drop(&mut self) {
        ON.set(None);
        NOW.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.0);
    }
}

pub fn step(what: &str) {
    if let Some(ip) = ON.get() {
        NOW.lock().unwrap_or_else(|e| e.into_inner()).insert(ip, what.to_string());
    }
}

pub fn at(ip: Ipv4Addr) -> Option<String> {
    NOW.lock().unwrap_or_else(|e| e.into_inner()).get(&ip).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_step_of_each_address_until_it_is_done() {
        let (a, b) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
        step("nobody's");
        let d = Doing::with(a);
        step("one");
        step("two");
        std::thread::spawn(move || {
            let _d = Doing::with(b);
            step("other");
            assert_eq!((at(a).as_deref(), at(b).as_deref()), (Some("two"), Some("other")));
        })
        .join()
        .unwrap();
        assert_eq!((at(a).as_deref(), at(b)), (Some("two"), None));
        drop(d);
        step("late");
        assert_eq!(at(a), None);
    }
}
