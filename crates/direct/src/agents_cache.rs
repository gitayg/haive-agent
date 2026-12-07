// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The device list `resolve` matches names against. Every tool call resolves a
//! device name, and the list is the whole fleet (~32 KB), so it is kept for
//! `TTL`. A name it does not match is never answered from it: `resolve` fetches
//! a fresh list first, so a device that just enrolled or was renamed is found.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::AgentInfo;

pub const TTL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct AgentsCache {
    slot: Mutex<Option<(Instant, Vec<AgentInfo>)>>,
}

impl AgentsCache {
    pub fn get(&self, now: Instant) -> Option<Vec<AgentInfo>> {
        let slot = self.slot.lock().unwrap();
        let (at, list) = slot.as_ref()?;
        (now.duration_since(*at) < TTL).then(|| list.clone())
    }

    pub fn put(&self, now: Instant, list: Vec<AgentInfo>) {
        *self.slot.lock().unwrap() = Some((now, list));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(name: &str) -> AgentInfo {
        AgentInfo { name: name.into(), ip: "hc-1".into(), port: 0, scheme: "relay".into(), e2e_key: None, e2e_binding: None, gov_strict: None }
    }

    #[test]
    fn a_list_is_served_until_the_ttl_and_not_after() {
        let c = AgentsCache::default();
        let t0 = Instant::now();
        assert!(c.get(t0).is_none());
        c.put(t0, vec![dev("mac")]);
        assert_eq!(c.get(t0 + TTL - Duration::from_millis(1)).map(|l| l[0].name.clone()), Some("mac".into()));
        assert!(c.get(t0 + TTL).is_none());
    }
}
