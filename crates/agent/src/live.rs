// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The live screen end to end (`itai screen`, `POST /screen/live`; docs/SCREEN-PROTOCOL.md).
//
// A live screen is many small requests a second, and asking the hub for a capability for each would
// make it slow. So the hub grants a lease instead: one capability (`live_view` or `live_control`)
// opens or renews it for `LEASE`, and while it lasts the controller that holds it may ask for the
// screen and, with `live_control`, send the mouse, the keyboard and the clipboard. When the hub
// says no to a renewal, or nobody renews it, it is over within that time.
//
// A lease belongs to the controller's key and the hub token its E2E1 session was opened for, both
// from the capability the hub signed for that session, so it is no use to any other controller. It
// exists only end to end: LAN-direct and the relay have none.
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const LEASE: Duration = Duration::from_secs(60);
const MAX: usize = 32;

struct Lease {
    control: bool,
    until: Instant,
    /// Strict governance: the approval it was opened with.
    approval: String,
}

/// By who holds it and the id they gave it: one for each window they have open.
type Leases = HashMap<(String, String), Lease>;

fn leases() -> &'static Mutex<Leases> {
    static L: OnceLock<Mutex<Leases>> = OnceLock::new();
    L.get_or_init(Default::default)
}

thread_local! {
    /// Who the request this thread is running comes from, while it runs.
    static WHO: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub fn who(ctl_fp: &str, token: &str) -> String {
    format!("{ctl_fp} {token}")
}

/// Run a request of `who`, unsealed on this thread (e2edev.rs).
pub fn within<T>(who: &str, run: impl FnOnce() -> T) -> T {
    struct Over;
    impl Drop for Over {
        fn drop(&mut self) {
            WHO.with(|w| *w.borrow_mut() = None);
        }
    }
    WHO.with(|w| *w.borrow_mut() = Some(who.to_string()));
    let _over = Over;
    run()
}

fn covers(control: bool, method: &str, path: &str) -> bool {
    match (method, path) {
        ("GET", "/screen") => true,
        ("POST", "/input" | "/sas" | "/clipboard" | "/clipboard/file") | ("GET", "/clipboard") => control,
        _ => false,
    }
}

/// The approval of a lease under which `who` may do this now: empty when it needed none.
pub fn approval(who: &str, method: &str, path: &str) -> Option<String> {
    let now = Instant::now();
    let l = leases().lock().unwrap_or_else(|e| e.into_inner());
    // One that an approver allowed comes first.
    l.iter().filter(|((w, _), l)| w == who && l.until > now && covers(l.control, method, path)).map(|(_, l)| l.approval.clone()).max()
}

/// Whether the request this thread is running is under a lease, and so needs no capability.
pub fn allows(method: &str, path: &str) -> bool {
    WHO.with(|w| w.borrow().clone()).is_some_and(|w| approval(&w, method, path).is_some())
}

/// The approval of this very lease, when it is there to renew.
pub fn held(who: &str, id: &str, control: bool) -> Option<String> {
    let l = leases().lock().unwrap_or_else(|e| e.into_inner());
    l.get(&(who.to_string(), id.to_string())).filter(|l| l.until > Instant::now() && l.control == control).map(|l| l.approval.clone())
}

pub fn approved(who: &str, id: &str, approval: &str) {
    let mut l = leases().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(l) = l.get_mut(&(who.to_string(), id.to_string())) {
        l.approval = approval.to_string();
    }
}

/// What a `/screen/live` body asks for.
pub struct Ask {
    pub id: String,
    pub control: bool,
    pub end: bool,
}

pub fn ask(body: &[u8]) -> Option<Ask> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let id = v.get("id")?.as_str()?.to_string();
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return None;
    }
    let control = match v.get("mode")?.as_str()? {
        "control" => true,
        "view" => false,
        _ => return None,
    };
    Some(Ask { id, control, end: v.get("end").and_then(|x| x.as_bool()).unwrap_or(false) })
}

/// `POST /screen/live`, once its capability has been checked.
pub fn open(body: &[u8]) -> (u16, serde_json::Value) {
    let Some(who) = WHO.with(|w| w.borrow().clone()) else {
        return (403, serde_json::json!({"ok": false, "error": "the live screen is served only end to end"}));
    };
    let Some(a) = ask(body) else {
        return (400, serde_json::json!({"ok": false, "error": "it takes {\"id\": …, \"mode\": \"view\" or \"control\"}"}));
    };
    let now = Instant::now();
    let mut l = leases().lock().unwrap_or_else(|e| e.into_inner());
    l.retain(|_, l| l.until > now);
    let k = (who, a.id);
    if a.end {
        l.remove(&k);
        return (200, serde_json::json!({"ok": true, "ended": true}));
    }
    if l.len() >= MAX && !l.contains_key(&k) {
        return (429, serde_json::json!({"ok": false, "error": "too many live screens are open on this device"}));
    }
    // An approval is for what was approved: view does not become control with it.
    let approval = l.get(&k).filter(|x| x.control == a.control).map(|x| x.approval.clone()).unwrap_or_default();
    l.insert(k, Lease { control: a.control, until: now + LEASE, approval });
    (200, serde_json::json!({"ok": true, "secs": LEASE.as_secs(), "platform": std::env::consts::OS, "screen": crate::screen::capabilities()}))
}

#[cfg(test)]
pub fn expire(who: &str, id: &str) {
    if let Some(l) = leases().lock().unwrap().get_mut(&(who.to_string(), id.to_string())) {
        l.until = Instant::now() - Duration::from_millis(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lease_covers_what_it_is_for_and_its_holder_until_it_ends() {
        let (a, b) = (who("fp-live-a", "t1"), who("fp-live-a", "t2"));
        assert_eq!(open(br#"{"id":"x","mode":"view"}"#).0, 403, "only for a request that came end to end");
        assert_eq!(within(&a, || open(br#"{"id":"x","mode":"root"}"#).0), 400);
        assert_eq!(within(&a, || open(br#"{"id":"x/y","mode":"view"}"#).0), 400);
        assert_eq!(within(&a, || open(br#"{"id":"x","mode":"view"}"#).0), 200);
        assert!(within(&a, || allows("GET", "/screen")));
        for (m, p) in [("POST", "/input"), ("POST", "/sas"), ("GET", "/clipboard"), ("POST", "/exec"), ("GET", "/download"), ("POST", "/screen")] {
            assert!(!within(&a, || allows(m, p)), "{p} while only viewing");
        }
        assert!(!within(&b, || allows("GET", "/screen")), "another token on the same computer");
        assert!(!allows("GET", "/screen"), "no controller");
        assert_eq!(within(&a, || open(br#"{"id":"y","mode":"control"}"#).0), 200);
        for (m, p) in [("POST", "/input"), ("POST", "/sas"), ("GET", "/clipboard"), ("POST", "/clipboard/file")] {
            assert!(within(&a, || allows(m, p)), "{p}");
        }
        assert!(!within(&a, || allows("POST", "/exec") || allows("GET", "/download") || allows("POST", "/shell/open")));
        // Ending one window leaves the other.
        within(&a, || open(br#"{"id":"y","mode":"control","end":true}"#));
        assert!(within(&a, || allows("GET", "/screen") && !allows("POST", "/input")));
        expire(&a, "x");
        assert!(!within(&a, || allows("GET", "/screen")));
    }

    #[test]
    fn an_approval_stays_with_the_mode_it_was_given_for() {
        let a = who("fp-live-c", "");
        within(&a, || open(br#"{"id":"x","mode":"view"}"#));
        approved(&a, "x", "ap1");
        within(&a, || open(br#"{"id":"x","mode":"view"}"#));
        assert_eq!(held(&a, "x", false).as_deref(), Some("ap1"));
        assert_eq!(held(&a, "x", true), None);
        within(&a, || open(br#"{"id":"x","mode":"control"}"#));
        assert_eq!(approval(&a, "POST", "/input").as_deref(), Some(""));
    }
}
