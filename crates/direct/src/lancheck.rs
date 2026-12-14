// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Why a device's calls do (or do not) go LAN-direct, in words a person can act on.
//!
//! The probe (`Controller::probe`) used to throw every failure away and quietly take
//! the hub, so a slow transfer on a shared Wi-Fi gave no clue whether the LAN was even
//! tried. Each step now leaves a line here, and the first failure becomes the reason a
//! transfer reports (`Controller::relay_reason`) and `lan_check` shows.

use std::net::{IpAddr, UdpSocket};

/// What one probe found, address by address.
#[derive(Default, Clone)]
pub struct LanCheck {
    /// `https://ip:port` of the address that answered, when one did.
    pub direct: Option<String>,
    /// One line per step and per address tried.
    pub steps: Vec<String>,
    /// Short reason the route is the hub, when it is.
    pub reason: Option<String>,
    /// What to look at, from the kinds of failure seen.
    pub hint: Option<String>,
}

impl LanCheck {
    pub fn fail(&mut self, why: impl Into<String>) {
        let why = why.into();
        self.steps.push(format!("✗ {why}"));
        self.reason.get_or_insert(why);
    }

    /// The report `lan_check` gives.
    pub fn render(&self, target: &str) -> String {
        let mut s = match &self.direct {
            Some(b) => format!("{target}: LAN-direct works ({b}); file transfers and device calls go straight to it.\n"),
            None => format!("{target}: LAN-direct is not used; calls go through the hub. Reason: {}.\n", self.reason.as_deref().unwrap_or("unknown")),
        };
        for l in &self.steps {
            s.push_str("  ");
            s.push_str(l);
            s.push('\n');
        }
        if let Some(h) = &self.hint {
            s.push_str("Hint: ");
            s.push_str(h);
            s.push('\n');
        }
        s
    }
}

/// The kind of a failed attempt, for the hint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    NoRoute,
    Refused,
    Timeout,
    Tls,
    Http,
    Other,
}

/// A failed request in words, and its kind.
pub fn describe(e: &reqwest::Error) -> (Kind, String) {
    let mut chain = Vec::new();
    let mut io_kind = None;
    let mut src: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(x) = src {
        if let Some(io) = x.downcast_ref::<std::io::Error>() {
            io_kind.get_or_insert((io.kind(), io.raw_os_error()));
        }
        let m = x.to_string();
        if !chain.iter().any(|c: &String| c.contains(&m)) {
            chain.push(m);
        }
        src = x.source();
    }
    // The root cause (the last link) is the part a person can act on; reqwest's own
    // wrappers ("error sending request", "client error (Connect)") only repeat it.
    let detail = chain.into_iter().skip(1).last().unwrap_or_default();
    let lower = detail.to_lowercase();
    use std::io::ErrorKind as K;
    let kind = match io_kind {
        // EHOSTUNREACH / ENETUNREACH: 65/51 on macOS, 113/101 on Linux, 10065/10051 on Windows.
        Some((K::HostUnreachable | K::NetworkUnreachable, _)) => Kind::NoRoute,
        Some((_, Some(65 | 51 | 113 | 101 | 10065 | 10051))) => Kind::NoRoute,
        Some((K::ConnectionRefused, _)) => Kind::Refused,
        Some((K::TimedOut, _)) => Kind::Timeout,
        _ if e.is_timeout() || lower.contains("timed out") => Kind::Timeout,
        _ if lower.contains("certificate") || lower.contains("tls") || lower.contains("handshake") => Kind::Tls,
        _ if lower.contains("no route to host") || lower.contains("unreachable") => Kind::NoRoute,
        _ if lower.contains("refused") => Kind::Refused,
        _ => Kind::Other,
    };
    let what = match kind {
        Kind::NoRoute => "no route to host",
        Kind::Refused => "connection refused",
        Kind::Timeout => "no answer (timed out)",
        Kind::Tls => "TLS failed",
        _ => "request failed",
    };
    let d = detail.to_lowercase();
    let says_it = d.is_empty() || d == what || (kind == Kind::Timeout && d.contains("timed out")) || (kind == Kind::NoRoute && d.contains("no route")) || (kind == Kind::Refused && d.contains("refused"));
    let text = if says_it { what.to_string() } else { format!("{what} ({detail})") };
    (kind, text)
}

/// The local address this computer would send from to reach `ip`, by asking the OS for a
/// route (a UDP connect sends nothing). Shows a VPN or tunnel that captured the LAN.
pub fn local_addr_for(ip: &str, port: u16) -> Option<IpAddr> {
    let dst: IpAddr = ip.parse().ok()?;
    let any = if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let s = UdpSocket::bind(any).ok()?;
    s.connect((dst, port)).ok()?;
    Some(s.local_addr().ok()?.ip())
}

/// Whether two IPv4 addresses share a /24, the common home and office subnet.
pub fn same_24(a: &IpAddr, b: &str) -> bool {
    match (a, b.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(b))) => a.octets()[..3] == b.octets()[..3],
        _ => false,
    }
}

/// What to look at, from the failures seen.
pub fn hint(kinds: &[Kind], off_subnet: bool) -> Option<String> {
    let has = |k| kinds.contains(&k);
    if has(Kind::NoRoute) {
        return Some(
            "\"No route to host\" on a Mac is usually macOS Local Network privacy: in System Settings > Privacy & Security > Local Network, \
             allow the app that runs it-ai-mcp or itai (Claude, Terminal, iTerm…), then restart it. A VPN or zero-trust client that takes over \
             LAN traffic gives the same error; check whether it has a \"local network access\" or split-tunnel setting."
                .into(),
        );
    }
    if has(Kind::Timeout) {
        let mut h = String::from(
            "Packets get no answer: a firewall on the device may be dropping the agent's port, the Wi-Fi may isolate clients from each other \
             (guest networks often do), or a VPN or zero-trust client on this computer may be capturing LAN traffic.",
        );
        if off_subnet {
            h.push_str(" This computer reaches the device from an address on another subnet, which points at a VPN or tunnel.");
        }
        return Some(h);
    }
    if has(Kind::Refused) {
        return Some("The device answered but nothing listens on the agent's LAN port: check that the agent runs and that LAN direct is on.".into());
    }
    if has(Kind::Tls) {
        return Some(
            "Something answered but not with the agent's hub-signed certificate: another device may hold that address, or a TLS-inspecting \
             proxy or security client is in the path."
                .into(),
        );
    }
    if has(Kind::Http) {
        return Some("The agent answered but refused the request: its LAN-direct token may have rotated; it usually heals on the next check-in.".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_no_route_failure_points_at_the_macos_local_network_permission() {
        let h = hint(&[Kind::Timeout, Kind::NoRoute], false).unwrap();
        assert!(h.contains("Local Network"), "{h}");
    }

    #[test]
    fn a_timeout_from_another_subnet_mentions_a_vpn() {
        assert!(hint(&[Kind::Timeout], true).unwrap().contains("another subnet"));
        assert!(!hint(&[Kind::Timeout], false).unwrap().contains("another subnet"));
    }

    #[test]
    fn the_first_failure_is_the_reason() {
        let mut c = LanCheck::default();
        c.fail("first");
        c.fail("second");
        assert_eq!(c.reason.as_deref(), Some("first"));
        assert!(c.render("pc").contains("Reason: first."));
    }

    #[test]
    fn same_subnet_is_a_shared_slash_24() {
        let a: IpAddr = "192.168.255.10".parse().unwrap();
        assert!(same_24(&a, "192.168.255.103"));
        assert!(!same_24(&a, "10.0.0.1"));
    }
}
