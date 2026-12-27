// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Admin-scoped active network discovery (agentless device inventory).
//!
//! The passive side already exists: each device reports its address table (`arp -a` /
//! `ip neigh`) and the hub keeps every neighbour it ever saw. That only finds devices the
//! agent already exchanged packets with. This module adds an ACTIVE sweep that proactively
//! finds the other devices on a subnet — including silent ones — so a fleet can inventory
//! the unmanaged devices (printers, cameras, IoT, phones) around each endpoint.
//!
//! Safety is the whole design. An active sweep is only ever run inside the subnets and
//! Wi-Fi networks an administrator has explicitly authorised, delivered per request from
//! the hub. With no allowed scope the sweep refuses to run (fail-closed), it never scans
//! outside the intersection of the local interfaces and the allowed CIDRs, it is bounded
//! in host count and concurrency, and it only makes short TCP connect probes (no raw
//! packets, nothing written to the target) so it is safe to point at ordinary networks.
//! It is deliberately conservative on OT: a plain connect probe, hard caps, no payloads.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

/// Never probe more than this many hosts in one sweep, whatever the scope says.
const MAX_HOSTS: usize = 1024;
/// Concurrent probe sockets.
const PARALLEL: usize = 64;
/// Per-port connect timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
/// Ports worth a knock to tell a host is up and hint what it is. No data is sent.
const PROBE_PORTS: &[u16] = &[22, 80, 443, 139, 445, 3389, 8080, 8443, 515, 631, 9100, 554, 62078];

/// An IPv4 CIDR block, e.g. 192.168.1.0/24.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: u32,
    prefix: u8,
}

impl Cidr {
    /// Parse "a.b.c.d/p" (p 0..=32). The host bits are masked off, so "192.168.1.5/24"
    /// and "192.168.1.0/24" are equal.
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, p) = s.trim().split_once('/')?;
        let prefix: u8 = p.trim().parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let addr: Ipv4Addr = ip.trim().parse().ok()?;
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        Some(Cidr { base: u32::from(addr) & mask, prefix })
    }

    fn mask(&self) -> u32 {
        if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) }
    }

    /// Whether an address falls inside this block.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == self.base
    }

    /// Number of addresses the block spans (including network/broadcast).
    fn span(&self) -> u64 {
        1u64 << (32 - self.prefix as u32)
    }

    /// Usable host addresses in the block (network and broadcast excluded for prefixes
    /// up to /30), truncated to `cap`. A /32 yields the single address; a /31 both.
    pub fn hosts(&self, cap: usize) -> Vec<Ipv4Addr> {
        let span = self.span();
        let (first, last) = if self.prefix >= 31 {
            (self.base as u64, self.base as u64 + span - 1)
        } else {
            (self.base as u64 + 1, self.base as u64 + span - 2)
        };
        let mut out = Vec::new();
        let mut a = first;
        while a <= last && out.len() < cap {
            out.push(Ipv4Addr::from(a as u32));
            a += 1;
        }
        out
    }
}

/// True if `ip` is inside any of the allowed blocks.
pub fn in_any(ip: Ipv4Addr, allowed: &[Cidr]) -> bool {
    allowed.iter().any(|c| c.contains(ip))
}

/// Whether the current Wi-Fi network satisfies an SSID allow-list. Fail-closed: when the
/// admin restricts to specific SSIDs but we are not on one of them (wired, or the SSID is
/// unknown), discovery is refused. An empty allow-list means "no Wi-Fi restriction".
pub fn ssid_allowed(current: Option<&str>, allowed_ssids: &[String]) -> bool {
    if allowed_ssids.is_empty() {
        return true;
    }
    match current {
        Some(s) => allowed_ssids.iter().any(|a| a == s),
        None => false,
    }
}

/// The hosts that are IN SCOPE to probe: those that are both on one of this device's own
/// subnets AND inside an allowed CIDR, de-duplicated and capped. This is the guard that
/// keeps a sweep inside admin-authorised space even if a local interface is wider.
pub fn scope_targets(local: &[Cidr], allowed: &[Cidr], cap: usize) -> Vec<Ipv4Addr> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for sub in local {
        for ip in sub.hosts(cap) {
            if out.len() >= cap {
                return out;
            }
            if in_any(ip, allowed) && seen.insert(u32::from(ip)) {
                out.push(ip);
            }
        }
    }
    out
}

/// A device found on the network.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Host {
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mac: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vendor: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<u16>,
}

/// The scope an admin authorised for this sweep, as delivered by the hub.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub allowed_cidrs: Vec<Cidr>,
    pub allowed_ssids: Vec<String>,
}

impl Scope {
    /// Build from the hub's JSON: {"allowed_cidrs":[...],"allowed_ssids":[...]}. Unparseable
    /// CIDRs are dropped (so a typo narrows scope, never widens it).
    pub fn from_json(v: &serde_json::Value) -> Scope {
        let cidrs = v.get("allowed_cidrs").and_then(|x| x.as_array()).map(|a| {
            a.iter().filter_map(|s| s.as_str()).filter_map(Cidr::parse).collect()
        }).unwrap_or_default();
        let ssids = v.get("allowed_ssids").and_then(|x| x.as_array()).map(|a| {
            a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()
        }).unwrap_or_default();
        Scope { allowed_cidrs: cidrs, allowed_ssids: ssids }
    }
}

/// Run an active discovery sweep within the admin's scope. Fail-closed: returns Err unless
/// a non-empty CIDR scope is given and (if the admin restricted SSIDs) we are on an allowed
/// Wi-Fi network. Never probes outside the local∩allowed intersection.
pub fn discover(scope: &Scope) -> Result<Vec<Host>, String> {
    if scope.allowed_cidrs.is_empty() {
        return Err("no allowed subnets in scope — discovery refused".into());
    }
    if !ssid_allowed(netname_ssid().as_deref(), &scope.allowed_ssids) {
        return Err("not on an admin-allowed Wi-Fi network — discovery refused".into());
    }
    let local = local_subnets();
    let targets = scope_targets(&local, &scope.allowed_cidrs, MAX_HOSTS);
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let up = probe(&targets);
    let arp = arp_table();
    let mut hosts = Vec::new();
    for ip in &targets {
        let key = ip.to_string();
        let ports = up.get(ip).cloned().unwrap_or_default();
        let mac = arp.get(&key).cloned().unwrap_or_default();
        // Keep a host if it answered a probe or is in the ARP table (it replied to ARP).
        if ports.is_empty() && mac.is_empty() {
            continue;
        }
        let vendor = oui_vendor(&mac).unwrap_or("").to_string();
        hosts.push(Host { ip: key, mac, vendor, open_ports: ports });
    }
    Ok(hosts)
}

/// Bounded parallel TCP-connect probe. Returns, per responding host, the ports that
/// accepted a connection. Sends no data.
fn probe(targets: &[Ipv4Addr]) -> BTreeMap<Ipv4Addr, Vec<u16>> {
    let out = Arc::new(Mutex::new(BTreeMap::<Ipv4Addr, Vec<u16>>::new()));
    let queue = Arc::new(Mutex::new(targets.to_vec()));
    let mut handles = Vec::new();
    let workers = PARALLEL.min(targets.len().max(1));
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let out = Arc::clone(&out);
        handles.push(std::thread::spawn(move || loop {
            let ip = { queue.lock().unwrap().pop() };
            let Some(ip) = ip else { return };
            let mut open = Vec::new();
            for &port in PROBE_PORTS {
                let addr = SocketAddr::new(IpAddr::V4(ip), port);
                if TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_ok() {
                    open.push(port);
                }
            }
            if !open.is_empty() {
                out.lock().unwrap().insert(ip, open);
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    Arc::try_unwrap(out).unwrap().into_inner().unwrap()
}

// ───────────────────────── platform/OS helpers ─────────────────────────

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let o = std::process::Command::new(cmd).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn netname_ssid() -> Option<String> {
    crate::netname::current_ssid()
}

/// This device's own IPv4 subnets (network/prefix), loopback and link-local excluded.
fn local_subnets() -> Vec<Cidr> {
    let mut out = parse_local_subnets(&run("ip", &["-o", "-4", "addr", "show"]).unwrap_or_default());
    if out.is_empty() {
        // Fallback: assume a /24 around our primary address (covers macOS/Windows for now).
        if let Ok(ip) = crate::discovery::local_ip().parse::<Ipv4Addr>() {
            if let Some(c) = Cidr::parse(&format!("{ip}/24")) {
                out.push(c);
            }
        }
    }
    out
}

/// Parse `ip -o -4 addr show` output into subnets. Each line has e.g.
/// "2: eth0    inet 192.168.1.23/24 brd 192.168.1.255 scope global eth0".
fn parse_local_subnets(text: &str) -> Vec<Cidr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        while let Some(tok) = it.next() {
            if tok == "inet" {
                if let Some(cidr) = it.next().and_then(Cidr::parse) {
                    let net = cidr.base;
                    // Skip loopback 127/8 and link-local 169.254/16.
                    let a = (net >> 24) as u8;
                    let b = (net >> 16) as u8;
                    if a != 127 && !(a == 169 && b == 254) && !out.contains(&cidr) {
                        out.push(cidr);
                    }
                }
                break;
            }
        }
    }
    out
}

/// IP -> MAC from the system ARP/neighbour table.
fn arp_table() -> BTreeMap<String, String> {
    let text = if cfg!(target_os = "linux") {
        run("ip", &["neigh"]).unwrap_or_default()
    } else {
        run("arp", &["-a"]).unwrap_or_default()
    };
    parse_arp(&text)
}

/// Parse `ip neigh` ("192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE") or
/// `arp -a` ("router (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ...") into IP -> MAC.
fn parse_arp(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let ip = line.split(|c| c == '(' || c == ')' || c == ' ')
            .find_map(|t| t.parse::<Ipv4Addr>().ok());
        let mac = line.split_whitespace().find(|t| is_mac(t)).map(normalize_mac);
        if let (Some(ip), Some(mac)) = (ip, mac) {
            map.insert(ip.to_string(), mac);
        }
    }
    map
}

fn is_mac(t: &str) -> bool {
    let parts: Vec<&str> = t.split(':').collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() <= 2 && !p.is_empty() && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn normalize_mac(t: &str) -> String {
    t.split(':').map(|p| format!("{:0>2}", p.to_lowercase())).collect::<Vec<_>>().join(":")
}

/// Best-effort manufacturer from a MAC's OUI (first 3 bytes). A small, common subset; an
/// unknown OUI simply yields no vendor. Not a substitute for a full OUI database.
fn oui_vendor(mac: &str) -> Option<&'static str> {
    let oui = mac.get(0..8)?.to_lowercase();
    Some(match oui.as_str() {
        "00:1a:11" | "f4:f5:e8" | "3c:5a:b4" | "da:a1:19" => "Google",
        "00:17:88" | "ec:b5:fa" => "Philips Hue",
        "b8:27:eb" | "dc:a6:32" | "e4:5f:01" | "28:cd:c1" => "Raspberry Pi",
        "00:05:cd" | "00:1d:c9" => "Denon/HEOS",
        "00:0c:29" | "00:50:56" | "00:1c:14" => "VMware",
        "08:00:27" => "VirtualBox",
        "00:11:32" | "24:5e:be" | "90:09:d0" => "Synology",
        "00:04:f2" | "64:9d:99" => "Polycom",
        "00:60:b0" | "9c:b6:54" | "b0:5c:da" | "00:1e:0b" => "HP",
        "d0:03:4b" | "f0:18:98" | "a4:83:e7" | "88:66:5a" | "3c:06:30" => "Apple",
        "fc:fb:fb" | "00:1b:63" => "Apple",
        "00:1d:d8" | "00:50:f2" | "7c:1e:52" => "Microsoft",
        "00:80:77" | "00:1b:a9" => "Brother",
        "00:00:48" | "00:26:ab" => "Seiko Epson",
        "00:40:8c" | "00:1b:c5" => "Axis (camera)",
        "00:12:fb" | "4c:11:bf" | "28:57:be" => "Hikvision (camera)",
        "bc:ad:28" | "c0:56:e3" => "Hangzhou/Dahua (camera)",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &str) -> Cidr {
        Cidr::parse(s).unwrap()
    }
    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_parse_masks_host_bits() {
        assert_eq!(c("192.168.1.5/24"), c("192.168.1.0/24"));
        assert!(Cidr::parse("192.168.1.0/33").is_none());
        assert!(Cidr::parse("not-an-ip/24").is_none());
        assert!(Cidr::parse("10.0.0.0").is_none());
    }

    #[test]
    fn cidr_contains_and_hosts() {
        let n = c("192.168.1.0/24");
        assert!(n.contains(ip("192.168.1.1")));
        assert!(n.contains(ip("192.168.1.254")));
        assert!(!n.contains(ip("192.168.2.1")));
        let h = n.hosts(1000);
        assert_eq!(h.len(), 254); // .1 .. .254, no network/broadcast
        assert_eq!(h[0], ip("192.168.1.1"));
        assert_eq!(h[253], ip("192.168.1.254"));
        // /32 is the single address; /31 both.
        assert_eq!(c("10.0.0.7/32").hosts(10), vec![ip("10.0.0.7")]);
        assert_eq!(c("10.0.0.6/31").hosts(10), vec![ip("10.0.0.6"), ip("10.0.0.7")]);
    }

    #[test]
    fn hosts_are_capped() {
        // /16 would be 65534 hosts; cap holds.
        assert_eq!(c("10.1.0.0/16").hosts(50).len(), 50);
    }

    #[test]
    fn scope_targets_only_in_local_and_allowed() {
        let local = vec![c("192.168.1.0/24"), c("10.0.0.0/24")];
        // Admin allows only part of the first subnet and none of the second.
        let allowed = vec![c("192.168.1.0/28")]; // contains .0 .. .15
        let t = scope_targets(&local, &allowed, 1000);
        assert!(t.iter().all(|i| c("192.168.1.0/28").contains(*i)));
        assert!(t.iter().all(|i| !i.to_string().starts_with("10.")));
        // Local /24 host addresses that fall inside the allowed /28: .1 .. .15.
        assert_eq!(t.len(), 15);
    }

    #[test]
    fn scope_targets_excludes_allowed_not_local() {
        // Admin allows a subnet this device is NOT on: nothing to scan.
        let local = vec![c("192.168.1.0/24")];
        let allowed = vec![c("172.16.5.0/24")];
        assert!(scope_targets(&local, &allowed, 1000).is_empty());
    }

    #[test]
    fn ssid_gate_is_fail_closed() {
        // No restriction -> allowed on wired or wireless.
        assert!(ssid_allowed(None, &[]));
        assert!(ssid_allowed(Some("Cafe"), &[]));
        // Restricted: must be on an allowed SSID; wired/unknown is refused.
        let allow = vec!["Corp".to_string(), "CorpGuest".to_string()];
        assert!(ssid_allowed(Some("Corp"), &allow));
        assert!(!ssid_allowed(Some("Home"), &allow));
        assert!(!ssid_allowed(None, &allow));
    }

    #[test]
    fn discover_fails_closed_without_scope() {
        let empty = Scope::default();
        assert!(discover(&empty).is_err());
    }

    #[test]
    fn scope_from_json_drops_bad_cidrs() {
        let v = serde_json::json!({
            "allowed_cidrs": ["192.168.1.0/24", "garbage", "10.0.0.0/8"],
            "allowed_ssids": ["Corp"]
        });
        let s = Scope::from_json(&v);
        assert_eq!(s.allowed_cidrs.len(), 2);
        assert_eq!(s.allowed_ssids, vec!["Corp".to_string()]);
    }

    #[test]
    fn parse_arp_both_formats() {
        let linux = "192.168.1.1 dev eth0 lladdr AA:BB:CC:DD:EE:FF REACHABLE\n\
                     192.168.1.9 dev eth0 FAILED";
        let m = parse_arp(linux);
        assert_eq!(m.get("192.168.1.1").map(String::as_str), Some("aa:bb:cc:dd:ee:ff"));
        assert!(!m.contains_key("192.168.1.9")); // no MAC
        let mac = "router (192.168.1.1) at a:b:c:d:e:f on en0 ifscope [ethernet]";
        assert_eq!(parse_arp(mac).get("192.168.1.1").map(String::as_str), Some("0a:0b:0c:0d:0e:0f"));
    }

    #[test]
    fn parse_local_subnets_skips_loopback_and_linklocal() {
        let text = "1: lo    inet 127.0.0.1/8 scope host lo\n\
                    2: eth0    inet 192.168.1.23/24 brd 192.168.1.255 scope global eth0\n\
                    3: wlan0    inet 169.254.5.5/16 scope link wlan0";
        let subs = parse_local_subnets(text);
        assert_eq!(subs, vec![c("192.168.1.0/24")]);
    }

    #[test]
    fn oui_vendor_lookup() {
        assert_eq!(oui_vendor("b8:27:eb:11:22:33"), Some("Raspberry Pi"));
        assert_eq!(oui_vendor("00:00:00:00:00:00"), None);
        assert_eq!(oui_vendor(""), None);
    }
}
