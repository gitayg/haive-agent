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
//! in host count and concurrency, and it only makes short TCP connect probes (nothing written
//! to the target) so it is safe to point at ordinary networks. A network the admin set to it is
//! also swept with ARP, past the own subnet and that host count: see `extended`.
//! It is deliberately conservative on OT: a plain connect probe, hard caps, no payloads.
//!
//! On top of finding hosts it resolves a best-effort hostname for each (see `names`): a single
//! short-timeout, read-only UDP lookup, gated exactly like the active probe — never on a passive
//! network, and on OT only reverse DNS, whose query goes to the resolver and never to the plant
//! device. It asks a name; it never sets one.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

pub mod beside;
mod extended;
mod names;
pub mod progress;

/// Never probe more than this many hosts in one sweep, whatever the scope says.
const MAX_HOSTS: usize = 1024;
/// Concurrent probe sockets.
const PARALLEL: usize = 64;
/// Per-port connect timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
/// Home/private network: a gentle active probe — just enough ports to tell a host is up and
/// hint what it is (phone, printer, NAS, camera). No data is sent, only a TCP connect.
const HOME_PORTS: &[u16] = &[80, 443, 22, 445, 62078, 9100, 554];
/// IT/corporate network: a fuller service probe for a better fingerprint.
const IT_PORTS: &[u16] = &[22, 80, 443, 139, 445, 3389, 8080, 8443, 515, 631, 9100, 554, 62078];
/// OT network an admin set to be mapped: the industrial protocols and a web page, one connection
/// at a time per host and few hosts at once (`Mode`). Passive OT networks get none of it.
const OT_PORTS: &[u16] = &[80, 443, 102, 502, 44818];
const OT_PARALLEL: usize = 8;
/// Per-lookup timeout for a hostname query, and how many hosts are named at once.
const NAME_TIMEOUT: Duration = Duration::from_millis(500);
const NAME_PARALLEL: usize = 32;

/// How a network is treated. The classes decide the discovery method, so an operator scopes
/// each subnet to what is safe for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetClass {
    /// Home / private LAN: a gentle active sweep.
    Home,
    /// IT / corporate LAN: a fuller active sweep.
    It,
    /// OT / ICS / SCADA segment. PASSIVE unless an admin sets this network to be mapped or
    /// fingerprinted: active scanning can disrupt Modbus/BACnet and other industrial gear, so by
    /// default nothing is ever sent to these hosts — they are read from the address table alone.
    Ot,
}

impl NetClass {
    pub fn parse(s: &str) -> NetClass {
        match s.trim().to_ascii_lowercase().as_str() {
            "ot" | "ics" | "scada" | "industrial" => NetClass::Ot,
            "it" | "corp" | "corporate" | "enterprise" => NetClass::It,
            _ => NetClass::Home,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            NetClass::Home => "home",
            NetClass::It => "it",
            NetClass::Ot => "ot",
        }
    }
    /// The ports this class is probed on when its mode allows probing at all.
    fn ports(self) -> &'static [u16] {
        match self {
            NetClass::Ot => OT_PORTS,
            NetClass::Home => HOME_PORTS,
            NetClass::It => IT_PORTS,
        }
    }
    /// What is done on a network of this class when the admin said nothing.
    pub fn default_mode(self) -> Mode {
        if self == NetClass::Ot { Mode::Passive } else { Mode::Map }
    }
}

/// How far discovery goes on a network, as the admin set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// Nothing is sent: hosts come from the address table.
    Passive,
    /// A TCP connect to a few ports says which hosts are there.
    Map,
    /// Also ask each host what it is, its firmware and its weak settings (fingerprint.rs).
    Fingerprint,
}

impl Mode {
    /// The mode the hub sent for a network, or the class's own. A word this version does not know
    /// is taken as passive, the one that cannot do harm.
    pub fn of(v: &serde_json::Value, class: NetClass) -> Mode {
        match v.get("mode").map(|m| m.as_str().unwrap_or("?")) {
            None | Some("") => class.default_mode(),
            Some("map") => Mode::Map,
            Some("fingerprint") => Mode::Fingerprint,
            Some(_) => Mode::Passive,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Passive => "passive",
            Mode::Map => "map",
            Mode::Fingerprint => "fingerprint",
        }
    }
}

/// An IPv4 CIDR block, e.g. 192.168.1.0/24.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: u32,
    prefix: u8,
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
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

    /// Whether two blocks intersect. Two CIDRs overlap iff one is a subset of the other, which
    /// holds exactly when the smaller block's base address falls inside the larger — so testing
    /// both directions is enough. Used to pick an interface that sits on an authorised OT segment.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn overlaps(&self, other: &Cidr) -> bool {
        self.contains(Ipv4Addr::from(other.base)) || other.contains(Ipv4Addr::from(self.base))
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

/// True if `ip` is on one of this device's own IPv4 subnets. The on-demand identify probe
/// (identify.rs) uses this to refuse any target the hub names that is not actually on a
/// local network — the same floor that keeps a sweep inside the device's own space.
pub fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    local_subnets().iter().any(|c| c.contains(ip))
}

/// A globally-routable IPv4 address: one the public internet can reach directly, i.e. NOT a
/// private (RFC 1918), loopback, link-local, carrier-NAT (100.64/10), multicast, broadcast,
/// documentation or otherwise reserved address. Conservative: anything it is unsure of is
/// treated as private, so this never raises a false "internet-facing" alarm.
pub fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || o[0] == 0                                   // 0.0.0.0/8
        || o[0] == 100 && (o[1] & 0xc0) == 64          // 100.64/10 carrier-grade NAT
        || o[0] == 192 && o[1] == 0 && o[2] == 0       // 192.0.0/24 IETF protocol
        || o[0] == 198 && (o[1] & 0xfe) == 18          // 198.18/15 benchmarking
        || o[0] >= 224)                                // 224/4 multicast + 240/4 reserved
}

/// Does this device currently reach the public internet, and on which of its own subnets?
/// A short TCP connect to two well-known addresses answers the first; the subnet that holds
/// our primary (internet-bound) source address answers the second. A discovered host that
/// sits on that same subnet therefore shares this device's path out, so it is NOT air-gapped.
/// Returns `(online, egress_subnet)`.
pub fn internet_context() -> (bool, Option<Cidr>) {
    let online = ["1.1.1.1:443", "8.8.8.8:443"].iter().any(|a| {
        a.parse::<SocketAddr>()
            .ok()
            .is_some_and(|sa| TcpStream::connect_timeout(&sa, Duration::from_millis(900)).is_ok())
    });
    let subnet = crate::discovery::local_ip()
        .parse::<Ipv4Addr>()
        .ok()
        .and_then(|ip| local_subnets().into_iter().find(|c| c.contains(ip)));
    (online, subnet)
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
    /// The name the device answers to (reverse DNS, NetBIOS or mDNS), best-effort. Empty when no
    /// lookup returned one, or on a passive network where none is attempted.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<u16>,
    /// The class of the network it is on: "home", "it" or "ot".
    pub class: String,
    /// True if an active probe found it; false if it is only in the address table (every host
    /// of a passive network is).
    pub active: bool,
    /// How far its network may be discovered: "passive", "map" or "fingerprint".
    pub mode: &'static str,
    /// Its address is globally routable: the public internet can reach it directly.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub public_ip: bool,
    /// This device reaches the internet and the host shares its subnet, so the host has a path
    /// out too — it is not air-gapped. Never set when `public_ip` is (that is the stronger fact).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub internet_path: bool,
    /// The extended sweep found it, with an address outside this computer's own subnets: it is on
    /// the same wire, but nothing more can be asked of it from here.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub off_subnet: bool,
}

/// One admin-authorised network and how it should be discovered.
#[derive(Debug, Clone)]
pub struct ScopeNet {
    pub cidr: Cidr,
    pub class: NetClass,
    pub mode: Mode,
    /// Sweep all of it with ARP, even what is outside this computer's subnet (`extended`).
    pub extended: bool,
}

/// The scope an admin authorised for this sweep, as delivered by the hub.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub nets: Vec<ScopeNet>,
    pub allowed_ssids: Vec<String>,
}

impl Scope {
    /// Build from the hub's JSON. Preferred shape classifies each network:
    ///   {"networks":[{"cidr":"10.0.0.0/24","class":"it"}, ...], "allowed_ssids":[...]}
    /// A bare {"allowed_cidrs":[...]} is still accepted and defaults to the gentle "home"
    /// class. Unparseable CIDRs are dropped, so a typo narrows scope, never widens it.
    pub fn from_json(v: &serde_json::Value) -> Scope {
        let mut nets = Vec::new();
        if let Some(arr) = v.get("networks").and_then(|x| x.as_array()) {
            for n in arr {
                let Some(cidr) = n.get("cidr").and_then(|c| c.as_str()).and_then(Cidr::parse) else { continue };
                let class = n.get("class").and_then(|c| c.as_str()).map(NetClass::parse).unwrap_or(NetClass::Home);
                nets.push(ScopeNet { cidr, class, mode: Mode::of(n, class), extended: n["extended"] == true });
            }
        }
        if let Some(arr) = v.get("allowed_cidrs").and_then(|x| x.as_array()) {
            for c in arr.iter().filter_map(|s| s.as_str()).filter_map(Cidr::parse) {
                nets.push(ScopeNet { cidr: c, class: NetClass::Home, mode: Mode::Map, extended: false });
            }
        }
        let ssids = v.get("allowed_ssids").and_then(|x| x.as_array()).map(|a| {
            a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect()
        }).unwrap_or_default();
        Scope { nets, allowed_ssids: ssids }
    }

    fn cidrs_of(&self, class: NetClass, mode: Mode) -> Vec<Cidr> {
        self.nets.iter().filter(|n| n.class == class && n.mode == mode).map(|n| n.cidr).collect()
    }
}

/// Run a discovery sweep within the admin's scope. Fail-closed: returns Err unless a non-empty
/// scope is given and (if the admin restricted SSIDs) we are on an allowed Wi-Fi network.
///
/// The method is chosen per network class. Home and IT networks get a bounded active TCP
/// connect probe (gentler on home); OT segments are read from the address table only, unless
/// the admin set that network's mode to map or fingerprint, and then get a slow, narrow one. Nothing outside the local-interface ∩ allowed-CIDR intersection
/// is ever touched, but by the extended sweep of a network set to it.
///
/// Also returns what an admin should know: a network that could not be swept as asked, and why.
pub fn discover(scope: &Scope) -> Result<(Vec<Host>, Vec<String>), String> {
    if scope.nets.is_empty() {
        return Err("no allowed networks in scope — discovery refused".into());
    }
    if !ssid_allowed(netname_ssid().as_deref(), &scope.allowed_ssids) {
        return Err("not on an admin-allowed Wi-Fi network — discovery refused".into());
    }
    let local = local_subnets();
    // One internet check for the whole sweep: is this device online, and on which subnet does it
    // get out? A discovered host on that subnet shares the path, so it is not air-gapped.
    let (online, egress) = internet_context();
    let mut hosts = Vec::new();
    let mut emitted = std::collections::BTreeSet::new();
    // Passive first, then OT, so a host in overlapping scopes is treated the most cautious way.
    let order = [Mode::Passive, Mode::Map, Mode::Fingerprint].into_iter().flat_map(|m| [NetClass::Ot, NetClass::It, NetClass::Home].map(|c| (c, m)));
    let mut spared: Vec<Cidr> = vec![];
    for (class, mode) in order {
        let allowed = scope.cidrs_of(class, mode);
        if allowed.is_empty() {
            continue;
        }
        // An address in a more cautious network of the scope is never probed, seen or not.
        let targets: Vec<Ipv4Addr> = scope_targets(&local, &allowed, MAX_HOSTS).into_iter().filter(|ip| !in_any(*ip, &spared)).collect();
        spared.extend(&allowed);
        if targets.is_empty() {
            continue;
        }
        let parallel = if class == NetClass::Ot { OT_PARALLEL } else { PARALLEL };
        let mut up = BTreeMap::new();
        if mode != Mode::Passive {
            // One port each first. These are addresses on our own link, so a host that is there
            // then has an entry in the address table; the other ports are tried on those alone.
            let (first, rest) = class.ports().split_at(1);
            progress::phase(&format!("checking {} addresses on its own network", targets.len()), targets.len() as u64);
            up = probe(&targets, first, parallel);
            let there = arp_table();
            let alive: Vec<Ipv4Addr> = targets.iter().copied().filter(|ip| there.is_empty() || up.contains_key(ip) || there.contains_key(&ip.to_string())).collect();
            progress::phase("checking which services the devices have", alive.len() as u64);
            for (ip, ports) in probe(&alive, rest, parallel) {
                up.entry(ip).or_insert_with(Vec::new).extend(ports);
            }
        }
        // Read after the probe: connecting to a host is what puts it in the address table.
        let arp = arp_table();
        for ip in &targets {
            if !emitted.insert(u32::from(*ip)) {
                continue;
            }
            let key = ip.to_string();
            let ports = up.get(ip).cloned().unwrap_or_default();
            let mac = arp.get(&key).cloned().unwrap_or_default();
            // Keep a host if it answered a probe (active classes) or is in the address table.
            if ports.is_empty() && mac.is_empty() {
                emitted.remove(&u32::from(*ip));
                continue;
            }
            let vendor = oui_vendor(&mac).unwrap_or("").to_string();
            let public_ip = is_public_v4(*ip);
            let internet_path = !public_ip && online && egress.is_some_and(|c| c.contains(*ip));
            hosts.push(Host { ip: key, mac, vendor, hostname: String::new(), open_ports: ports.clone(), class: class.as_str().to_string(), active: !ports.is_empty(), mode: mode.as_str(), public_ip, internet_path, off_subnet: false });
        }
    }
    // PROFINET DCP layer-2 sweep: the one active OT discovery that is not a TCP connect. It is
    // gated exactly like active OT probing — it runs only for an OT network the admin set to map
    // or fingerprint, and the multicast request leaves only an interface that sits on such a
    // segment. A device is kept only if the address it reports is itself on one of our own subnets
    // and in that OT scope, so nothing outside admin-authorised OT space is ever emitted.
    progress::found(hosts.len());
    if !progress::stopped() {
        profinet_sweep(scope, online, egress, &mut hosts, &mut emitted);
    }
    let mut notes = vec![];
    for net in extended::networks(scope) {
        if progress::stopped() {
            break;
        }
        if let Err(e) = extended_sweep(scope, &net, &local, online, egress, &mut hosts, &mut emitted, &mut notes) {
            notes.push(format!("{}: {e}", net.cidr));
        }
    }
    if progress::stopped() {
        notes.push("stopped before it was done".into());
    }
    // Name every host an active network found. Passive hosts are left unnamed (nothing is sent),
    // and on OT only reverse DNS is used — `names::resolve` enforces both.
    progress::phase("asking the devices their names", 0);
    resolve_names(&mut hosts);
    Ok((hosts, notes))
}

/// The extended sweep of one network, out of each interface that is on a network of the scope: a
/// laptop that is elsewhere, on a network nobody listed, sends nothing. One that is at home here also
/// looks out of its cables that have no address, as nothing says which network those are. A device on our own subnet
/// is then looked at like any other there; the rest have an address and a maker only.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn extended_sweep(scope: &Scope, net: &ScopeNet, local: &[Cidr], online: bool, egress: Option<Cidr>, hosts: &mut Vec<Host>, emitted: &mut std::collections::BTreeSet<u32>, notes: &mut Vec<String>) -> Result<(), String> {
    let (ifaces, left): (Vec<_>, Vec<_>) = local_ifaces().into_iter().map(|(i, ip, _)| (i, ip)).partition(|(_, ip)| scope.nets.iter().any(|n| n.cidr.contains(*ip)));
    if ifaces.is_empty() {
        return Err("this computer has no address in any of the networks listed, so it did not look".into());
    }
    let mut wires: Vec<(String, Ipv4Addr)> = vec![];
    for (i, ip) in ifaces.into_iter().chain(bare_cables().into_iter().map(|i| (i, Ipv4Addr::UNSPECIFIED))) {
        if !wires.iter().any(|w| w.0 == i) {
            wires.push((i, ip));
        }
    }
    let spare = extended::spared(scope, net);
    let mut looked = vec![];
    for (iface, own) in &wires {
        if progress::stopped() {
            break;
        }
        let bare = own.is_unspecified();
        let (found, proxies) = match extended::sweep(iface, *own, net, &spare) {
            Ok(f) => extended::without_proxies(f),
            // A cable pulled out meanwhile does not end the others.
            Err(e) if wires.len() > 1 => {
                notes.push(format!("{}: {iface}: {e}", net.cidr));
                continue;
            }
            Err(e) => return Err(e),
        };
        looked.push(format!("{iface} ({}): {} answered", if bare { "no address".into() } else { own.to_string() }, found.len()));
        for m in proxies {
            notes.push(format!("{}: {m} answers for many addresses, as a router does for others (proxy ARP), so those are left out", net.cidr));
        }
        let near: Vec<Ipv4Addr> = found.keys().copied().filter(|ip| !bare && in_any(*ip, local) && !emitted.contains(&u32::from(*ip))).collect();
        let up = if near.is_empty() || progress::stopped() {
            BTreeMap::new()
        } else {
            progress::phase("checking which services the devices have", near.len() as u64);
            probe(&near, net.class.ports(), if net.class == NetClass::Ot { OT_PARALLEL } else { PARALLEL })
        };
        for (ip, mac) in found {
            // On a cable of its own, the same address is another device.
            if !emitted.insert(u32::from(ip)) && (!bare || hosts.iter().any(|h| h.mac == mac)) {
                continue;
            }
            let off_subnet = bare || !in_any(ip, local);
            hosts.push(Host {
                ip: ip.to_string(),
                vendor: oui_vendor(&mac).unwrap_or("").to_string(),
                mac,
                hostname: String::new(),
                open_ports: up.get(&ip).cloned().unwrap_or_default(),
                class: net.class.as_str().to_string(),
                active: true,
                mode: net.mode.as_str(),
                public_ip: false,
                internet_path: !off_subnet && online && egress.is_some_and(|c| c.contains(ip)),
                off_subnet,
            });
        }
        progress::found(hosts.len());
    }
    notes.push(format!("{}: looked out of {}", net.cidr, if looked.is_empty() { "nothing".into() } else { looked.join(", ") }));
    let left: Vec<String> = left.into_iter().filter(|(i, _)| is_cable(i) && !wires.iter().any(|w| w.0 == *i)).map(|(i, ip)| format!("{i} ({ip})")).collect();
    if !left.is_empty() {
        notes.push(format!("not looked out of {}: its network is not listed", left.join(", ")));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn extended_sweep(_: &Scope, net: &ScopeNet, _: &[Cidr], _: bool, _: Option<Cidr>, _: &mut Vec<Host>, _: &mut std::collections::BTreeSet<u32>, _: &mut Vec<String>) -> Result<(), String> {
    let _ = (extended::spared, extended::addresses, extended::without_proxies, extended::rate(net.class));
    Err("extended discovery runs on Linux computers only, so this one looked at its own subnet".into())
}

/// Fill in `hostname` for the hosts on active (non-passive) networks, with a bounded thread pool
/// like `probe`. A failed or absent lookup simply leaves the name empty; it never fails the sweep.
fn resolve_names(hosts: &mut [Host]) {
    let jobs: Vec<(usize, Ipv4Addr, NetClass, Mode)> = hosts
        .iter()
        .enumerate()
        .filter(|(_, h)| h.mode != Mode::Passive.as_str() && !h.off_subnet)
        .filter_map(|(i, h)| Some((i, h.ip.parse().ok()?, NetClass::parse(&h.class), mode_from_str(h.mode))))
        .collect();
    if jobs.is_empty() {
        return;
    }
    let queue = Arc::new(Mutex::new(jobs));
    let found = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));
    let workers = NAME_PARALLEL.min(queue.lock().unwrap().len().max(1));
    let mut handles = Vec::new();
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let found = Arc::clone(&found);
        handles.push(std::thread::spawn(move || loop {
            let job = { queue.lock().unwrap().pop() };
            let Some((i, ip, class, mode)) = job else { return };
            if let Some(name) = names::resolve(ip, class, mode, NAME_TIMEOUT) {
                found.lock().unwrap().push((i, name));
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    for (i, name) in Arc::try_unwrap(found).unwrap().into_inner().unwrap() {
        if let Some(h) = hosts.get_mut(i) {
            h.hostname = name;
        }
    }
}

/// The `Mode` behind the string a `Host` carries (the inverse of `Mode::as_str`). An unknown
/// value is treated as passive, so it is never sent a name query.
fn mode_from_str(s: &str) -> Mode {
    match s {
        "map" => Mode::Map,
        "fingerprint" => Mode::Fingerprint,
        _ => Mode::Passive,
    }
}

/// Run a PROFINET DCP Identify-All on every local interface that sits on an OT segment the admin
/// opened to active mapping, cache the answers for the per-host fingerprint, and emit or enrich
/// the in-scope devices it names (including silent PLCs that answer no TCP port).
#[cfg(target_os = "linux")]
fn profinet_sweep(scope: &Scope, online: bool, egress: Option<Cidr>, hosts: &mut Vec<Host>, emitted: &mut std::collections::BTreeSet<u32>) {
    use crate::fingerprint::profinet;
    // OT networks the admin opened to active mapping (map or fingerprint). None → send nothing.
    let ot_active: Vec<ScopeNet> = scope.nets.iter().filter(|n| n.class == NetClass::Ot && n.mode >= Mode::Map).cloned().collect();
    if ot_active.is_empty() {
        return;
    }
    // Sweep each interface on an authorised OT segment once; collect what every device says it is.
    let mut swept = std::collections::BTreeSet::new();
    let mut devices: Vec<profinet::Device> = Vec::new();
    for (iface, _, sub) in local_ifaces() {
        if ot_active.iter().any(|n| n.cidr.overlaps(&sub)) && swept.insert(iface.clone()) {
            devices.extend(profinet::identify(&iface, Duration::from_millis(2500)));
        }
    }
    // Keep the identities for the on-demand per-host fingerprint (it cannot sweep for itself).
    profinet::remember(&devices);
    for d in &devices {
        let Some(ip) = d.ip else { continue };
        // Only a device whose own address is on our link AND inside authorised OT scope is emitted.
        if !is_local_ipv4(ip) {
            continue;
        }
        let Some(net) = ot_active.iter().find(|n| n.cidr.contains(ip)) else { continue };
        let key = ip.to_string();
        let vendor = profinet::vendor_name(d.vendor_id).to_string();
        let public_ip = is_public_v4(ip);
        let internet_path = !public_ip && online && egress.is_some_and(|c| c.contains(ip));
        if emitted.insert(u32::from(ip)) {
            // A silent PLC the TCP sweep never kept: DCP gives us its MAC, vendor and that it is up.
            hosts.push(Host {
                ip: key,
                mac: d.mac.clone(),
                vendor,
                hostname: String::new(),
                open_ports: Vec::new(),
                class: NetClass::Ot.as_str().to_string(),
                active: true,
                mode: net.mode.as_str(),
                public_ip,
                internet_path,
                off_subnet: false,
            });
        } else if let Some(h) = hosts.iter_mut().find(|h| h.ip == key) {
            // Already emitted by the TCP/ARP sweep — fold in what DCP adds.
            h.active = true;
            if h.mac.is_empty() {
                h.mac = d.mac.clone();
            }
            if h.vendor.is_empty() && !vendor.is_empty() {
                h.vendor = vendor;
            }
        }
    }
}

/// Off Linux there is no raw-socket layer-2 sweep, so discovery gains nothing from PROFINET.
#[cfg(not(target_os = "linux"))]
fn profinet_sweep(_: &Scope, _: bool, _: Option<Cidr>, _: &mut Vec<Host>, _: &mut std::collections::BTreeSet<u32>) {}

/// Bounded parallel TCP-connect probe over the given ports. Returns, per responding host, the
/// ports that accepted a connection. Sends no data. Never called for a passive network.
fn probe(targets: &[Ipv4Addr], ports: &'static [u16], parallel: usize) -> BTreeMap<Ipv4Addr, Vec<u16>> {
    let out = Arc::new(Mutex::new(BTreeMap::<Ipv4Addr, Vec<u16>>::new()));
    let queue = Arc::new(Mutex::new(targets.to_vec()));
    let mut handles = Vec::new();
    let workers = parallel.min(targets.len().max(1));
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let out = Arc::clone(&out);
        handles.push(std::thread::spawn(move || loop {
            let ip = { queue.lock().unwrap().pop() };
            let Some(ip) = ip.filter(|_| !progress::stopped()) else { return };
            let mut open = Vec::new();
            for &port in ports {
                let addr = SocketAddr::new(IpAddr::V4(ip), port);
                if TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).is_ok() {
                    open.push(port);
                }
            }
            if !open.is_empty() {
                out.lock().unwrap().insert(ip, open);
            }
            progress::step(1);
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
    for line in text.lines().filter(|l| !beside::is_borrowed(l)) {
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

/// Local interfaces, this computer's address on each and its subnet, for what is sent out of a
/// named interface: the PROFINET DCP and the extended sweep. Linux only; both need a raw AF_PACKET
/// socket anyway. Loopback and link-local are skipped, as in `parse_local_subnets`.
#[cfg(target_os = "linux")]
fn local_ifaces() -> Vec<(String, Ipv4Addr, Cidr)> {
    parse_local_ifaces(&run("ip", &["-o", "-4", "addr", "show"]).unwrap_or_default())
}

/// A network card of this computer with a cable in it: no bridge, tunnel, container's or Wi-Fi.
#[cfg(target_os = "linux")]
fn is_cable(iface: &str) -> bool {
    let p = std::path::Path::new("/sys/class/net").join(iface);
    let is = |f: &str, v: &str| std::fs::read_to_string(p.join(f)).is_ok_and(|s| s.trim() == v);
    (p.join("device").exists() || cfg!(test)) && !p.join("wireless").exists() && !p.join("master").exists() && is("type", "1") && is("carrier", "1")
}

/// The cables on which this computer has no address, or only one it gave itself (169.254): into a lab
/// or a cabinet where nothing hands out addresses. What is there cannot be found by a subnet.
#[cfg(target_os = "linux")]
fn bare_cables() -> Vec<String> {
    let has: Vec<String> = local_ifaces().into_iter().map(|(i, ..)| i).collect();
    let mut l: Vec<String> = std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|i| !has.contains(i) && is_cable(i)).collect();
    l.sort();
    l
}

#[cfg(target_os = "linux")]
fn parse_local_ifaces(text: &str) -> Vec<(String, Ipv4Addr, Cidr)> {
    text.lines()
        .filter(|l| !beside::is_borrowed(l))
        .filter_map(|line| {
            let iface = line.split_whitespace().nth(1)?;
            let at = line.split_whitespace().skip_while(|t| *t != "inet").nth(1)?;
            let ip: Ipv4Addr = at.split('/').next()?.parse().ok()?;
            (!ip.is_loopback() && !ip.is_link_local()).then_some((iface.to_string(), ip, Cidr::parse(at)?))
        })
        .collect()
}

/// IP -> MAC from the system ARP/neighbour table.
pub(crate) fn arp_table() -> BTreeMap<String, String> {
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
    // Windows' arp writes aa-bb-cc-dd-ee-ff.
    let parts: Vec<&str> = t.split([':', '-']).collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() <= 2 && !p.is_empty() && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn normalize_mac(t: &str) -> String {
    t.split([':', '-']).map(|p| format!("{:0>2}", p.to_lowercase())).collect::<Vec<_>>().join(":")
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
    fn scope_from_json_legacy_cidrs_default_home() {
        let v = serde_json::json!({
            "allowed_cidrs": ["192.168.1.0/24", "garbage", "10.0.0.0/8"],
            "allowed_ssids": ["Corp"]
        });
        let s = Scope::from_json(&v);
        assert_eq!(s.nets.len(), 2); // garbage dropped
        assert!(s.nets.iter().all(|n| n.class == NetClass::Home));
        assert_eq!(s.allowed_ssids, vec!["Corp".to_string()]);
    }

    #[test]
    fn scope_from_json_classifies_networks() {
        let v = serde_json::json!({
            "networks": [
                {"cidr": "192.168.1.0/24", "class": "home"},
                {"cidr": "10.1.0.0/24", "class": "IT"},
                {"cidr": "10.9.0.0/24", "class": "ot"},
                {"cidr": "10.8.0.0/24", "class": "scada"},
                {"cidr": "10.7.0.0/24"},
                {"cidr": "bad", "class": "it"}
            ]
        });
        let s = Scope::from_json(&v);
        assert_eq!(s.nets.len(), 5); // "bad" dropped
        assert_eq!(s.cidrs_of(NetClass::Home, NetClass::Home.default_mode()).len(), 2); // explicit home + unclassified default
        assert_eq!(s.cidrs_of(NetClass::It, NetClass::It.default_mode()).len(), 1);
        assert_eq!(s.cidrs_of(NetClass::Ot, NetClass::Ot.default_mode()).len(), 2); // "ot" + "scada"
    }

    #[test]
    fn ot_is_passive_until_an_admin_says_otherwise() {
        let mode = |v: serde_json::Value| Scope::from_json(&serde_json::json!({"networks": [v]})).nets[0].mode;
        let j = |c: &str, m: &str| serde_json::json!({"cidr": "10.9.0.0/24", "class": c, "mode": m});
        assert_eq!(mode(serde_json::json!({"cidr": "10.9.0.0/24", "class": "ot"})), Mode::Passive);
        assert_eq!(mode(serde_json::json!({"cidr": "10.9.0.0/24", "class": "it"})), Mode::Map);
        assert_eq!((mode(j("ot", "map")), mode(j("ot", "fingerprint")), mode(j("it", "passive"))), (Mode::Map, Mode::Fingerprint, Mode::Passive));
        // Not understood: nothing is sent.
        assert_eq!((mode(j("it", "aggressive")), mode(serde_json::json!({"cidr": "10.9.0.0/24", "class": "it", "mode": 3}))), (Mode::Passive, Mode::Passive));
        assert!(NetClass::It.ports().len() > NetClass::Home.ports().len());
    }

    #[test]
    fn windows_arp_lines() {
        let m = parse_arp("  192.168.1.1           AA-bb-cc-dd-ee-0f     dynamic\r\n");
        assert_eq!(m.get("192.168.1.1").map(String::as_str), Some("aa:bb:cc:dd:ee:0f"));
    }

    #[test]
    fn netclass_parse_aliases() {
        assert_eq!(NetClass::parse("OT"), NetClass::Ot);
        assert_eq!(NetClass::parse("ics"), NetClass::Ot);
        assert_eq!(NetClass::parse("corporate"), NetClass::It);
        assert_eq!(NetClass::parse("private"), NetClass::Home);
        assert_eq!(NetClass::parse("anything-else"), NetClass::Home);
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

    #[test]
    fn public_ip_tells_routable_from_private_and_reserved() {
        let pub_ = |s: &str| is_public_v4(s.parse().unwrap());
        // Globally routable.
        assert!(pub_("8.8.8.8"));
        assert!(pub_("1.2.3.4"));
        assert!(pub_("52.1.2.3"));
        // Private / not routable — never flagged as internet-facing.
        for p in ["10.0.0.5", "192.168.1.1", "172.16.9.9", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.51.100.7", "198.18.0.1"] {
            assert!(!pub_(p), "{p} must not count as public");
        }
    }

    #[test]
    fn internet_path_only_on_the_egress_subnet_when_online() {
        let net = Cidr::parse("192.168.1.0/24").unwrap();
        let on = |online: bool, egress: Option<Cidr>, ip: &str| {
            let ip: Ipv4Addr = ip.parse().unwrap();
            let public = is_public_v4(ip);
            !public && online && egress.is_some_and(|c| c.contains(ip))
        };
        // Online, same subnet as the way out → shares the path (not air-gapped).
        assert!(on(true, Some(net), "192.168.1.50"));
        // Online but on a different, isolated subnet → no path shown.
        assert!(!on(true, Some(net), "10.9.0.5"));
        // Offline device → nothing shares a path it does not have.
        assert!(!on(false, Some(net), "192.168.1.50"));
        // A public address is reported by public_ip, not by internet_path.
        assert!(!on(true, Some(net), "8.8.8.8"));
    }
}
