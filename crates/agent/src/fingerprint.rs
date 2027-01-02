// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What one device on the network says of itself: exact model and firmware, and which of its
//! settings are weak. Used by the hub to match it against known vulnerabilities.
//!
//! Only reads: SNMP, ONVIF GetDeviceInformation, IPP Get-Printer-Attributes, device web
//! pages, and for OT the identification request each protocol has (S7 SZL, Modbus "read device
//! identification", EtherNet/IP ListIdentity). Runs only for an address on one of this device's
//! own subnets, or on the same wire (netscan/beside.rs), on a network an admin set to `fingerprint` mode. A switch or router is also asked
//! what is connected to it (switch.rs).
//!
//! Logins: only the read-only ones the admin gave for that network, each tried once per device,
//! and only as a digest, never as a readable password (an SNMP v1/v2c community is one, by design). No default passwords are tried; `public`,
//! the community SNMP ships with, is asked because answering to it is the finding.

mod bacnet;
mod epm;
mod melsoft;
mod opcua;
mod panel;
mod ot;
mod pnio_cm;
// Profinet DCP is an L2 multicast sweep, not a per-host probe: netscan::discover runs the sweep
// (CAP_NET_RAW) once per OT segment and caches the answers; the per-host fingerprint below reads
// that cache by IP. pub(crate) so discovery can reach it. Off Linux the module is a no-op stub.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) mod profinet;
mod switch;
mod web;
mod winfp;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use serde_json::{json, Value};

use crate::doing::step;
use crate::netscan::{Mode, NetClass};
use crate::snmp::{self, Snmp};
use it_ai_crypto::usm::{Auth, Priv};

const CONNECT: Duration = Duration::from_millis(500);
const READ: Duration = Duration::from_millis(1500);
const PORTS: &[u16] = &[21, 22, 23, 80, 443, 502, 102, 554, 631, 5000, 8000, 8080, 8443, 44818, 135, 4840, 139, 445, 3389, 5985, 5986, 16992, 16993];
const OT_PORTS: &[u16] = &[23, 80, 102, 443, 502, 44818, 135, 4840];

#[derive(Default, Debug, Clone)]
pub struct Found {
    /// The TCP ports that were tried and are open.
    pub open: Vec<u16>,
    pub maker: String,
    pub model: String,
    pub firmware: String,
    /// The module serial number, where a protocol gives it (S7 SZL 0x001C, PROFINET I&M0).
    pub serial: String,
    /// The system's own description, which names the OS where the model does not (Cisco).
    pub os: String,
    pub name: String,
    pub sources: Vec<&'static str>,
    pub weak: Vec<(&'static str, &'static str, String)>,
    /// Why a login the admin gave was not accepted.
    pub problems: Vec<String>,
    pub switch: Option<Value>,
}

impl Found {
    /// What is known first stays: probes run from the most exact to the least.
    fn add(&mut self, source: &'static str, maker: &str, model: &str, firmware: &str) {
        let mut new = false;
        for (to, v) in [(&mut self.maker, maker), (&mut self.model, model), (&mut self.firmware, firmware)] {
            let v = tidy(v);
            if to.is_empty() && !v.is_empty() {
                *to = v;
                new = true;
            }
        }
        if new && !self.sources.contains(&source) {
            self.sources.push(source);
        }
    }
    fn weak(&mut self, id: &'static str, severity: &'static str, text: String) {
        if !self.weak.iter().any(|w| w.0 == id) {
            self.weak.push((id, severity, text));
        }
    }
    fn complete(&self) -> bool {
        !self.model.is_empty() && !self.firmware.is_empty()
    }
}

/// One line, no control characters, not longer than a model or a version is.
fn tidy(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ").chars().take(120).collect()
}

#[derive(Default, Clone)]
pub struct Logins {
    pub communities: Vec<String>,
    pub v3: Vec<snmp::Login>,
    pub web: Vec<(String, String)>,
}

/// Those of a request, and whether one of them is of a kind this build does not have.
fn logins(v: &Value) -> (Logins, bool) {
    let (mut l, mut unknown) = (Logins::default(), false);
    for x in v["logins"].as_array().into_iter().flatten().take(6) {
        let s = |k: &str| x[k].as_str().unwrap_or("").to_string();
        match x["kind"].as_str() {
            Some("snmp") if !s("community").is_empty() => l.communities.push(s("community")),
            Some("snmp3") if !s("user").is_empty() => {
                let privacy = match x["priv"].as_str().unwrap_or("") {
                    "" | "none" => Some(None),
                    "aes128" => Some(Some((Priv::Aes128, s("priv_pass")))),
                    "aes256" => Some(Some((Priv::Aes256, s("priv_pass")))),
                    _ => None,
                };
                match (Auth::parse(x["auth"].as_str().unwrap_or("")), privacy) {
                    (Some(auth), Some(privacy)) => l.v3.push(snmp::Login { user: s("user"), auth, auth_pass: s("auth_pass"), privacy }),
                    _ => unknown = true,
                }
            }
            Some("web") if !s("user").is_empty() => l.web.push((s("user"), s("password"))),
            _ => {}
        }
    }
    (l, unknown)
}

pub fn run(v: &Value) -> Result<Value, String> {
    let ip: Ipv4Addr = v["ip"].as_str().and_then(|s| s.parse().ok()).ok_or("fingerprint needs an IPv4 \"ip\"")?;
    let class = NetClass::parse(v["class"].as_str().unwrap_or("ot"));
    if Mode::of(v, class) != Mode::Fingerprint {
        return Err("this network's mode does not allow fingerprinting".into());
    }
    let _doing = crate::doing::Doing::with(ip);
    let way = crate::netscan::beside::way(ip, v["mac"].as_str().unwrap_or(""))?;
    let matched = same_device(ip, v)?;
    if way.is_some() && !matched {
        return Err("it did not answer on the connection it was found on".into());
    }
    let (l, unknown) = logins(v);
    let mut f = probe(ip, class, &l, v["maker"].as_str().unwrap_or(""));
    if unknown {
        f.problems.push("SNMPv3: this agent does not have the login's method (a FIPS build has no MD5 or SHA-1)".into());
    }
    let weak: Vec<Value> = f.weak.iter().map(|(id, sev, text)| json!({"id": id, "severity": sev, "text": text})).collect();
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    Ok(json!({"ip": ip.to_string(), "maker": f.maker, "model": f.model, "firmware": f.firmware, "serial": f.serial, "os": f.os, "name": f.name, "sources": f.sources, "weak": weak, "problems": f.problems, "open": f.open, "switch": f.switch, "mac_matched": matched, "at": at}))
}

/// Two networks can use one address (192.168.1.1): with the hardware address the hub means in
/// `mac`, refuse when another device has the address on the network this one is on now.
/// `Ok(true)`: its hardware address was seen and is the one meant.
pub fn same_device(ip: Ipv4Addr, v: &Value) -> Result<bool, String> {
    let Some(want) = v["mac"].as_str().filter(|m| !m.is_empty()) else { return Ok(false) };
    step("checking it is the same device");
    // Anything sent to it makes the system look up its hardware address.
    let _ = tcp(ip, 80);
    match crate::netscan::arp_table().get(&ip.to_string()) {
        Some(m) if !m.eq_ignore_ascii_case(want) => Err(format!("not asked: {ip} is a different device ({m}) on the network this computer is on now")),
        m => Ok(m.is_some()),
    }
}

/// Why a device said nothing: "answers" (it is there, refusing a connection included), "silent"
/// (on the network, or was a moment ago, and answers nothing) or "absent".
pub fn reach(ip: Ipv4Addr) -> &'static str {
    step("checking whether it answers at all");
    let h: Vec<_> = PORTS.iter().map(|&p| std::thread::spawn(move || there(ip, p))).collect();
    if h.into_iter().filter_map(|h| h.join().ok()).any(|x| x) {
        "answers"
    } else if crate::netscan::arp_table().contains_key(&ip.to_string()) {
        "silent"
    } else {
        "absent"
    }
}

fn there(ip: Ipv4Addr, port: u16) -> bool {
    match TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), port), CONNECT) {
        Ok(_) => true,
        Err(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
    }
}

/// `maker`: whose hardware address it has, by the hub's list.
fn probe(ip: Ipv4Addr, class: NetClass, l: &Logins, maker: &str) -> Found {
    let ot = class == NetClass::Ot;
    let mut f = Found::default();
    // OT gear: one connection at a time. Elsewhere the ports are tried together.
    step("looking for open ports");
    let open: Vec<u16> = if ot {
        OT_PORTS.iter().copied().filter(|p| tcp(ip, *p).is_some()).collect()
    } else {
        let h: Vec<_> = PORTS.iter().map(|&p| std::thread::spawn(move || tcp(ip, p).map(|_| p))).collect();
        h.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
    };
    let has = |p: u16| open.contains(&p);
    f.open = open.clone();
    if ot && panel::is_weintek(maker) {
        let more = panel::weintek(ip, &mut f);
        f.open.extend(more);
    }

    if has(102) {
        step("asking its model over Siemens S7");
        ot::s7(ip, 102, &mut f);
    }
    if has(502) {
        step("asking its model over Modbus");
        ot::modbus(ip, 502, &mut f);
        // Schneider's UMAS rides Modbus/TCP; run it only for a device already identified as
        // Schneider (by the Modbus vendor or the hardware-address maker), never at large.
        if ot::is_schneider(&f.maker) || ot::is_schneider(maker) {
            step("reading Schneider UMAS");
            ot::umas(ip, 502, &mut f);
        }
    }
    if has(44818) {
        step("asking its model over EtherNet/IP");
        ot::enip(ip, 44818, &mut f);
    }
    if has(4840) {
        step("asking its model over OPC UA");
        opcua::opcua(ip, 4840, &mut f);
    }
    if has(135) {
        step("querying the RPC endpoint mapper");
        epm::epm(ip, 135, &mut f);
    }
    // These speak UDP with no TCP port to scan first, so they run for any OT device.
    if ot {
        step("asking its model over BACnet");
        bacnet::bacnet(ip, &mut f);
        step("reading PROFINET I&M0");
        pnio_cm::pnio_cm(ip, &mut f);
        step("scanning for Mitsubishi MELSEC");
        melsoft::melsoft(ip, &mut f);
        // Station name and device type from the last PROFINET DCP sweep, if it saw this address.
        step("matching PROFINET DCP identity");
        profinet::from_cache(ip, &mut f);
    }
    step("asking its model and firmware over SNMP");
    let device = snmp(ip, 161, l, &mut f);
    web::probe(ip, &open, ot, l, maker, &mut f);
    if has(631) && !f.complete() {
        step("asking its model and firmware as a printer (IPP)");
        web::ipp(ip, 631, &mut f);
    }

    // Windows / file-share management ports. Not for OT gear, whose 102/502/… are handled above.
    if !ot {
        if has(139) || has(445) {
            step("reading the NetBIOS name");
            winfp::netbios(ip, &mut f);
        }
        if has(16992) {
            step("checking Intel AMT");
            winfp::amt(ip, 16992, &mut f);
        }
        if has(16993) {
            step("checking Intel AMT over TLS");
            winfp::amt_tls(ip, &mut f);
        }
        if has(5985) {
            step("checking WinRM");
            winfp::winrm(ip, 5985, &mut f);
        }
        if has(3389) {
            step("checking Remote Desktop");
            winfp::rdp(ip, &mut f);
        }
        // WinRM-over-HTTPS carries the host name in its certificate when nothing else gave one.
        if has(5986) && f.name.is_empty() {
            step("reading the WinRM certificate name");
            winfp::tls_cn(ip, 5986, &mut f, "Windows (WinRM / WS-Management)");
        }
    }

    if has(23) {
        step("checking Telnet");
        let banner = greeting(ip, 23);
        // "MikroTik v6.49.10 (stable)"
        if let Some(v) = after(&banner, "MikroTik v") {
            f.add("telnet", "MikroTik", "", v);
        }
        f.weak("telnet", "high", "Telnet is on: logins cross the network readable. Turn it off and use SSH.".into());
    }
    if has(21) && !ot {
        step("checking FTP");
        let banner = greeting(ip, 21);
        if let Some(v) = after(&banner, "(MikroTik ").map(|v| v.trim_end_matches(')')) {
            f.add("ftp", "MikroTik", "", v);
        }
        if ftp_anonymous(ip, 21) {
            f.weak("ftp-anonymous", "high", "FTP lets anyone in without a password (anonymous).".into());
        } else {
            f.weak("ftp", "medium", "FTP is on: logins and files cross the network readable. Use SFTP or HTTPS.".into());
        }
    }
    if has(22) {
        step("checking SSH");
        let b = greeting(ip, 22);
        if b.starts_with("SSH-1.") {
            f.weak("ssh1", "high", "SSH version 1 is accepted; it can be broken. Allow version 2 only.".into());
        }
    }
    for p in [443, 8443] {
        if has(p) {
            step("checking its HTTPS");
            if let Some(v) = old_tls(ip, p) {
                f.weak("old-tls", "medium", format!("HTTPS on port {p} accepts {v}, which is no longer considered safe. Require TLS 1.2 or newer."));
            }
        }
    }
    f.switch = device.and_then(|mut s| {
        step("asking what is connected to it");
        switch::read(&mut s, f.maker == "Cisco")
    });
    f
}

fn tcp(ip: Ipv4Addr, port: u16) -> Option<TcpStream> {
    let s = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), port), CONNECT).ok()?;
    s.set_read_timeout(Some(READ)).ok()?;
    s.set_write_timeout(Some(READ)).ok()?;
    Some(s)
}

/// One request, one answer of at most 8 KB.
fn ask(s: &mut TcpStream, req: &[u8]) -> Option<Vec<u8>> {
    s.write_all(req).ok()?;
    let mut b = vec![0; 8192];
    let n = s.read(&mut b).ok().filter(|n| *n > 0)?;
    b.truncate(n);
    Some(b)
}

/// What a text service says first; Telnet's option bytes come before its text.
fn greeting(ip: Ipv4Addr, port: u16) -> String {
    let Some(mut s) = tcp(ip, port) else { return String::new() };
    let mut out = vec![];
    let mut b = [0; 1024];
    for _ in 0..3 {
        match s.read(&mut b) {
            Ok(n) if n > 0 => out.extend(&b[..n]),
            _ => break,
        }
        if port != 23 {
            break;
        }
    }
    String::from_utf8_lossy(&out).trim_start_matches(|c: char| !c.is_ascii_graphic()).chars().take(400).collect()
}

fn after<'a>(text: &'a str, mark: &str) -> Option<&'a str> {
    let i = text.find(mark)? + mark.len();
    text[i..].split_whitespace().next().filter(|w| w.starts_with(|c: char| c.is_ascii_digit()))
}

fn ftp_anonymous(ip: Ipv4Addr, port: u16) -> bool {
    let Some(mut s) = tcp(ip, port) else { return false };
    let mut b = [0; 1024];
    let _ = s.read(&mut b);
    let code = |r: Option<Vec<u8>>| r.and_then(|r| String::from_utf8_lossy(&r).get(..3).map(String::from)).unwrap_or_default();
    match code(ask(&mut s, b"USER anonymous\r\n")).as_str() {
        "230" => true,
        "331" => code(ask(&mut s, b"PASS guest@\r\n")) == "230",
        _ => false,
    }
}

/// Offer TLS 1.1 at most. A server that answers with a ServerHello accepts it, or 1.0.
fn old_tls(ip: Ipv4Addr, port: u16) -> Option<&'static str> {
    let mut s = tcp(ip, port)?;
    let b = ask(&mut s, &hello11())?;
    match b.get(..11)? {
        [0x16, 3, _, _, _, 2, _, _, _, 3, 2] => Some("TLS 1.1"),
        [0x16, 3, _, _, _, 2, _, _, _, 3, 1] => Some("TLS 1.0"),
        [0x16, 3, _, _, _, 2, _, _, _, 3, 0] => Some("SSL 3"),
        _ => None,
    }
}

fn hello11() -> Vec<u8> {
    let suites: &[u16] = &[0xc014, 0xc013, 0xc00a, 0xc009, 0x0039, 0x0033, 0x0035, 0x002f, 0x000a];
    let mut h = vec![3, 2];
    h.extend(it_ai_crypto::random_bytes::<32>().unwrap_or([7; 32]));
    h.push(0);
    h.extend((suites.len() as u16 * 2).to_be_bytes());
    suites.iter().for_each(|s| h.extend(s.to_be_bytes()));
    h.extend([1, 0]);
    // supported_groups (P-256, P-384, X25519) and uncompressed points, which ECDHE servers want.
    let ext = [0, 10, 0, 8, 0, 6, 0, 23, 0, 24, 0, 29, 0, 11, 0, 2, 1, 0];
    h.extend((ext.len() as u16).to_be_bytes());
    h.extend(ext);
    let mut m = vec![1, 0];
    m.extend((h.len() as u16).to_be_bytes());
    m.extend(h);
    let mut r = vec![0x16, 3, 1];
    r.extend((m.len() as u16).to_be_bytes());
    r.extend(m);
    r
}

// ───────────────────────── SNMP ─────────────────────────

fn entity(s: &mut Snmp, col: u32) -> Option<String> {
    s.first(&[&ENTITY[..], &[col]].concat(), 12)
}

const ENTITY: [u32; 11] = [1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1];

fn snmp(ip: Ipv4Addr, port: u16, l: &Logins, f: &mut Found) -> Option<Snmp> {
    let public = Snmp::open(ip, port, "public");
    if public.is_some() {
        f.weak("snmp-public", "high", "SNMP answers to its default password, \"public\": anyone on the network can read its settings. Change it, or use SNMPv3.".into());
    }
    let mut problems = vec![];
    let v3 = l.v3.iter().find_map(|x| Snmp::open_v3(ip, port, x).map_err(|e| problems.push(e)).ok());
    let (mut s, descr) = match v3.or(public).or_else(|| l.communities.iter().find_map(|c| Snmp::open(ip, port, c))) {
        Some(x) => x,
        None => {
            // "" is a device that does not speak v3: nothing is wrong with the login.
            f.problems.extend(problems.into_iter().filter(|p| !p.is_empty()).map(|p| format!("SNMPv3: {p}")));
            return None;
        }
    };
    let descr = tidy(&descr);
    f.os = descr.clone();
    f.name = s.get(&[1, 3, 6, 1, 2, 1, 1, 5, 0]).map(|n| tidy(&n)).unwrap_or_default();
    let oid = s.object_id().unwrap_or_default();
    let maker = if oid.starts_with(&[1, 3, 6, 1, 4, 1]) { oid.get(6).copied().unwrap_or(0) } else { 0 };
    let (m, v, name) = match maker {
        9 => (entity(&mut s, 13), after(&descr, "Version ").map(|v| v.trim_end_matches(',').to_string()).or_else(|| entity(&mut s, 10)), "Cisco"),
        12356 => (entity(&mut s, 13), s.get(&[1, 3, 6, 1, 4, 1, 12356, 101, 4, 1, 1, 0]).or_else(|| entity(&mut s, 10)), "Fortinet"),
        14988 => (descr.strip_prefix("RouterOS ").map(String::from), s.get(&[1, 3, 6, 1, 4, 1, 14988, 1, 1, 4, 4, 0]), "MikroTik"),
        368 => {
            let (m, v) = axis(&descr);
            (m, v, "Axis")
        }
        11 => {
            let hp = [1, 3, 6, 1, 4, 1, 11, 2, 3, 9, 4, 2, 1, 1, 3];
            let m = s.get(&[1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, 1]);
            (m, s.get(&[&hp[..], &[6, 0]].concat()).or_else(|| s.get(&[&hp[..], &[5, 0]].concat())), "HP")
        }
        4329 | 4196 => {
            let (order, fw) = siemens(&descr);
            (order.or_else(|| entity(&mut s, 13)), fw.or_else(|| entity(&mut s, 10)), "Siemens")
        }
        318 | 3833 => {
            let (m, v) = schneider(&descr);
            (m, v, "Schneider Electric")
        }
        95 => (entity(&mut s, 13), entity(&mut s, 9), "Rockwell Automation"),
        _ if s.get(&[1, 3, 6, 1, 4, 1, 6574, 1, 5, 1, 0]).is_some() => {
            // Synology answers with net-snmp's number, not its own.
            let g = |s: &mut Snmp, n| s.get(&[1, 3, 6, 1, 4, 1, 6574, 1, 5, n, 0]);
            (g(&mut s, 1), g(&mut s, 3).map(|v| v.trim_start_matches("DSM").trim().to_string()), "Synology")
        }
        _ if descr.contains("SW_REV:") => {
            let (mk, m, v) = cable_modem(&descr);
            f.add("snmp", &mk, &m, &v);
            return Some(s);
        }
        _ => {
            let mk = entity(&mut s, 12).unwrap_or_default();
            let (m, v) = (entity(&mut s, 13), entity(&mut s, 10).or_else(|| entity(&mut s, 9)));
            f.add("snmp", &mk, m.as_deref().unwrap_or(""), v.as_deref().unwrap_or(""));
            return Some(s);
        }
    };
    f.add("snmp", name, m.as_deref().unwrap_or(""), v.as_deref().unwrap_or(""));
    Some(s)
}

// What a maker writes in a device's description, which SNMP and LLDP both give: (model, firmware).

type Said = (Option<String>, Option<String>);

/// Every cable modem's, by the DOCSIS standard: "… <<HW_REV: 1.0; VENDOR: SAGEMCOM; BOOTR: 2.4;
/// SW_REV: 3.428.0; MODEL: F@ST3686>>" as (maker, model, firmware).
fn cable_modem(d: &str) -> (String, String, String) {
    let list = d.split_once("<<").map_or(d, |(_, r)| r);
    let list = list.split(">>").next().unwrap_or(list);
    let of = |k: &str| list.split(';').filter_map(|x| x.split_once(':')).find(|(n, _)| n.trim() == k).map(|(_, v)| v.trim().to_string()).unwrap_or_default();
    (of("VENDOR"), of("MODEL"), of("SW_REV"))
}

/// "; AXIS P3225-LV; Network Camera; 9.80.3.1; Mar 11 2021; ..."
fn axis(d: &str) -> Said {
    let p: Vec<&str> = d.split(';').map(str::trim).filter(|x| !x.is_empty()).collect();
    (p.first().map(|x| x.to_string()), p.get(2).map(|x| x.to_string()))
}

/// "Siemens, SIMATIC S7, CPU-1200, 6ES7 211-1AE40-0XB0, HW: 3, FW: Version V04.02.01, S C-…"
fn siemens(d: &str) -> Said {
    let p: Vec<&str> = d.split(',').map(str::trim).collect();
    let order = p.iter().find(|x| ["6ES7", "6GK", "6AV", "6AG"].iter().any(|o| x.starts_with(o)));
    let fw = p.iter().find_map(|x| x.strip_prefix("FW:")).map(|x| x.replace("Version", "").trim().to_string());
    (order.map(|x| x.to_string()), fw)
}

/// "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.8.2 … MN:AP9630 …)" / "Product: BMX P34 2020 - Ethernet CPU. FwId: 02.90"
fn schneider(d: &str) -> Said {
    let word = |k: &str| d.split_once(k).and_then(|(_, r)| r.split_whitespace().next()).map(|x| x.trim_end_matches([')', ',']).to_string());
    let product = d.split_once("Product:").map(|(_, r)| r.split(" - ").next().unwrap_or(r).trim().to_string());
    (product.or_else(|| word("MN:")), word("FwId:").or_else(|| word("PF:")))
}

#[cfg(test)]
mod tests;
