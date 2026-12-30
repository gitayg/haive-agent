// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What is connected to a switch or router, as it knows it itself: the devices that introduced
//! themselves to it (LLDP and CDP), which hardware address is behind which port (its forwarding
//! table), and which IP address belongs to which hardware address (its ARP table).
//!
//! Nothing is sent to those devices. So this also covers ones on a network where nothing may be
//! sent, and ones on networks this device is not on. The hub keeps only what is in the networks an
//! admin named.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{after, axis, schneider, siemens, tidy};
use crate::snmp::{Snmp, Val};

/// Entries of one table.
const MOST: usize = 2000;
const VLANS: usize = 40;
const WAIT: Duration = Duration::from_secs(25);

const IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
const IF_ADDRESS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6];
const ARP: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 22, 1, 2];
const BRIDGE_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
const FDB: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2];
/// By VLAN: the address is after its number.
const FDB_Q: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2];
const CISCO_VLANS: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 3, 1, 1, 2, 1];
const LLDP: &[u32] = &[1, 0, 8802, 1, 1, 2, 1];
const CDP: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1];

/// A device that introduced itself.
#[derive(Default, Debug, PartialEq)]
struct Near {
    port: String,
    mac: String,
    ip: String,
    name: String,
    maker: String,
    model: String,
    firmware: String,
    /// Its own description, which names the operating system.
    os: String,
    by: &'static str,
}

fn mac(b: &[u8]) -> Option<String> {
    // Not a group address, and not all zeros.
    (b.len() == 6 && b[0] & 1 == 0 && b.iter().any(|x| *x != 0)).then(|| b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"))
}

fn mac_of(o: &[u32]) -> Option<String> {
    mac(&o.iter().map(|x| u8::try_from(*x).ok()).collect::<Option<Vec<_>>>()?)
}

fn ip(o: &[u32]) -> Option<Ipv4Addr> {
    let b: Vec<u8> = o.iter().map(|x| u8::try_from(*x).ok()).collect::<Option<_>>()?;
    let a = Ipv4Addr::from(<[u8; 4]>::try_from(b).ok()?);
    (!a.is_unspecified() && !a.is_loopback() && !a.is_multicast() && !a.is_broadcast()).then_some(a)
}

fn words(v: &Val) -> String {
    v.text().map(|t| tidy(&t)).unwrap_or_default()
}

/// A name a person would know a port by; some switches give its number or its address instead.
fn readable(v: &Val) -> Option<String> {
    let b = v.bytes();
    (!b.is_empty() && b.iter().all(|c| (0x20..0x7f).contains(c))).then(|| words(v)).filter(|t| !t.is_empty())
}

/// `None` when it knows of nothing.
pub fn read(s: &mut Snmp, cisco: bool) -> Option<Value> {
    s.until = Some(Instant::now() + WAIT);
    let names: BTreeMap<u32, String> = s.walk(IF_NAME, MOST)?.into_iter().filter_map(|(o, v)| Some((*o.first()?, readable(&v)?))).collect();
    let own: BTreeSet<String> = s.walk(IF_ADDRESS, MOST).unwrap_or_default().iter().filter_map(|(_, v)| mac(v.bytes())).collect();
    let mut near = lldp(s);
    near.extend(cdp(s, &names));

    let mut at: BTreeMap<String, String> = BTreeMap::new();
    table(s, &names, &mut at);
    if cisco {
        let vlans: Vec<u32> = s.walk(CISCO_VLANS, MOST).unwrap_or_default().iter().filter_map(|(o, _)| o.first().copied()).filter(|v| !(1002..=1005).contains(v)).take(VLANS).collect();
        let mut silent = 0;
        for v in vlans {
            // Without a table per VLAN there is no answer at all, each a second of waiting.
            silent = if s.of_vlan(v).is_some_and(|mut s| table(&mut s, &names, &mut at)) { 0 } else { silent + 1 };
            if silent == 2 {
                break;
            }
        }
    }
    at.retain(|m, _| !own.contains(m));
    let mut behind: BTreeMap<&str, usize> = BTreeMap::new();
    at.values().for_each(|p| *behind.entry(p).or_default() += 1);
    let ports: Vec<Value> = at.iter().take(MOST).map(|(m, p)| json!({"mac": m, "port": p, "n": behind[p.as_str()]})).collect();

    let arp: Vec<Value> = s
        .walk(ARP, MOST)
        .unwrap_or_default()
        .iter()
        .filter_map(|(o, v)| Some((ip(o.get(1..)?)?, mac(v.bytes())?)))
        .filter(|(_, m)| !own.contains(m))
        .map(|(a, m)| json!({"ip": a.to_string(), "mac": m, "local": crate::netscan::is_local_ipv4(a)}))
        .collect();
    if near.is_empty() && ports.is_empty() && arp.is_empty() {
        return None;
    }
    let near: Vec<Value> = near
        .iter()
        .map(|n| {
            let local = n.ip.parse().is_ok_and(crate::netscan::is_local_ipv4);
            json!({"port": n.port, "mac": n.mac, "ip": n.ip, "local": local, "name": n.name, "maker": n.maker, "model": n.model, "firmware": n.firmware, "os": n.os, "by": n.by})
        })
        .collect();
    let cut = Instant::now() >= s.until.unwrap_or_else(Instant::now) || ports.len() == MOST || arp.len() == MOST;
    Some(json!({"near": near, "ports": ports, "arp": arp, "cut": cut}))
}

/// Add which port each address is behind. False if the device did not answer.
fn table(s: &mut Snmp, names: &BTreeMap<u32, String>, at: &mut BTreeMap<String, String>) -> bool {
    let Some(bridge) = s.walk(BRIDGE_PORT, MOST) else { return false };
    let bridge: BTreeMap<u32, u32> = bridge.into_iter().filter_map(|(o, v)| Some((*o.first()?, v.num()? as u32))).collect();
    let mut rows = s.walk(FDB_Q, MOST).unwrap_or_default();
    rows.iter_mut().for_each(|r| {
        r.0 = r.0.split_off(1.min(r.0.len()));
    });
    if rows.is_empty() {
        rows = s.walk(FDB, MOST).unwrap_or_default();
    }
    for (o, v) in rows {
        // Port 0: it knows the address but not where it is.
        let (Some(m), Some(p)) = (mac_of(&o), v.num().filter(|p| *p > 0)) else { continue };
        let port = bridge.get(&(p as u32)).and_then(|i| names.get(i)).cloned().unwrap_or_else(|| p.to_string());
        at.entry(m).or_insert(port);
    }
    true
}

fn lldp(s: &mut Snmp) -> Vec<Near> {
    let oid = |more: &[u32]| [LLDP, more].concat();
    // Its own ports: the identifier where that can be read, else the description.
    let mut ports: BTreeMap<u32, String> = BTreeMap::new();
    for col in [3, 4] {
        for (o, v) in s.walk(&oid(&[3, 7, 1, col]), MOST).unwrap_or_default() {
            if let (Some(p), Some(name)) = (o.first(), readable(&v)) {
                ports.entry(*p).or_insert(name);
            }
        }
    }
    // Each neighbor is a number on a port, since a time.
    let mut col = |c: &[u32]| -> BTreeMap<(u32, u32), Val> { s.walk(&oid(c), MOST).unwrap_or_default().into_iter().filter_map(|(o, v)| Some(((*o.get(1)?, *o.get(2)?), v))).collect() };
    let remote = |c: u32| [4, 1, 1, c];
    let kinds = col(&remote(4));
    if kinds.is_empty() {
        return vec![];
    }
    let (ids, port_kinds, port_ids, titles, descrs) = (col(&remote(5)), col(&remote(6)), col(&remote(7)), col(&remote(9)), col(&remote(10)));
    // LLDP-MED, which phones, cameras and access points send: an inventory of the device.
    let med = |c: u32| [5, 4795, 1, 3, 3, 1, c];
    let (med_fw, med_sw, med_maker, med_model) = (col(&med(2)), col(&med(3)), col(&med(5)), col(&med(6)));
    let mut ips: BTreeMap<(u32, u32), Ipv4Addr> = BTreeMap::new();
    for (o, _) in s.walk(&oid(&[4, 2, 1, 3]), MOST).unwrap_or_default() {
        // time, port, number, kind of address (1 is IPv4), its length, the address
        if let (Some(&[_, port, n, 1, 4]), Some(a)) = (o.get(..5), o.get(5..9).and_then(ip)) {
            ips.entry((port, n)).or_insert(a);
        }
    }
    kinds
        .iter()
        .map(|(k, kind)| {
            let get = |m: &BTreeMap<(u32, u32), Val>| m.get(k).map(words).unwrap_or_default();
            // The port's own address first: that is the one other devices see.
            let m = port_kinds.get(k).filter(|t| t.num() == Some(3)).and_then(|_| mac(port_ids.get(k)?.bytes())).or_else(|| (kind.num() == Some(4)).then(|| mac(ids.get(k)?.bytes())).flatten());
            let os = get(&descrs);
            let (maker, model, firmware) = told(&os);
            let or = |a: String, b: String| if a.is_empty() { b } else { a };
            let (maker, model) = (or(maker, get(&med_maker)), or(model, get(&med_model)));
            // A computer sends its kernel here: a version of nothing we can name.
            let firmware = if maker.is_empty() && model.is_empty() { String::new() } else { or(firmware, or(get(&med_sw), get(&med_fw))) };
            Near {
                port: ports.get(&k.0).cloned().unwrap_or_else(|| k.0.to_string()),
                mac: m.unwrap_or_default(),
                ip: ips.get(k).map(|a| a.to_string()).unwrap_or_default(),
                name: get(&titles),
                maker,
                model,
                firmware,
                os,
                by: "lldp",
            }
        })
        .collect()
}

fn cdp(s: &mut Snmp, names: &BTreeMap<u32, String>) -> Vec<Near> {
    let mut col = |c: u32| -> BTreeMap<(u32, u32), Val> { s.walk(&[CDP, &[c]].concat(), MOST).unwrap_or_default().into_iter().filter_map(|(o, v)| Some(((*o.first()?, *o.get(1)?), v))).collect() };
    let ids = col(6);
    if ids.is_empty() {
        return vec![];
    }
    let (addresses, versions, platforms) = (col(4), col(5), col(8));
    ids.iter()
        .map(|(k, id)| {
            let get = |m: &BTreeMap<(u32, u32), Val>| m.get(k).map(words).unwrap_or_default();
            let (os, platform) = (get(&versions), get(&platforms));
            let (maker, model, firmware) = introduced(&platform, &os);
            Near {
                port: names.get(&k.0).cloned().unwrap_or_else(|| k.0.to_string()),
                mac: String::new(),
                ip: addresses.get(k).and_then(|v| ip(&v.bytes().iter().map(|b| *b as u32).collect::<Vec<_>>())).map(|a| a.to_string()).unwrap_or_default(),
                name: words(id),
                maker,
                model,
                firmware,
                os,
                by: "cdp",
            }
        })
        .collect()
}

/// (maker, model, firmware) of a description, where it is one of a maker we know the form of.
fn told(d: &str) -> (String, String, String) {
    let of = |maker: &str, (m, v): super::Said| (maker.to_string(), m.unwrap_or_default(), v.unwrap_or_default());
    let word = |k: &str| after(d, k).map(|v| v.trim_end_matches(',').to_string());
    if d.starts_with("Siemens") {
        of("Siemens", siemens(d))
    } else if d.contains("AXIS ") && d.contains(';') {
        of("Axis", axis(d))
    } else if d.starts_with("Product:") || d.starts_with("APC ") {
        of("Schneider Electric", schneider(d))
    } else if let Some(r) = d.strip_prefix("MikroTik RouterOS ") {
        // "MikroTik RouterOS 6.49.10 (stable) RB4011iGS+"
        let mut w = r.split_whitespace().filter(|w| !w.starts_with('('));
        let v = w.next().map(String::from);
        of("MikroTik", (Some(w.collect::<Vec<_>>().join(" ")), v))
    } else if d.starts_with("Forti") && d.contains(" v") {
        // "FortiGate-60F v7.0.5,build0304,220208 (GA.F)"
        let (m, v) = d.split_once(" v").unwrap_or((d, ""));
        of("Fortinet", (Some(m.to_string()), Some(v.split([',', ' ']).next().unwrap_or("").to_string())))
    } else if d.starts_with("Cisco ") {
        of("Cisco", (None, word("Version ")))
    } else {
        Default::default()
    }
}

/// The same, of what CDP says: "cisco WS-C2960X-48TS-L" and the description of its software.
fn introduced(platform: &str, version: &str) -> (String, String, String) {
    let bare = platform.get(..6).filter(|p| p.eq_ignore_ascii_case("cisco ")).map(|_| platform[6..].trim());
    let short = |v: &str| v.split_whitespace().next().filter(|w| w.len() <= 40 && w.contains(|c: char| c.is_ascii_digit())).unwrap_or("").to_string();
    if platform.eq_ignore_ascii_case("mikrotik") {
        return ("MikroTik".into(), String::new(), short(version));
    }
    if bare.is_some() || version.starts_with("Cisco ") {
        let v = after(version, "Version ").map(|v| v.trim_end_matches(',').to_string()).unwrap_or_else(|| if version.starts_with("Cisco ") { String::new() } else { short(version) });
        return ("Cisco".into(), bare.unwrap_or(platform).to_string(), v);
    }
    let (maker, model, firmware) = told(version);
    (maker, if model.is_empty() { platform.to_string() } else { model }, firmware)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_devices_say_of_themselves_to_a_switch() {
        let t = |a: (String, String, String)| [a.0, a.1, a.2];
        for (d, want) in [
            ("MikroTik RouterOS 6.49.10 (stable) RB4011iGS+", ["MikroTik", "RB4011iGS+", "6.49.10"]),
            ("FortiGate-60F v7.0.5,build0304,220208 (GA.F)", ["Fortinet", "FortiGate-60F", "7.0.5"]),
            ("Siemens, SIMATIC S7, CPU-1200, 6ES7 211-1AE40-0XB0, HW: 3, FW: Version V04.02.01, S C-X4N", ["Siemens", "6ES7 211-1AE40-0XB0", "V04.02.01"]),
            ("Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)", ["Cisco", "", "15.2(7)E3"]),
            ("Debian GNU/Linux 12", ["", "", ""]),
            ("Forti", ["", "", ""]),
        ] {
            assert_eq!(t(told(d)), want, "{d}");
        }
        for (p, v, want) in [
            ("cisco WS-C2960X-48TS-L", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)", ["Cisco", "WS-C2960X-48TS-L", "15.2(7)E3"]),
            ("Cisco IP Phone 8841", "sip88xx.12-8-1-0001-455.loads", ["Cisco", "IP Phone 8841", "sip88xx.12-8-1-0001-455.loads"]),
            ("MikroTik", "6.49.10 (stable)", ["MikroTik", "", "6.49.10"]),
            ("Linux", "Debian GNU/Linux 12", ["", "Linux", ""]),
            ("é", "", ["", "é", ""]),
        ] {
            assert_eq!(t(introduced(p, v)), want, "{p}");
        }
    }

    #[test]
    fn addresses_that_are_nobodys_are_left_out() {
        assert_eq!(mac(&[0xac, 0xcc, 0x8e, 1, 2, 3]).as_deref(), Some("ac:cc:8e:01:02:03"));
        assert!(mac(&[1, 0, 0x5e, 0, 0, 1]).is_none() && mac(&[0; 6]).is_none() && mac(&[2; 5]).is_none());
        assert!(mac_of(&[256, 0, 0, 0, 0, 1]).is_none());
        assert!(ip(&[127, 0, 0, 1]).is_none() && ip(&[224, 0, 0, 1]).is_none() && ip(&[10, 0, 0]).is_none());
        assert_eq!(ip(&[10, 0, 0, 7]).unwrap().to_string(), "10.0.0.7");
    }
}
