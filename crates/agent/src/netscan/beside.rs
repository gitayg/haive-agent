// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! A way to one device that is on the same wire but has an address of another subnet (3.77.0), as the
//! extended sweep finds them. Such a device answers nobody outside its own subnet, so for as long as
//! it is being asked this computer borrows an address there that nobody has, for that device alone:
//! a /32 and a route to the one address, so nothing else this computer sends goes another way.
//!
//! - Only out of the connection on which the hardware address the hub means answers for that address.
//! - The borrowed address is asked for first (RFC 5227); one that anybody has is not taken.
//! - It is given back at once. If the agent dies meanwhile, the kernel drops it after `LEASE` seconds,
//!   the route with it. It is "deprecated" from the start, so no other program sends from it.
//!
//! Linux, as root, as the extended sweep.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

struct Borrowed {
    own: Ipv4Addr,
    iface: String,
    users: usize,
}

/// By the device asked. Held while an address is looked for, so two never take the same one.
static ON: Mutex<BTreeMap<Ipv4Addr, Borrowed>> = Mutex::new(BTreeMap::new());

/// The borrowed ones, for the check-in, which does not wait for the search.
static OWN: Mutex<Vec<Ipv4Addr>> = Mutex::new(vec![]);

#[cfg(target_os = "linux")]
const LEASE: &str = "300";

/// Until it is dropped, `0` can be asked.
#[derive(Debug)]
pub struct Beside(Ipv4Addr);

fn on() -> std::sync::MutexGuard<'static, BTreeMap<Ipv4Addr, Borrowed>> {
    ON.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether this address of ours is one that it only borrows.
pub fn borrowing(own: std::net::IpAddr) -> bool {
    OWN.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|o| own == *o)
}

/// Whether `ip` is on an own subnet, or there is a way to it now.
pub fn reachable(ip: Ipv4Addr) -> bool {
    super::is_local_ipv4(ip) || on().contains_key(&ip)
}

/// A way to `ip` if it needs one; `None` when it is on an own subnet.
pub fn way(ip: Ipv4Addr, mac: &str) -> Result<Option<Beside>, String> {
    if super::is_local_ipv4(ip) { Ok(None) } else { to(ip, mac).map(Some) }
}

#[cfg(not(target_os = "linux"))]
fn to(_: Ipv4Addr, _: &str) -> Result<Beside, String> {
    Err("that address is outside this computer's own subnets, and only a Linux computer can ask it there".into())
}

/// The addresses to try for `ip`, in its own /24: high ones, which are seldom handed out.
fn candidates(ip: Ipv4Addr, taken: impl Fn(Ipv4Addr) -> bool) -> Vec<Ipv4Addr> {
    let [a, b, c, _] = ip.octets();
    (200..=250).rev().map(|d| Ipv4Addr::new(a, b, c, d)).filter(|x| *x != ip && !taken(*x)).take(8).collect()
}

/// Whose address this ARP frame is from, a question too: who asks has one.
fn speaker(f: &[u8]) -> Option<(Ipv4Addr, String)> {
    let f = f.get(..42)?;
    if f[12..20] != [0x08, 0x06, 0, 1, 0x08, 0, 6, 4] {
        return None;
    }
    // An ARP probe is from no address: its asker is about to take the one it asks for.
    let at = if f[28..32] == [0; 4] { 38 } else { 28 };
    Some((Ipv4Addr::new(f[at], f[at + 1], f[at + 2], f[at + 3]), f[22..28].iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")))
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::netscan::{arp_table, bare_cables, extended, local_ifaces, local_subnets, normalize_mac};
    use std::time::{Duration, Instant};

    /// Who answers for `ips` on that connection, each asked three times.
    fn ask(iface: &str, ips: &[Ipv4Addr], enough: impl Fn(&[(Ipv4Addr, String)]) -> bool) -> Result<Vec<(Ipv4Addr, String)>, String> {
        let mac = crate::fingerprint::profinet::iface_mac(iface).filter(|m| *m != [0; 6]).ok_or("no hardware address")?;
        let sock = extended::raw::Socket::open(iface)?;
        let mut got = vec![];
        for _ in 0..3 {
            for ip in ips {
                sock.send(&extended::request(mac, Ipv4Addr::UNSPECIFIED, *ip))?;
            }
            let until = Instant::now() + Duration::from_millis(400);
            while Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
                let mut buf = [0u8; 128];
                while let Some(n) = sock.recv(&mut buf) {
                    got.extend(speaker(&buf[..n]).filter(|(ip, _)| ips.contains(ip)));
                }
                if enough(&got) {
                    return Ok(got);
                }
            }
        }
        Ok(got)
    }

    fn ip(args: &[&str]) -> Result<(), String> {
        let o = std::process::Command::new("ip").args(args).output().map_err(|e| format!("ip: {e}"))?;
        if o.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
    }

    fn lease(own: Ipv4Addr, iface: &str) -> Result<(), String> {
        ip(&["-4", "addr", "replace", &format!("{own}/32"), "dev", iface, "valid_lft", LEASE, "preferred_lft", "0"])
    }

    pub fn give_back(ip4: Ipv4Addr, b: &Borrowed) {
        let (to, own) = (format!("{ip4}/32"), format!("{}/32", b.own));
        let _ = ip(&["-4", "route", "del", &to, "dev", &b.iface]);
        let _ = ip(&["-4", "addr", "del", &own, "dev", &b.iface]);
        // Or the address table would say that it is on our network.
        let _ = ip(&["-4", "neigh", "del", &ip4.to_string(), "dev", &b.iface]);
    }

    pub fn to(ip4: Ipv4Addr, mac: &str) -> Result<Beside, String> {
        if !extended::private_ip(ip4) {
            return Err("that address is not on one of this device's own subnets".into());
        }
        if !crate::netscan::is_mac(mac) {
            return Err("that address is outside this computer's own subnets, so its hardware address is needed to ask it".into());
        }
        let want = normalize_mac(mac);
        crate::doing::step("looking for the connection it is on");
        let mut on = on();
        if let Some(b) = on.get_mut(&ip4) {
            lease(b.own, &b.iface)?;
            b.users += 1;
            return Ok(Beside(ip4));
        }
        let mut wires: Vec<String> = local_ifaces().into_iter().map(|(i, ..)| i).chain(bare_cables()).filter(|i| crate::fingerprint::profinet::iface_mac(i).is_some_and(|m| m != [0; 6])).collect();
        wires.sort();
        wires.dedup();
        let asked: Vec<(String, Result<Vec<(Ipv4Addr, String)>, String>)> = std::thread::scope(|s| {
            let l: Vec<_> = wires.iter().map(|i| (i, s.spawn(|| ask(i, &[ip4], |got| got.iter().any(|g| g.1 == want))))).collect();
            l.into_iter().map(|(i, h)| (i.clone(), h.join().unwrap_or_else(|_| Err("failed".into())))).collect()
        });
        let Some(iface) = asked.iter().find(|(_, r)| r.as_ref().is_ok_and(|l| l.iter().any(|g| g.1 == want))).map(|(i, _)| i.clone()) else {
            if let Some((_, other)) = asked.iter().filter_map(|(_, r)| r.as_ref().ok()?.first()).next() {
                return Err(format!("not asked: {ip4} is a different device ({other}) on the network this computer is on now"));
            }
            return Err(match asked.iter().find_map(|(_, r)| r.as_ref().err()) {
                Some(e) => e.clone(),
                None => format!("{ip4} does not answer on any of this computer's connections now"),
            });
        };
        crate::doing::step("finding a free address on its subnet");
        let (subnets, known) = (local_subnets(), arp_table());
        let try_these = candidates(ip4, |a| crate::netscan::in_any(a, &subnets) || known.contains_key(&a.to_string()) || on.values().any(|b| b.own == a) || on.contains_key(&a));
        let used = ask(&iface, &try_these, |_| false)?;
        let own = try_these.into_iter().find(|a| !used.iter().any(|u| u.0 == *a)).ok_or("no free address was found on its subnet, so it was not asked")?;
        let b = Borrowed { own, iface, users: 1 };
        OWN.lock().unwrap_or_else(|e| e.into_inner()).push(own);
        if let Err(e) = lease(own, &b.iface).and_then(|()| ip(&["-4", "route", "add", &format!("{ip4}/32"), "dev", &b.iface, "src", &own.to_string()])) {
            let _ = ip(&["-4", "addr", "del", &format!("{own}/32"), "dev", &b.iface]);
            returned(own);
            return Err(format!("this computer could not take an address on its subnet: {e}"));
        }
        on.insert(ip4, b);
        Ok(Beside(ip4))
    }
}
#[cfg(target_os = "linux")]
use linux::to;

fn returned(own: Ipv4Addr) {
    OWN.lock().unwrap_or_else(|e| e.into_inner()).retain(|o| *o != own);
}

impl Drop for Beside {
    fn drop(&mut self) {
        let mut on = on();
        let Some(b) = on.get_mut(&self.0) else { return };
        b.users -= 1;
        if b.users == 0 {
            if let Some(_b) = on.remove(&self.0) {
                #[cfg(target_os = "linux")]
                linux::give_back(self.0, &_b);
                returned(_b.own);
            }
        }
    }
}

/// A line of `ip -o addr` with a borrowed address, which is no subnet of ours. By the line, so one
/// left by an agent that died is known too.
pub fn is_borrowed(line: &str) -> bool {
    line.contains("/32 ") && line.split_whitespace().any(|t| t == "deprecated")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_high_address_of_its_own_24_that_nobody_has() {
        let ip = Ipv4Addr::new(192, 168, 93, 250);
        let l = candidates(ip, |a| a.octets()[3] == 249);
        assert_eq!((l.len(), l[0]), (8, Ipv4Addr::new(192, 168, 93, 248)));
        assert!(candidates(ip, |_| true).is_empty());
    }

    #[test]
    fn who_speaks_in_an_arp_frame() {
        let mut f = vec![0xff; 6];
        f.extend([0, 0, 0x54, 1, 2, 3, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1, 0, 0, 0x54, 1, 2, 3, 192, 168, 93, 250, 0, 0, 0, 0, 0, 0, 192, 168, 93, 1]);
        let who = |f: &[u8]| speaker(f).map(|s| s.0);
        assert_eq!(speaker(&f), Some((Ipv4Addr::new(192, 168, 93, 250), "00:00:54:01:02:03".into())));
        f[28..32].fill(0);
        assert_eq!(who(&f), Some(Ipv4Addr::new(192, 168, 93, 1)), "about to take it");
        assert_eq!(who(&f[..41]), None);
        f[12] = 0x86;
        assert_eq!(who(&f), None);
    }

    #[test]
    fn a_borrowed_address_is_no_subnet_of_ours() {
        let t = "2: eth0    inet 10.77.0.11/24 brd 10.77.0.255 scope global eth0\\       valid_lft forever preferred_lft forever\n\
                 2: eth0    inet 192.168.93.250/32 scope global deprecated eth0\\       valid_lft 299sec preferred_lft 0sec\n\
                 3: vpn0    inet 100.64.0.7/32 scope global vpn0\\       valid_lft forever preferred_lft forever";
        assert_eq!(crate::netscan::parse_local_subnets(t).len(), 2);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn nothing_is_sent_for_a_public_address_or_without_a_hardware_address() {
        assert!(to(Ipv4Addr::new(8, 8, 8, 8), "00:00:54:6a:72:9d").unwrap_err().contains("own subnets"));
        assert!(to(Ipv4Addr::new(192, 168, 93, 85), "").unwrap_err().contains("hardware address"));
    }

    /// Set up by scripts/test-beside.sh, which needs root.
    #[test]
    #[ignore]
    #[cfg(target_os = "linux")]
    fn a_device_of_another_subnet_is_asked_on_a_real_network() {
        use serde_json::json;
        let addrs = || String::from_utf8(std::process::Command::new("sh").args(["-c", "ip -4 -o addr; ip -4 route; ip -4 neigh | grep 192.168.9 || true"]).output().unwrap().stdout).unwrap();
        let (was, plc) = (addrs(), Ipv4Addr::new(192, 168, 93, 85));
        let ask = |ip: &str, mac: &str| crate::fingerprint::run(&json!({"ip": ip, "mac": mac, "class": "ot", "mode": "fingerprint", "maker": "Schneider Electric"}));
        let f = ask("192.168.93.85", "00:00:54:6a:72:9d").unwrap();
        println!("{f}");
        assert_eq!((&f["model"], &f["firmware"], &f["mac_matched"]), (&json!("TM221CE24R"), &json!("V1.6"), &json!(true)));
        assert_eq!(addrs(), was, "given back");
        let f = ask("192.168.94.85", "00:00:54:6a:72:9e").unwrap();
        assert_eq!(f["model"], "TM221CE24R", "behind a cable on which we have no address");
        assert!(ask("192.168.93.85", "00:00:54:00:00:01").unwrap_err().contains("a different device (00:00:54:6a:72:9d)"));
        assert!(ask("192.168.93.77", "00:00:54:00:00:01").unwrap_err().contains("does not answer"));
        // 250 is someone's; two at once share one; only the device itself goes that way.
        let (a, b) = (way(plc, "00:00:54:6a:72:9d").unwrap(), way(plc, "00:00:54:6a:72:9d").unwrap());
        let now = addrs();
        assert!(now.contains("192.168.93.249/32") && now.contains("192.168.93.85 dev swa") && !now.contains("192.168.93.0/24") && !super::super::is_local_ipv4(plc) && reachable(plc) && borrowing("192.168.93.249".parse().unwrap()), "{now}");
        drop(a);
        assert!(reachable(plc));
        drop(b);
        assert!(!reachable(plc));
        assert_eq!(addrs(), was);
    }
}
