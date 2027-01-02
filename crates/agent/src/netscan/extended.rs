// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The extended sweep (3.74.0): "who has this address?" for every address of a range an admin set
//! to it, up to a /15, whether or not the range is the computer's own subnet.
//!
//! A device on the same wire answers ARP whatever subnet it was set up for, so this finds the one
//! that was given an address nobody expects, which a sweep of the own subnet cannot. What is found
//! outside the own subnet has an address and a maker only, until it is asked by itself (`beside`).
//!
//! ARP is what every computer sends before it talks to a neighbour; nothing is connected to. But it
//! is a broadcast that each device on the wire has to look at, so the rate is held down, more on OT.
//! It needs a raw socket: Linux, as root or with CAP_NET_RAW.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::{Cidr, Mode, NetClass, Scope, ScopeNet};

/// The widest range: 131,072 addresses.
pub const WIDEST: u8 = 15;
/// Questions a second.
const RATE: u32 = 500;
const RATE_OT: u32 = 200;
/// Those that did not answer are asked once more, the second time from no address (an ARP probe, RFC
/// 5227): some devices answer only what comes from their own subnet, or that.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const ROUNDS: u64 = 2;
/// One hardware address that answers for more than this is a router answering for others.
const PROXY: usize = 32;

pub fn rate(class: NetClass) -> u32 {
    if class == NetClass::Ot { RATE_OT } else { RATE }
}

/// The networks to sweep so: asked for, private, not too wide and not passive. The hub checks the
/// same; this is the device's own word on it.
pub fn networks(scope: &Scope) -> Vec<ScopeNet> {
    scope.nets.iter().filter(|n| n.extended && n.mode != Mode::Passive && n.cidr.prefix >= WIDEST && private(&n.cidr)).cloned().collect()
}

/// An address in one of those ranges.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn private_ip(ip: Ipv4Addr) -> bool {
    Cidr::parse(&format!("{ip}/32")).is_some_and(|c| private(&c))
}

fn private(c: &Cidr) -> bool {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"].iter().filter_map(|p| Cidr::parse(p)).any(|p| p.prefix <= c.prefix && p.contains(Ipv4Addr::from(c.base)))
}

/// What to leave out of `net`: every passive network, and an OT one inside it, which is swept at its
/// own pace if it is to be swept at all.
pub fn spared(scope: &Scope, net: &ScopeNet) -> Vec<Cidr> {
    scope.nets.iter().filter(|n| n.cidr != net.cidr && (n.mode == Mode::Passive || n.class == NetClass::Ot && net.class != NetClass::Ot)).map(|n| n.cidr).collect()
}

/// The addresses of `net` to ask for, without a list of them.
pub fn addresses<'a>(net: &Cidr, spare: &'a [Cidr], own: Ipv4Addr) -> impl Iterator<Item = Ipv4Addr> + 'a {
    let first = net.base as u64;
    (first..first + net.span()).map(|a| Ipv4Addr::from(a as u32)).filter(move |ip| *ip != own && !super::in_any(*ip, spare))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn request(mac: [u8; 6], own: Ipv4Addr, ip: Ipv4Addr) -> [u8; 42] {
    let mut f = [0u8; 42];
    f[..6].fill(0xff);
    f[6..12].copy_from_slice(&mac);
    // ARP; Ethernet and IPv4, 6 and 4 bytes; a request.
    f[12..22].copy_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1]);
    f[22..28].copy_from_slice(&mac);
    f[28..32].copy_from_slice(&own.octets());
    f[38..42].copy_from_slice(&ip.octets());
    f
}

/// Who answers in this frame, if it is an ARP reply to us.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn reply(f: &[u8], mac: [u8; 6], own: Ipv4Addr) -> Option<(Ipv4Addr, String)> {
    let f = f.get(..42)?;
    if f[12..22] != [0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 2] || f[32..38] != mac || f[38..42] != own.octets() && f[38..42] != [0; 4] {
        return None;
    }
    let m = &f[22..28];
    // No device has a group address or none.
    if m[0] & 1 == 1 || m.iter().all(|b| *b == 0) {
        return None;
    }
    let ip = Ipv4Addr::new(f[28], f[29], f[30], f[31]);
    Some((ip, m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")))
}

/// Without those that a router answers for; the hardware addresses of such routers.
pub fn without_proxies(mut found: BTreeMap<Ipv4Addr, String>) -> (BTreeMap<Ipv4Addr, String>, Vec<String>) {
    let mut n: BTreeMap<String, usize> = BTreeMap::new();
    for m in found.values() {
        *n.entry(m.clone()).or_default() += 1;
    }
    let proxies: Vec<String> = n.into_iter().filter(|(_, n)| *n > PROXY).map(|(m, _)| m).collect();
    found.retain(|_, m| !proxies.contains(m));
    (found, proxies)
}

/// Sweep `net` out of `iface`, where this computer is `own` (0.0.0.0: it has no address there). What it has so far when stopped.
#[cfg(target_os = "linux")]
pub fn sweep(iface: &str, own: Ipv4Addr, net: &ScopeNet, spare: &[Cidr]) -> Result<BTreeMap<Ipv4Addr, String>, String> {
    use std::time::{Duration, Instant};

    const STEP: Duration = Duration::from_millis(20);

    let mac = crate::fingerprint::profinet::iface_mac(iface).filter(|m| *m != [0; 6]).ok_or_else(|| format!("{iface} has no hardware address"))?;
    let sock = raw::Socket::open(iface)?;
    let mut found = BTreeMap::new();
    let listen = |found: &mut BTreeMap<Ipv4Addr, String>| {
        let mut buf = [0u8; 128];
        while let Some(n) = sock.recv(&mut buf) {
            if let Some((ip, m)) = reply(&buf[..n], mac, own).filter(|(ip, _)| net.cidr.contains(*ip) && !super::in_any(*ip, spare)) {
                found.insert(ip, m);
            }
        }
        super::progress::found_here(found.len());
    };
    let batch = (rate(net.class) / 50).max(1);
    super::progress::phase(&format!("looking for devices in {}", net.cidr), net.cidr.span() * ROUNDS);
    for round in 0..ROUNDS {
        let from = if round == 0 { own } else { Ipv4Addr::UNSPECIFIED };
        let (mut next, mut sent) = (Instant::now(), 0);
        for ip in addresses(&net.cidr, spare, own) {
            super::progress::step(1);
            if found.contains_key(&ip) {
                continue;
            }
            sock.send(&request(mac, from, ip))?;
            sent += 1;
            if sent % batch == 0 {
                listen(&mut found);
                if super::progress::stopped() {
                    return Ok(found);
                }
                // Held up, it goes on at the same rate: no burst to make up for it.
                next = (next + STEP).max(Instant::now());
                std::thread::sleep(next.saturating_duration_since(Instant::now()));
            }
        }
        // The answers to the last ones.
        for _ in 0..50 {
            std::thread::sleep(STEP);
            listen(&mut found);
        }
    }
    Ok(found)
}

#[cfg(target_os = "linux")]
pub mod raw {
    const ARP: u16 = 0x0806;

    pub struct Socket {
        fd: libc::c_int,
        to: libc::sockaddr_ll,
    }

    impl Drop for Socket {
        fn drop(&mut self) {
            unsafe { libc::close(self.fd) };
        }
    }

    impl Socket {
        pub fn open(iface: &str) -> Result<Socket, String> {
            let name = std::ffi::CString::new(iface).map_err(|e| e.to_string())?;
            unsafe {
                let index = libc::if_nametoindex(name.as_ptr());
                if index == 0 {
                    return Err(format!("{iface} is gone"));
                }
                let fd = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, ARP.to_be() as libc::c_int);
                if fd < 0 {
                    let e = std::io::Error::last_os_error();
                    return Err(if e.kind() == std::io::ErrorKind::PermissionDenied { "extended discovery needs the agent installed as a service (root) on this computer".into() } else { e.to_string() });
                }
                let mut to: libc::sockaddr_ll = std::mem::zeroed();
                to.sll_family = libc::AF_PACKET as u16;
                to.sll_protocol = ARP.to_be();
                to.sll_ifindex = index as i32;
                to.sll_halen = 6;
                to.sll_addr[..6].fill(0xff);
                let s = Socket { fd, to };
                if libc::bind(fd, &s.to as *const _ as *const libc::sockaddr, std::mem::size_of_val(&s.to) as u32) != 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                Ok(s)
            }
        }

        /// Waits out a full queue for a while; an interface that went down is an error.
        pub fn send(&self, f: &[u8]) -> Result<(), String> {
            for _ in 0..100 {
                let n = unsafe { libc::sendto(self.fd, f.as_ptr() as *const libc::c_void, f.len(), 0, &self.to as *const _ as *const libc::sockaddr, std::mem::size_of_val(&self.to) as u32) };
                if n >= 0 {
                    return Ok(());
                }
                let e = std::io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::ENOBUFS | libc::EAGAIN | libc::EINTR) => std::thread::sleep(std::time::Duration::from_millis(5)),
                    _ => return Err(format!("discovery could not go on: {e}")),
                }
            }
            Err("discovery could not go on: the network card takes no more".into())
        }

        pub fn recv(&self, buf: &mut [u8]) -> Option<usize> {
            let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            (n > 0).then_some(n as usize)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: [u8; 6] = [2, 0, 0, 0, 0, 1];

    fn scope(j: serde_json::Value) -> Scope {
        Scope::from_json(&j)
    }

    fn answer(ip: [u8; 4], mac: [u8; 6]) -> Vec<u8> {
        let mut f = request(mac, Ipv4Addr::from(ip), Ipv4Addr::new(10, 0, 0, 5)).to_vec();
        f[21] = 2;
        f[32..38].copy_from_slice(&ME);
        f
    }

    #[test]
    fn only_what_was_asked_for_private_and_not_too_wide() {
        let s = scope(serde_json::json!({"networks": [
            {"cidr": "192.168.0.0/15", "class": "it", "mode": "map", "extended": true},
            {"cidr": "192.168.0.0/16", "class": "it", "mode": "map", "extended": true},
            {"cidr": "10.0.0.0/14", "class": "it", "mode": "map", "extended": true},
            {"cidr": "8.8.8.0/24", "class": "it", "mode": "map", "extended": true},
            {"cidr": "10.1.0.0/16", "class": "ot", "extended": true},
            {"cidr": "10.2.0.0/16", "class": "it", "mode": "map"},
            {"cidr": "10.4.0.0/15", "class": "ot", "mode": "map", "extended": true},
        ]}));
        // 192.168/15 reaches into public space, 10.0/14 is too wide, 10.1/16 is passive.
        assert_eq!(networks(&s).iter().map(|n| n.cidr.to_string()).collect::<Vec<_>>(), ["192.168.0.0/16", "10.4.0.0/15"]);
        assert_eq!(Cidr::parse("10.4.0.0/15").unwrap().span(), 131_072);
        assert!(rate(NetClass::Ot) < rate(NetClass::It));
    }

    #[test]
    fn more_careful_networks_inside_are_left_out() {
        let s = scope(serde_json::json!({"networks": [
            {"cidr": "10.0.0.0/22", "class": "it", "mode": "map", "extended": true},
            {"cidr": "10.0.1.0/24", "class": "ot", "mode": "map"},
            {"cidr": "10.0.2.0/24", "class": "it", "mode": "passive"},
        ]}));
        let net = &networks(&s)[0];
        let spare = spared(&s, net);
        let l: Vec<Ipv4Addr> = addresses(&net.cidr, &spare, Ipv4Addr::new(10, 0, 0, 5)).collect();
        assert_eq!(l.len(), 511);
        assert!(l.iter().all(|ip| matches!(ip.octets()[2], 0 | 3)) && !l.contains(&Ipv4Addr::new(10, 0, 0, 5)));
    }

    #[test]
    fn reads_answers_to_us_and_nothing_else() {
        let (own, plc) = (Ipv4Addr::new(10, 0, 0, 5), [0, 0, 0x54, 0x6a, 0x72, 0x9d]);
        let f = answer([192, 168, 93, 85], plc);
        assert_eq!(reply(&f, ME, own), Some((Ipv4Addr::new(192, 168, 93, 85), "00:00:54:6a:72:9d".into())));
        let mut probe = f.clone();
        probe[38..42].fill(0);
        assert!(reply(&probe, ME, own).is_some(), "the answer to a probe");
        assert_eq!(reply(&request(plc, own, own), ME, own), None, "a question");
        assert_eq!(reply(&f, [2; 6], own), None, "for another");
        assert_eq!(reply(&answer([10, 0, 0, 9], [0xff; 6]), ME, own), None, "a broadcast address");
        for n in 0..f.len() {
            assert_eq!(reply(&f[..n], ME, own), None);
        }
    }

    #[test]
    fn a_router_that_answers_for_everyone_is_not_a_thousand_devices() {
        let mut m: BTreeMap<Ipv4Addr, String> = (0..200u8).map(|i| (Ipv4Addr::new(10, 0, 0, i), "aa:aa:aa:aa:aa:aa".to_string())).collect();
        m.insert(Ipv4Addr::new(10, 0, 1, 1), "00:00:54:00:00:01".into());
        let (left, proxies) = without_proxies(m);
        assert_eq!((left.len(), proxies), (1, vec!["aa:aa:aa:aa:aa:aa".to_string()]));
    }

    /// Against real devices on a network of its own. Needs root:
    /// `cargo test -p it-ai-agent --bin it-ai arp_on_a_real -- --ignored` in `unshare -n`, set up by
    /// scripts/test-extended-sweep.sh.
    #[test]
    #[ignore]
    #[cfg(target_os = "linux")]
    fn arp_on_a_real_network() {
        let s = scope(serde_json::json!({"networks": [{"cidr": "192.168.64.0/18", "class": "it", "mode": "map", "extended": true}, {"cidr": "192.168.70.0/24", "class": "ot"}, {"cidr": "10.77.0.0/24", "class": "it", "mode": "map"}]}));
        let t = std::time::Instant::now();
        let (hosts, notes) = super::super::discover(&s).unwrap();
        println!("{} s: {hosts:?} {notes:?}", t.elapsed().as_secs());
        let at = |ip: &str| hosts.iter().find(|h| h.ip == ip);
        assert!(at("10.77.0.2").is_some_and(|h| !h.off_subnet), "the one on our own subnet");
        assert!(at("192.168.93.85").is_some_and(|h| h.off_subnet && h.mac == "00:00:54:6a:72:9d" && h.active), "the one with an address of another, which answers only its own subnet and probes");
        assert!(at("192.168.93.86").is_some_and(|h| h.off_subnet && h.active), "one behind a cable on which we have no address");
        assert!(at("192.168.70.9").is_none(), "nothing is asked on a passive network");
        assert!(notes.iter().any(|n| n.contains("swa (10.77.0.1): 1 answered") && n.contains("swc (no address): 1 answered")), "{notes:?}");
        // 16,128 addresses at 500 a second, twice, on two cables: held down, and not slower than it should be.
        assert!((125..170).contains(&t.elapsed().as_secs()));
    }
}
