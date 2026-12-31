// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! This computer's own network addresses, and who counts as being on its network.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Own {
    pub ip: IpAddr,
    pub prefix: u8,
    pub wifi: bool,
}

/// Not a tunnel, a bridge of virtual machines or a container's: a real network card.
fn real(name: &str, sys: &Path) -> bool {
    sys.join(name).join("device").exists()
}

fn ip_of(a: *const libc::sockaddr) -> Option<IpAddr> {
    if a.is_null() {
        return None;
    }
    unsafe {
        match (*a).sa_family as i32 {
            libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be((*(a as *const libc::sockaddr_in)).sin_addr.s_addr)))),
            libc::AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*(a as *const libc::sockaddr_in6)).sin6_addr.s6_addr))),
            _ => None,
        }
    }
}

fn ones(m: IpAddr) -> u8 {
    match m {
        IpAddr::V4(v) => u32::from(v).leading_ones() as u8,
        IpAddr::V6(v) => u128::from(v).leading_ones() as u8,
    }
}

/// Wired first; for each card IPv4, then the IPv6 address that stays the same (link-local), then others.
pub(super) fn own() -> Vec<Own> {
    let sys = Path::new("/sys/class/net");
    let mut v = vec![];
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return vec![];
    }
    let mut p = first;
    while !p.is_null() {
        let i = unsafe { &*p };
        p = i.ifa_next;
        let name = unsafe { std::ffi::CStr::from_ptr(i.ifa_name) }.to_string_lossy().into_owned();
        let up = i.ifa_flags & libc::IFF_RUNNING as u32 != 0 && i.ifa_flags & libc::IFF_LOOPBACK as u32 == 0;
        let (true, Some(ip), Some(mask)) = (up, ip_of(i.ifa_addr), ip_of(i.ifa_netmask)) else { continue };
        // A virtual machine's or a container's card has no device: the agent there still has one address.
        let own = Own { ip, prefix: ones(mask), wifi: sys.join(&name).join("wireless").exists() };
        v.push((real(&name, sys), own));
    }
    unsafe { libc::freeifaddrs(first) };
    let any_real = v.iter().any(|(r, _)| *r);
    let mut v: Vec<Own> = v.into_iter().filter(|(r, _)| *r || !any_real).map(|(_, o)| o).collect();
    v.sort_by_key(|o| (o.wifi, !o.ip.is_ipv4(), !link_local(o.ip)));
    v
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_link_local(),
        IpAddr::V6(v) => v.is_unicast_link_local(),
    }
}

fn same_net(a: IpAddr, o: &Own) -> bool {
    match (a, o.ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) => o.prefix > 0 && (u32::from(a) ^ u32::from(b)).leading_zeros() >= o.prefix as u32,
        (IpAddr::V6(a), IpAddr::V6(b)) => o.prefix > 0 && (u128::from(a) ^ u128::from(b)).leading_zeros() >= o.prefix as u32,
        _ => false,
    }
}

/// A private address, or one on a network this computer is itself on. Nobody from the internet.
pub(super) fn near(peer: IpAddr, own: &[Own]) -> bool {
    let peer = peer.to_canonical();
    let private = match peer {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || v.is_loopback(),
        IpAddr::V6(v) => v.is_unicast_link_local() || v.is_unique_local() || v.is_loopback(),
    };
    private || own.iter().any(|o| same_net(peer, o))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_own_network_gets_in() {
        let own = [
            Own { ip: "203.0.113.20".parse().unwrap(), prefix: 24, wifi: false },
            Own { ip: "2001:db8:1:2::5".parse().unwrap(), prefix: 64, wifi: false },
        ];
        for ok in ["192.168.1.9", "10.1.2.3", "172.16.0.1", "169.254.3.3", "fe80::1", "fd00::9", "203.0.113.99", "2001:db8:1:2::77", "::ffff:192.168.1.9"] {
            assert!(near(ok.parse().unwrap(), &own), "{ok}");
        }
        for no in ["8.8.8.8", "203.0.114.1", "2001:db8:1:3::1", "::ffff:8.8.8.8", "100.64.0.1"] {
            assert!(!near(no.parse().unwrap(), &own), "{no}");
        }
    }
}
