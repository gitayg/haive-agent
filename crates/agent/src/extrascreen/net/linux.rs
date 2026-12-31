// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The addresses of the real network cards, by getifaddrs and /sys.
use super::Own;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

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
pub fn own() -> Vec<Own> {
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
    v.sort_by_key(|o| (o.wifi, !o.ip.is_ipv4(), !super::link_local(o.ip)));
    v
}
