// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The addresses of the network cards, and of Hyper-V's switches that lead out of this computer.
use super::{Own, link_local};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6};

const WIRED: u32 = 6;
const WIFI: u32 = 71;
const UP: i32 = 1;

/// A card of this computer itself, not one that software made.
#[derive(Clone, Debug)]
struct Card {
    mac: Vec<u8>,
    wifi: bool,
    /// It is connected, and has no address: a switch has taken it over.
    given_away: bool,
}

#[derive(Clone, Debug)]
struct Adapter {
    kind: u32,
    hardware: bool,
    mac: Vec<u8>,
    gateway: bool,
    ips: Vec<(IpAddr, u8)>,
}

/// Wired first; for each IPv4, then the IPv6 address that stays the same (link-local), then others.
/// Names say nothing: "vEthernet (…)" can be this computer's only way out (a switch bound to the
/// network card) or lead nowhere (Hyper-V's own "Default Switch", which has no gateway).
fn choose(adapters: &[Adapter], cards: &[Card]) -> Vec<Own> {
    // How sure it is that this leads to the network: 0 a card, 1 a switch that took over its
    // hardware address, 2 anything like a card with a way out. None: not at all.
    let of = |a: &Adapter| -> Option<(u8, bool)> {
        if a.hardware {
            return Some((0, a.kind == WIFI));
        }
        if let Some(c) = cards.iter().find(|c| !a.mac.is_empty() && c.mac == a.mac) {
            return Some((1, c.wifi));
        }
        let away: Vec<&Card> = cards.iter().filter(|c| c.given_away).collect();
        (a.gateway && matches!(a.kind, WIRED | WIFI)).then(|| (2, a.kind == WIFI || (!away.is_empty() && away.iter().all(|c| c.wifi))))
    };
    let mut v: Vec<(u8, Own)> = adapters.iter().filter_map(|a| of(a).map(|k| (a, k))).flat_map(|(a, (sure, wifi))| a.ips.iter().map(move |(ip, prefix)| (sure, Own { ip: *ip, prefix: *prefix, wifi }))).collect();
    if v.is_empty() {
        // A virtual machine's cards: all it has.
        v = adapters.iter().flat_map(|a| a.ips.iter().map(|(ip, prefix)| (3, Own { ip: *ip, prefix: *prefix, wifi: false }))).collect();
    }
    v.sort_by_key(|(sure, o)| (*sure == 2, o.wifi, !o.ip.is_ipv4(), !link_local(o.ip)));
    v.into_iter().map(|(_, o)| o).collect()
}

unsafe fn ip_of(a: *const SOCKADDR) -> Option<IpAddr> {
    match (*a.as_ref()?).sa_family {
        AF_INET => Some(IpAddr::V4(Ipv4Addr::from(u32::from_be((*(a as *const SOCKADDR_IN)).sin_addr.S_un.S_addr)))),
        AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from((*(a as *const SOCKADDR_IN6)).sin6_addr.u.Byte))),
        _ => None,
    }
}

/// Every interface's index, whether it is hardware, its kind, hardware address and whether it is up.
fn interfaces() -> Vec<(u32, bool, u32, Vec<u8>, bool)> {
    let mut t: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    unsafe {
        if GetIfTable2(&mut t) != 0 || t.is_null() {
            return vec![];
        }
        let rows = std::slice::from_raw_parts((*t).Table.as_ptr(), (*t).NumEntries as usize);
        // Bit 0 of the flags: HardwareInterface. Bit 1, FilterInterface: a driver on top of a card.
        let v = rows.iter().filter(|r| r.InterfaceAndOperStatusFlags._bitfield & 2 == 0).map(|r| (r.InterfaceIndex, r.InterfaceAndOperStatusFlags._bitfield & 1 != 0, r.Type, r.PhysicalAddress[..(r.PhysicalAddressLength as usize).min(32)].to_vec(), r.OperStatus == UP)).collect();
        FreeMibTable(t.cast());
        v
    }
}

fn adapters(of: &[(u32, bool, u32, Vec<u8>, bool)]) -> Vec<(u32, Adapter)> {
    let mut size = 32 * 1024u32;
    let mut b: Vec<u64> = vec![];
    for _ in 0..4 {
        b = vec![0; (size as usize).div_ceil(8)];
        match unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER, std::ptr::null(), b.as_mut_ptr().cast(), &mut size) } {
            0 => break,
            // It says how much it needs.
            111 => b.clear(),
            _ => return vec![],
        }
    }
    let mut v = vec![];
    if b.is_empty() {
        return v;
    }
    let mut p = b.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while let Some(a) = unsafe { p.as_ref() } {
        p = a.Next;
        // Not up, or this computer itself.
        if a.OperStatus != UP || a.IfType == 24 {
            continue;
        }
        let index = match unsafe { a.Anonymous1.Anonymous.IfIndex } {
            0 => a.Ipv6IfIndex,
            i => i,
        };
        let mut ips = vec![];
        let mut u = a.FirstUnicastAddress as *const IP_ADAPTER_UNICAST_ADDRESS_LH;
        while let Some(x) = unsafe { u.as_ref() } {
            u = x.Next;
            // 4: a good address, not one that is being checked or that is taken.
            if x.DadState == 4 {
                ips.extend(unsafe { ip_of(x.Address.lpSockaddr) }.map(|ip| (ip, x.OnLinkPrefixLength)));
            }
        }
        let hardware = of.iter().any(|i| i.0 == index && i.1);
        v.push((index, Adapter { kind: a.IfType, hardware, mac: a.PhysicalAddress[..(a.PhysicalAddressLength as usize).min(8)].to_vec(), gateway: !a.FirstGatewayAddress.is_null(), ips }));
    }
    v
}

pub fn own() -> Vec<Own> {
    let all = interfaces();
    let a = adapters(&all);
    let has_ip = |i: u32| a.iter().any(|(x, a)| *x == i && !a.ips.is_empty());
    let cards: Vec<Card> = all.iter().filter(|i| i.1).map(|(i, _, kind, mac, up)| Card { mac: mac.clone(), wifi: *kind == WIFI, given_away: *up && !has_ip(*i) }).collect();
    choose(&a.into_iter().map(|(_, a)| a).collect::<Vec<_>>(), &cards)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ad(kind: u32, hardware: bool, mac: u8, gateway: bool, ip: &str) -> Adapter {
        Adapter { kind, hardware, mac: vec![mac; 6], gateway, ips: vec![(ip.parse().unwrap(), 24)] }
    }
    fn list(a: &[Adapter], c: &[Card]) -> Vec<(String, bool)> {
        choose(a, c).into_iter().map(|o| (o.ip.to_string(), o.wifi)).collect()
    }

    #[test]
    fn a_switch_bound_to_the_card_counts_and_the_default_switch_does_not() {
        let card = Card { mac: vec![1; 6], wifi: false, given_away: true };
        let out = ad(WIRED, false, 1, true, "192.168.1.20");
        let nowhere = ad(WIRED, false, 9, false, "172.18.0.1");
        assert_eq!(list(&[nowhere.clone(), out.clone()], &[card.clone()]), [("192.168.1.20".to_string(), false)]);
        // Over Wi-Fi the switch has an address of its own.
        let wifi = Card { wifi: true, ..card };
        let own = Adapter { mac: vec![5; 6], ..out };
        assert_eq!(list(&[nowhere, own], &[wifi]), [("192.168.1.20".to_string(), true)]);
    }

    #[test]
    fn wired_first_and_a_tunnel_after_the_cards() {
        let a = [ad(WIFI, true, 1, true, "192.168.1.5"), ad(WIRED, false, 7, true, "10.8.0.2"), ad(WIRED, true, 2, false, "192.168.9.5"), ad(53, false, 8, true, "10.9.0.2")];
        assert_eq!(list(&a, &[]), [("192.168.9.5".to_string(), false), ("192.168.1.5".to_string(), true), ("10.8.0.2".to_string(), false)]);
        assert_eq!(list(&a[3..], &[]).len(), 1, "better than none");
    }

    #[test]
    fn this_computer_has_an_address() {
        assert!(own().iter().any(|o| o.ip.is_ipv4()), "{:?}", own());
    }
}
