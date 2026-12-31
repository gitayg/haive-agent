// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! This computer's own network addresses, and who counts as being on its network.
use std::net::IpAddr;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(super) use linux::own;
#[cfg(windows)]
mod win;
#[cfg(windows)]
pub(super) use win::own;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Own {
    pub ip: IpAddr,
    pub prefix: u8,
    pub wifi: bool,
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
