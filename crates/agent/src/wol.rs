//! Wake-on-LAN: `GET /wol?mac=AA:BB:CC:DD:EE:FF` wakes a computer that is off or asleep on a network
//! of this one, which the hub cannot reach. Plain UDP broadcast, no elevation needed.
//!
//! Until 3.78.0 one packet went to 255.255.255.255, which leaves only by the connection with the
//! default route. A computer behind a second cable never got it. Now it goes out of every connection,
//! and the answer says which.
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

/// Six bytes, `:` or `-` between them. Not a group's or an empty address: no computer has one.
fn parse(mac: &str) -> Result<[u8; 6], String> {
    let b: Vec<u8> = mac
        .split([':', '-'])
        .map(|b| if (1..=2).contains(&b.len()) { u8::from_str_radix(b, 16).ok() } else { None }.ok_or_else(|| format!("bad MAC octet '{b}'")))
        .collect::<Result<_, _>>()?;
    let m: [u8; 6] = b.try_into().map_err(|b: Vec<u8>| format!("MAC must have 6 octets, got {}", b.len()))?;
    if m[0] & 1 == 1 || m == [0; 6] {
        return Err("not the hardware address of one computer".into());
    }
    Ok(m)
}

/// Six times FF, then the address sixteen times.
fn packet(mac: &[u8; 6]) -> Vec<u8> {
    [vec![0xFF; 6], mac.repeat(16)].concat()
}

/// The last address of the subnet, which everyone in it listens to. A /31 or /32 has none.
fn broadcast(ip: Ipv4Addr, prefix: u8) -> Option<Ipv4Addr> {
    (1..31).contains(&prefix).then(|| Ipv4Addr::from(u32::from(ip) | (u32::MAX >> prefix)))
}

/// Every connection with an address of its own: (name, address, broadcast address).
fn connections() -> Vec<(String, Ipv4Addr, Ipv4Addr)> {
    let nets = sysinfo::Networks::new_with_refreshed_list();
    let mut l: Vec<(String, Ipv4Addr, Ipv4Addr)> = nets
        .iter()
        .flat_map(|(name, d)| d.ip_networks().iter().map(move |n| (name, n)))
        .filter(|(_, n)| !crate::netscan::beside::borrowing(n.addr))
        .filter_map(|(name, n)| match n.addr {
            IpAddr::V4(a) if !a.is_loopback() && !a.is_unspecified() => Some((name.clone(), a, broadcast(a, n.prefix)?)),
            _ => None,
        })
        .collect();
    l.sort();
    l.dedup();
    l
}

/// Out of the connection that has `from`: to everyone on the wire, and to everyone in its subnet, as
/// macOS sends the first by the default route whatever the socket is bound to.
fn send(from: Ipv4Addr, to: Ipv4Addr, packet: &[u8]) -> Result<(), String> {
    let s = UdpSocket::bind((from, 0)).map_err(|e| e.to_string())?;
    s.set_broadcast(true).map_err(|e| e.to_string())?;
    let all = s.send_to(packet, (Ipv4Addr::BROADCAST, 9));
    let own = s.send_to(packet, (to, 9));
    own.or(all).map(|_| ()).map_err(|e| e.to_string())
}

/// `{ok, woke, sent: [{name, addr}], failed: [{name, addr, error}]}`. `ok`: it went out somewhere.
/// Nothing answers a wake-up packet, so nobody can tell from here whether it worked.
pub fn wake(mac: &str) -> Value {
    let m = match parse(mac) {
        Ok(m) => packet(&m),
        Err(e) => return json!({"ok": false, "error": e}),
    };
    let (mut sent, mut failed) = (vec![], vec![]);
    for (name, from, to) in connections() {
        match send(from, to, &m) {
            Ok(()) => sent.push(json!({"name": name, "addr": from.to_string()})),
            Err(e) => failed.push(json!({"name": name, "addr": from.to_string(), "error": e})),
        }
    }
    if sent.is_empty() {
        return json!({"ok": false, "error": "this computer has no network connection it can send from", "failed": failed});
    }
    json!({"ok": true, "woke": mac, "sent": sent, "failed": failed})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_packet_is_what_a_network_card_listens_for() {
        let p = packet(&parse("38:05-25:31:10:5f").unwrap());
        assert_eq!(p.len(), 102);
        assert_eq!(p[..6], [0xFF; 6]);
        assert!(p[6..].chunks(6).all(|c| c == [0x38, 0x05, 0x25, 0x31, 0x10, 0x5f]));
    }

    #[test]
    fn only_the_address_of_one_computer() {
        for bad in ["", "38:05:25:31:10", "38:05:25:31:10:5f:00", "zz:05:25:31:10:5f", "38::25:31:10:5f", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "00:00:00:00:00:00", "+1:05:25:31:10:5f5"] {
            assert_eq!(wake(bad)["ok"], false, "{bad}");
        }
    }

    #[test]
    fn each_subnet_has_its_own_broadcast_address() {
        let b = |a: &str, p| broadcast(a.parse().unwrap(), p).map(|x| x.to_string());
        assert_eq!(b("10.77.0.11", 24).as_deref(), Some("10.77.0.255"));
        assert_eq!(b("172.16.5.9", 20).as_deref(), Some("172.16.15.255"));
        assert_eq!(b("192.168.1.130", 25).as_deref(), Some("192.168.1.255"));
        assert_eq!((b("10.0.0.1", 32), b("10.0.0.1", 31), b("10.0.0.1", 0)), (None, None, None));
    }

    /// By `scripts/test-wol.sh`, which listens on two cables.
    #[test]
    #[ignore]
    fn on_real_interfaces() {
        println!("{}", wake("38:05:25:31:10:5f"));
    }
}
