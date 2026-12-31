// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Best-effort device hostname resolution for discovery.
//!
//! Discovery gives an IP, a MAC and open ports; this adds the *name a device answers to*.
//! Three read-only lookups, each a single short-timeout UDP query, no dependencies:
//!   - reverse DNS (PTR): asked of the host's configured resolver, never of the device itself,
//!     so it is the only name lookup used on OT. Works across subnets wherever a record exists
//!     (an AD / DHCP-integrated DNS registers them; plain LANs and OT usually do not).
//!   - NetBIOS node status (137): the Windows / SMB machine name; one unicast datagram.
//!   - mDNS (5353): the `name.local` an Apple / IoT device answers; one unicast query.
//!
//! Names from industrial identity (PROFINET NameOfStation, SNMP sysName) are set on the
//! fingerprint path, not here. The caller gates this exactly like active probing: nothing is
//! sent on a passive network, and on OT only reverse DNS is used — no datagram reaches the
//! plant device. Everything here is read-only: a query asks a name, it never sets one.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use super::{Mode, NetClass};

/// Resolve a device's hostname, choosing methods by how its network is classed and how far the
/// admin opened it. A passive network gets nothing — no query is sent at all. On OT only reverse
/// DNS is tried, and that query goes to the resolver, never to the device. Returns the first
/// name found (trimmed), or None.
pub fn resolve(ip: Ipv4Addr, class: NetClass, mode: Mode, timeout: Duration) -> Option<String> {
    if mode == Mode::Passive {
        return None;
    }
    // Reverse DNS first: safest (asked of the resolver, not the host) and the only one used on OT.
    if let Some(n) = reverse_dns(ip, timeout) {
        return Some(n);
    }
    if class == NetClass::Ot {
        return None;
    }
    // Device-directed lookups, home / IT only.
    if let Some(n) = netbios_name(ip, timeout) {
        return Some(n);
    }
    mdns_name(ip, timeout)
}

// ───────────────────────── reverse DNS ─────────────────────────

/// Nameservers from /etc/resolv.conf (Linux / macOS). Where there is none (e.g. Windows) the
/// list is empty and reverse DNS is simply skipped; the device-directed lookups still run.
fn resolvers() -> Vec<Ipv4Addr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().parse::<Ipv4Addr>().ok())
        .take(3)
        .collect()
}

fn reverse_dns(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let query = build_ptr_query(0x5151, ip, false);
    for r in resolvers() {
        if let Some(resp) = udp_query(SocketAddr::from((r, 53)), &query, timeout) {
            if let Some(n) = parse_ptr_answer(&resp) {
                return Some(n);
            }
        }
    }
    None
}

// ───────────────────────── mDNS ─────────────────────────

fn mdns_name(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    // mDNS: id 0, no RD, and the QU (unicast-response) bit set so the device answers us directly.
    let query = build_ptr_query(0, ip, true);
    let resp = udp_query(SocketAddr::from((ip, 5353)), &query, timeout)?;
    parse_ptr_answer(&resp)
}

/// Build a reverse-lookup (PTR) query for `d.c.b.a.in-addr.arpa`. For unicast DNS the recursion
/// bit is set; for mDNS the id is 0 and the question class carries the QU bit (0x8001).
fn build_ptr_query(id: u16, ip: Ipv4Addr, mdns: bool) -> Vec<u8> {
    let mut p = Vec::with_capacity(40);
    p.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = if mdns { 0x0000 } else { 0x0100 }; // RD on unicast DNS only
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN / NS / AR = 0
    let o = ip.octets();
    for label in [o[3].to_string(), o[2].to_string(), o[1].to_string(), o[0].to_string()] {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    for label in ["in-addr", "arpa"] {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0); // end of QNAME
    p.extend_from_slice(&12u16.to_be_bytes()); // QTYPE = PTR
    let qclass: u16 = if mdns { 0x8001 } else { 0x0001 }; // mDNS QU bit
    p.extend_from_slice(&qclass.to_be_bytes());
    p
}

/// Read the first PTR answer out of a DNS / mDNS response and return its decoded name.
fn parse_ptr_answer(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    if an == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)?;
        pos = pos.checked_add(4)?; // QTYPE + QCLASS
    }
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let rtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(pos + 8)?, *buf.get(pos + 9)?]) as usize;
        let rdata = pos.checked_add(10)?;
        if rtype == 12 {
            let (name, _) = read_name(buf, rdata)?;
            let name = name.trim_end_matches('.').trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        pos = rdata.checked_add(rdlen)?;
    }
    None
}

// ───────────────────────── NetBIOS node status ─────────────────────────

fn netbios_name(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let query = build_nbstat_query(0x4242);
    let resp = udp_query(SocketAddr::from((ip, 137)), &query, timeout)?;
    parse_nbstat(&resp)
}

/// Build a NetBIOS node-status request for the wildcard name "*": the standard way to ask a host
/// for its own name table over port 137.
fn build_nbstat_query(id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x0000u16.to_be_bytes()); // query, no broadcast
    p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    p.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN / NS / AR = 0
    // "*" padded with NULs to 16 bytes, then first-level encoded: each byte → two 'A'-based nibbles.
    let mut nb = [0u8; 16];
    nb[0] = b'*';
    p.push(0x20); // encoded length (32)
    for b in nb {
        p.push(b'A' + (b >> 4));
        p.push(b'A' + (b & 0x0f));
    }
    p.push(0x00); // end of name
    p.extend_from_slice(&0x0021u16.to_be_bytes()); // QTYPE = NBSTAT
    p.extend_from_slice(&0x0001u16.to_be_bytes()); // QCLASS = IN
    p
}

/// Pull the unique workstation name (suffix 0x00, not a group entry) from a node-status response.
fn parse_nbstat(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]);
    let an = u16::from_be_bytes([buf[6], buf[7]]);
    if an == 0 {
        return None;
    }
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)?;
        pos = pos.checked_add(4)?;
    }
    pos = skip_name(buf, pos)?; // answer RR name
    let rdata = pos.checked_add(10)?; // type(2) class(2) ttl(4) rdlength(2)
    let num = *buf.get(rdata)? as usize;
    let mut p = rdata.checked_add(1)?;
    for _ in 0..num {
        let name = buf.get(p..p + 15)?;
        let suffix = *buf.get(p + 15)?;
        let flags = u16::from_be_bytes([*buf.get(p + 16)?, *buf.get(p + 17)?]);
        let is_group = flags & 0x8000 != 0;
        if suffix == 0x00 && !is_group {
            let s = std::str::from_utf8(name).ok()?.trim_end_matches('\0').trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
        p = p.checked_add(18)?;
    }
    None
}

// ───────────────────────── DNS name decoding ─────────────────────────

/// Advance past a DNS name, following neither content nor pointers: a pointer (0xc0) ends the name
/// in two bytes, a zero length in one, otherwise skip the length-prefixed label.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len & 0xc0 == 0xc0 {
            return pos.checked_add(2);
        }
        if len == 0 {
            return pos.checked_add(1);
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
}

/// Decode a DNS name at `start`, following compression pointers. Returns the dotted name and the
/// offset just past the name as it sat inline (where the first pointer was, if any).
fn read_name(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut after = start;
    let mut jumped = false;
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 128 {
            return None; // pointer loop
        }
        let len = *buf.get(pos)?;
        if len & 0xc0 == 0xc0 {
            let ptr = ((len as usize & 0x3f) << 8) | *buf.get(pos + 1)? as usize;
            if !jumped {
                after = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if len == 0 {
            if !jumped {
                after = pos + 1;
            }
            break;
        }
        let s = pos + 1;
        let e = s + len as usize;
        labels.push(std::str::from_utf8(buf.get(s..e)?).ok()?.to_string());
        pos = e;
    }
    Some((labels.join("."), after))
}

// ───────────────────────── socket I/O ─────────────────────────

/// Send one datagram and wait once for a reply, both bounded by `timeout`. Any error (no route,
/// no answer, refused) yields None — a name is a bonus, never a reason to fail discovery.
fn udp_query(to: SocketAddr, query: &[u8], timeout: Duration) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind(("0.0.0.0", 0)).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;
    sock.send_to(query, to).ok()?;
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    buf.get(..n).map(<[u8]>::to_vec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn ptr_query_encodes_reversed_name() {
        let q = build_ptr_query(0x5151, ip("192.168.1.5"), false);
        // Header: id, RD flag, QD=1.
        assert_eq!(&q[0..2], &[0x51, 0x51]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        // QNAME 5.1.168.192.in-addr.arpa, then QTYPE PTR (12), QCLASS IN (1).
        let want = {
            let mut v = Vec::new();
            for l in ["5", "1", "168", "192", "in-addr", "arpa"] {
                v.push(l.len() as u8);
                v.extend_from_slice(l.as_bytes());
            }
            v.push(0);
            v.extend_from_slice(&[0x00, 0x0c, 0x00, 0x01]);
            v
        };
        assert_eq!(&q[12..], &want[..]);
    }

    #[test]
    fn mdns_query_sets_qu_bit_and_zero_id() {
        let q = build_ptr_query(0, ip("10.0.0.9"), true);
        assert_eq!(&q[0..4], &[0x00, 0x00, 0x00, 0x00]); // id 0, flags 0 (no RD)
        assert_eq!(&q[q.len() - 2..], &[0x80, 0x01]); // QCLASS with QU bit
    }

    /// Build a DNS response whose single answer is a PTR to `name`, using a compression pointer
    /// back to the question — the shape a real resolver returns.
    fn dns_ptr_response(name: &str) -> Vec<u8> {
        let mut p = build_ptr_query(0x5151, ip("192.168.1.5"), false);
        p[2] = 0x81; // response, RD
        p[3] = 0x80; // RA
        p[6] = 0x00;
        p[7] = 0x01; // AN = 1
        p.extend_from_slice(&[0xc0, 0x0c]); // name → question at offset 12
        p.extend_from_slice(&12u16.to_be_bytes()); // type PTR
        p.extend_from_slice(&1u16.to_be_bytes()); // class IN
        p.extend_from_slice(&300u32.to_be_bytes()); // ttl
        let mut rd = Vec::new();
        for l in name.split('.') {
            rd.push(l.len() as u8);
            rd.extend_from_slice(l.as_bytes());
        }
        rd.push(0);
        p.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        p.extend_from_slice(&rd);
        p
    }

    #[test]
    fn reads_a_ptr_name_with_compression() {
        let resp = dns_ptr_response("printer.corp.example.com");
        assert_eq!(parse_ptr_answer(&resp).as_deref(), Some("printer.corp.example.com"));
    }

    #[test]
    fn no_answer_is_none() {
        let mut q = build_ptr_query(0x5151, ip("192.168.1.5"), false);
        q[2] = 0x81;
        q[3] = 0x80; // response, AN stays 0
        assert_eq!(parse_ptr_answer(&q), None);
        assert_eq!(parse_ptr_answer(&[0, 1, 2]), None); // truncated
    }

    #[test]
    fn nbstat_query_first_level_encodes_wildcard() {
        let q = build_nbstat_query(0x4242);
        assert_eq!(&q[0..2], &[0x42, 0x42]);
        assert_eq!(q[12], 0x20); // encoded-name length
        // "*" = 0x2a → 'C','K' (nibbles 2 and 0xa); the 15 NUL pad bytes → 'A','A'.
        assert_eq!(&q[13..17], &[b'C', b'K', b'A', b'A']);
        assert_eq!(&q[13 + 32..13 + 32 + 1], &[0x00]); // name terminator
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x21, 0x00, 0x01]); // NBSTAT / IN
    }

    /// A node-status response listing a unique workstation name and a group (workgroup) entry.
    fn nbstat_response() -> Vec<u8> {
        let mut p = vec![0x42, 0x42, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        p.push(0x00); // answer RR name = root label (content irrelevant here)
        p.extend_from_slice(&0x0021u16.to_be_bytes());
        p.extend_from_slice(&0x0001u16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        let mut rd = Vec::new();
        rd.push(2); // number of names
        let mut push_name = |s: &str, suffix: u8, flags: u16, rd: &mut Vec<u8>| {
            let mut b = [0x20u8; 15];
            let by = s.as_bytes();
            b[..by.len()].copy_from_slice(by);
            rd.extend_from_slice(&b);
            rd.push(suffix);
            rd.extend_from_slice(&flags.to_be_bytes());
        };
        push_name("HMI-STATION", 0x00, 0x0400, &mut rd); // unique, active
        push_name("PLANTFLOOR", 0x00, 0x8000, &mut rd); // group — must be skipped
        p.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        p.extend_from_slice(&rd);
        p
    }

    #[test]
    fn reads_the_unique_workstation_name() {
        assert_eq!(parse_nbstat(&nbstat_response()).as_deref(), Some("HMI-STATION"));
    }

    #[test]
    fn passive_mode_sends_nothing() {
        // Must return without touching the network (so this is safe and instant even offline).
        assert_eq!(resolve(ip("192.168.1.5"), NetClass::Home, Mode::Passive, Duration::from_millis(1)), None);
    }

    #[test]
    fn malformed_responses_do_not_panic() {
        for cut in [0usize, 1, 5, 11, 12, 13, 20, 30] {
            let full = dns_ptr_response("a.b.c");
            let _ = parse_ptr_answer(&full[..cut.min(full.len())]);
            let nb = nbstat_response();
            let _ = parse_nbstat(&nb[..cut.min(nb.len())]);
        }
    }
}
