// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Mitsubishi MELSEC identification over the MELSOFT node-search protocol. GX Works3 finds CPUs
//! by a UDP broadcast on port 5561; iQ-R/iQ-F/Q/L CPUs and Ethernet modules answer with their
//! model name, IP and MAC. Here it is a unicast identity probe: send the search datagram to one
//! address and read the model out of the reply. Only reads, never writes.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use super::Found;

/// Port GX Works3 broadcasts the "Find CPU (Built-in Ethernet)" search to.
const PORT: u16 = 5561;

/// The MELSOFT node-search datagram. `0x57 0x00` is the MELSOFT request subheader (the CPU answers
/// with the high bit set, `0xD7 0x00`, the way MELSOFT and MC protocol flip it); the rest is the
/// fixed search body reconstructed from GX Works3 captures. Only the subheader is certain; the
/// body, and whether the port is 5561 or 5562, want confirming against a live device.
const SEARCH: [u8; 20] = [
    0x57, 0x00, 0x00, 0x00, 0x11, 0x11, 0x07, 0x00, 0x00, 0xff,
    0xff, 0x03, 0x00, 0x01, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Send the search datagram and read the CPU model out of the first reply.
pub fn melsoft(ip: Ipv4Addr, f: &mut Found) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
    if sock.set_read_timeout(Some(Duration::from_secs(2))).is_err() {
        return;
    }
    let dst = SocketAddr::new(IpAddr::V4(ip), PORT);
    if sock.send_to(&SEARCH, dst).is_err() {
        return;
    }
    // The CPU answers from its own address; the reply embeds the model name, its IP and MAC.
    let mut buf = [0u8; 1500];
    let Ok((n, _)) = sock.recv_from(&mut buf) else { return };
    if let Some(model) = model(&buf[..n]) {
        // Firmware is not in the discovery reply, so leave it empty.
        f.add("melsoft", "Mitsubishi", &model, "");
    }
}

/// The highest-scoring model-looking token in the reply, or none. Tolerant of the exact frame:
/// it scans every printable field rather than reading fixed offsets.
fn model(reply: &[u8]) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for t in tokens(reply) {
        let s = score(&t);
        if s > 0 && best.as_ref().is_none_or(|(b, _)| s > *b) {
            best = Some((s, t));
        }
    }
    best.map(|(_, t)| t)
}

/// Runs of at least three bytes drawn from a MELSEC model's alphabet (A-Z, 0-9, '-'). Lower case
/// is left out on purpose: a model name is upper case, a user's station label often is not.
fn tokens(reply: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for &b in reply {
        if b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' {
            cur.push(b as char);
        } else if cur.len() >= 3 {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 3 {
        out.push(cur);
    }
    out
}

/// How much a token looks like a MELSEC model, zero when it does not. A CPU carries "CPU"
/// ("R04CPU", "Q03UDVCPU", "L26CPU-BT"); iQ-F is "FX5…"; a bare iQ-R/Q/L model is a letter then a
/// digit ("R120", "Q26…"); an Ethernet module is "RJ/QJ/LJ…" ("RJ71EN71", "QJ71E71").
fn score(t: &str) -> u32 {
    let b = t.as_bytes();
    if b.len() < 3 {
        return 0;
    }
    let has_digit = b.iter().any(u8::is_ascii_digit);
    if t.contains("CPU") {
        return 100 + b.len() as u32;
    }
    if t.starts_with("FX") && has_digit {
        return 80;
    }
    if matches!(b[0], b'R' | b'Q' | b'L') && b[1].is_ascii_digit() {
        return 70;
    }
    if matches!(t.get(..2), Some("RJ" | "QJ" | "LJ")) && has_digit {
        return 60;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reply shaped like the real one: header bytes, a 6-byte MAC and a 4-byte IP (both binary),
    /// the model in a null-padded field, and an upper-case station label that must not be mistaken
    /// for the model.
    fn reply(model: &str, mac: [u8; 6]) -> Vec<u8> {
        let mut r = vec![0xd7, 0x00, 0x00, 0x00, 0x11, 0x11, 0x07, 0x00];
        r.extend(mac);
        r.extend([192, 168, 3, 39]);
        let mut field = model.as_bytes().to_vec();
        field.resize(16, 0);
        r.extend(field);
        r.extend(b"\x00LINE1\x00");
        r
    }

    const MAC: [u8; 6] = [0x00, 0x26, 0x92, 0x1a, 0x2b, 0x3c];

    #[test]
    fn finds_the_model() {
        assert_eq!(model(&reply("R04CPU", MAC)), Some("R04CPU".into()));
        assert_eq!(model(&reply("FX5U", MAC)), Some("FX5U".into()));
        assert_eq!(model(&reply("Q03UDVCPU", MAC)), Some("Q03UDVCPU".into()));
        assert_eq!(model(&reply("RJ71EN71", MAC)), Some("RJ71EN71".into()));
    }

    #[test]
    fn ignores_non_models() {
        // A label and an all-digit version, no model: nothing is returned rather than a guess.
        assert_eq!(model(b"\x00LINE1\x00\x000557\x00"), None);
    }

    #[test]
    fn cut_replies_do_not_panic() {
        let full = reply("R04CPU", MAC);
        for n in 0..full.len() {
            model(&full[..n]);
        }
    }
}
