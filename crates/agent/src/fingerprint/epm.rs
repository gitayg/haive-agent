// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! DCE/RPC endpoint mapper (MSRPC, TCP 135). Binds the EPM interface and runs one ept_lookup to
//! list the RPC interfaces a Windows host has registered; their annotations name its services
//! (e.g. "MSSQLServer") and each tower carries the interface UUID. Read-only: only the lookup.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};

use super::{tcp, Found};

/// Bind EPM, run one ept_lookup page, and name the host from its annotations.
pub fn epm(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let Some(mut s) = tcp(ip, port) else { return };
    // BIND the Endpoint Mapper interface; the answer must be a BIND_ACK (ptype 12).
    if s.write_all(&bind()).is_err() {
        return;
    }
    let Some((12, _, _, _)) = read_pdu(&mut s) else { return };
    // ept_lookup, RPC_C_EP_ALL_ELTS, one page of ~50 entries.
    if s.write_all(&lookup()).is_err() {
        return;
    }
    let Some(stub) = read_response(&mut s) else { return };
    let (anns, uuids) = parse(&stub);
    let d = descriptor(anns, &uuids);
    if !d.is_empty() {
        // EPM gives host/service identity, not a maker or firmware.
        f.add("dce-rpc", "", &d, "");
    }
}

/// Connection-oriented BIND (ptype 11): EPM interface v3.0 over NDR v2.0, little-endian.
fn bind() -> [u8; 72] {
    [
        // common header: v5.0, bind, FIRST|LAST, drep little-endian
        0x05, 0x00, 0x0b, 0x03, 0x10, 0x00, 0x00, 0x00,
        // frag_length 72, auth_length 0, call_id 1
        0x48, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        // max_xmit 5840, max_recv 5840, assoc_group 0
        0xd0, 0x16, 0xd0, 0x16, 0x00, 0x00, 0x00, 0x00,
        // n_context 1, reserved, reserved2
        0x01, 0x00, 0x00, 0x00,
        // p_cont_id 0, n_transfer_syn 1, reserved
        0x00, 0x00, 0x01, 0x00,
        // abstract syntax: EPM uuid e1af8308-5d1f-11c9-91a4-08002b14a0fa, version 3.0
        0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11,
        0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa,
        0x03, 0x00, 0x00, 0x00,
        // transfer syntax: NDR uuid 8a885d04-1ceb-11c9-9fe8-08002b104860, version 2.0
        0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
        0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
        0x02, 0x00, 0x00, 0x00,
    ]
}

/// ept_lookup REQUEST (ptype 0, opnum 2): inquiry RPC_C_EP_ALL_ELTS, null object/interface,
/// null entry handle, max_ents 50. Stub is 40 NDR bytes.
fn lookup() -> [u8; 64] {
    [
        // common header: v5.0, request, FIRST|LAST, drep little-endian
        0x05, 0x00, 0x00, 0x03, 0x10, 0x00, 0x00, 0x00,
        // frag_length 64, auth_length 0, call_id 2
        0x40, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        // alloc_hint 40, p_cont_id 0, opnum 2
        0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
        // inquiry_type 0 (all), object ptr null, interface ptr null, vers_option 0 (all)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // entry_handle: attributes (4) + uuid (16), all zero = null handle
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        // max_ents 50
        0x32, 0x00, 0x00, 0x00,
    ]
}

/// Read one PDU: (ptype, pfc_flags, auth_length, body-after-common-header). Body keeps any auth
/// trailer. None on a short or non-v5 header or a read that does not complete.
fn read_pdu(s: &mut TcpStream) -> Option<(u8, u8, usize, Vec<u8>)> {
    let mut hdr = [0u8; 16];
    s.read_exact(&mut hdr).ok()?;
    if hdr[0] != 5 {
        return None;
    }
    let frag = u16::from_le_bytes([hdr[8], hdr[9]]) as usize;
    let auth = u16::from_le_bytes([hdr[10], hdr[11]]) as usize;
    if frag < 16 {
        return None;
    }
    let mut body = vec![0u8; frag - 16];
    s.read_exact(&mut body).ok()?;
    Some((hdr[2], hdr[3], auth, body))
}

/// Reassemble the ept_lookup RESPONSE (ptype 2) stub across fragments, stopping at PFC_LAST_FRAG.
/// Each fragment's body is response header (8) + stub + auth trailer (auth_length).
fn read_response(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut stub = Vec::new();
    for _ in 0..32 {
        let (ptype, flags, auth, body) = read_pdu(s)?;
        if ptype != 2 {
            return None; // a FAULT or anything else: give up cleanly.
        }
        let end = body.len().checked_sub(auth).filter(|e| *e >= 8)?;
        stub.extend_from_slice(&body[8..end]);
        if flags & 0x02 != 0 || stub.len() > 1 << 20 {
            break;
        }
    }
    Some(stub)
}

/// Pull annotation strings and interface UUIDs out of an ept_lookup response stub.
///
/// Stub layout (NDR, little-endian): entry handle (20), num_ents (4), then the entries array as a
/// conformant-varying array — max_count (4), offset (4), actual_count (4) — followed by each
/// ept_entry_t: object uuid (16), tower referent (4), and the annotation as a varying char array
/// (offset (4), actual_count (4), chars). The tower (binding) blobs follow, deferred; floor 1 of a
/// tower holds the interface UUID, which we recover by scanning for its fixed prefix.
fn parse(stub: &[u8]) -> (Vec<String>, Vec<String>) {
    let (mut anns, mut uuids) = (Vec::new(), Vec::new());
    let le32 = |i: usize| -> Option<usize> {
        let b = stub.get(i..i + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };

    // num_ents at 20, array actual_count at 32; entries start at 36.
    let num = le32(20).unwrap_or(0).min(1000);
    let actual = le32(32).unwrap_or(0).min(num);
    let mut at = 36usize;
    for _ in 0..actual {
        // object uuid (16) + tower referent (4).
        if at + 20 > stub.len() {
            break;
        }
        at += 20;
        // annotation: offset (ignored) + actual_count + bytes (count includes the NUL).
        let (Some(_off), Some(cnt)) = (le32(at), le32(at + 4)) else { break };
        at += 8;
        let Some(end) = at.checked_add(cnt).filter(|e| *e <= stub.len()) else { break };
        let s = text(&stub[at..end]);
        if !s.is_empty() {
            anns.push(s);
        }
        // Next element's uuid is 4-byte aligned from the stub start.
        at = (end + 3) & !3;
    }

    // Tower floor 1 (interface): lhs_length 19 (0x13 0x00), protocol id 0x0D, then the 16-byte uuid.
    let mut i = 0;
    while i + 19 <= stub.len() {
        if stub[i] == 0x13 && stub[i + 1] == 0x00 && stub[i + 2] == 0x0d {
            let u = fmt_uuid(&stub[i + 3..i + 19]);
            if !uuids.contains(&u) {
                uuids.push(u);
            }
            i += 19;
        } else {
            i += 1;
        }
    }
    (anns, uuids)
}

/// The distinct annotations, most informative first; if none, the names of recognised interfaces.
fn descriptor(anns: Vec<String>, uuids: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for a in anns {
        if !parts.iter().any(|p| p.eq_ignore_ascii_case(&a)) {
            parts.push(a);
        }
    }
    if parts.is_empty() {
        for u in uuids {
            if let Some(name) = known(u) {
                if !parts.iter().any(|p| p == name) {
                    parts.push(name.to_string());
                }
            }
        }
    }
    parts.truncate(8);
    parts.join("; ")
}

/// A handful of well-known MSRPC interfaces, named where a host registers no annotation.
fn known(uuid: &str) -> Option<&'static str> {
    Some(match uuid {
        "e1af8308-5d1f-11c9-91a4-08002b14a0fa" => "RPC endpoint mapper",
        "12345778-1234-abcd-ef00-0123456789ab" => "LSA",
        "12345778-1234-abcd-ef00-0123456789ac" => "SAMR",
        "12345678-1234-abcd-ef00-0123456789ab" => "print spooler",
        "367abb81-9844-35f1-ad32-98f038001003" => "service control manager",
        "338cd001-2244-31f1-aaaa-900038001003" => "remote registry",
        _ => return None,
    })
}

/// 16 DCE wire bytes (first three fields little-endian) to the canonical lowercase form.
fn fmt_uuid(b: &[u8]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EPM: [u8; 16] = [0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa];
    // 12345778-1234-abcd-ef00-0123456789ac (SAMR) in DCE wire order.
    const SAMR: [u8; 16] = [0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xac];

    /// A synthetic ept_lookup RESPONSE stub: two entries with annotations, two towers each
    /// carrying a floor-1 interface UUID.
    fn response_stub() -> Vec<u8> {
        let mut s = Vec::new();
        s.extend([0u8; 20]); // entry handle
        s.extend(2u32.to_le_bytes()); // num_ents
        s.extend(50u32.to_le_bytes()); // array max_count
        s.extend(0u32.to_le_bytes()); // array offset
        s.extend(2u32.to_le_bytes()); // array actual_count
        for ann in ["MSSQLServer", "Messenger Service"] {
            s.extend([0u8; 16]); // object uuid
            s.extend(1u32.to_le_bytes()); // tower referent (non-null)
            s.extend(0u32.to_le_bytes()); // annotation offset
            let mut a = ann.as_bytes().to_vec();
            a.push(0); // NUL terminator, counted in the length
            s.extend((a.len() as u32).to_le_bytes());
            s.extend(&a);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        // Deferred towers: twr_t = max_count, tower_length, octet string (floors).
        for uuid in [EPM, SAMR] {
            let mut tower = Vec::new();
            tower.extend(5u16.to_le_bytes()); // floor count
            tower.extend(19u16.to_le_bytes()); // floor 1 lhs_length
            tower.push(0x0d); // protocol id: uuid-derived
            tower.extend(uuid); // interface uuid
            tower.extend(0u16.to_le_bytes()); // interface major version
            tower.extend(2u16.to_le_bytes()); // rhs_length
            tower.extend(0u16.to_le_bytes()); // interface minor version
            let len = tower.len() as u32;
            s.extend(len.to_le_bytes()); // conformance max_count
            s.extend(len.to_le_bytes()); // tower_length
            s.extend(&tower);
            while s.len() % 4 != 0 {
                s.push(0);
            }
        }
        s.extend(0u32.to_le_bytes()); // status
        s
    }

    #[test]
    fn extracts_annotations_and_interfaces() {
        let (anns, uuids) = parse(&response_stub());
        assert_eq!(anns, ["MSSQLServer", "Messenger Service"]);
        assert!(uuids.contains(&"e1af8308-5d1f-11c9-91a4-08002b14a0fa".to_string()));
        assert!(uuids.contains(&"12345778-1234-abcd-ef00-0123456789ac".to_string()));
        assert_eq!(descriptor(anns, &uuids), "MSSQLServer; Messenger Service");
    }

    #[test]
    fn names_known_interface_when_unannotated() {
        let (_, uuids) = parse(&response_stub());
        // With no annotations, fall back to recognised interface names.
        assert_eq!(descriptor(vec![], &uuids), "RPC endpoint mapper; SAMR");
    }

    #[test]
    fn cut_answers_do_not_panic() {
        let full = response_stub();
        for n in 0..=full.len() {
            let _ = parse(&full[..n]);
        }
    }
}
