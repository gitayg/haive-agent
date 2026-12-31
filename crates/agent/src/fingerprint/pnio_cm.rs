// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! PROFINET IO Context Manager (PNIO-CM): the device's real identity read with a DCE/RPC
//! connectionless (type 4) request to UDP 34964. One Read Implicit (IODReadReq) for Index 0xAFF0
//! reads the I&M0 (Identification & Maintenance 0) record: VendorID, OrderID, SerialNumber,
//! HardwareRevision, SoftwareRevision and the revision/profile fields. It reads only what the
//! device says it is, never process data. `parse_im0` is pure and parses one IODReadRes answer.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

/// PROFINET IO Device interface / Context Manager (dea00001-6c97-11d1-8271-00a02442df7d), as an
/// NDR (little-endian) UUID: the first three fields are byte-swapped, the node is kept as-is.
const DEVICE_INTERFACE: [u8; 16] =
    [0x01, 0x00, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11, 0x82, 0x71, 0x00, 0xa0, 0x24, 0x42, 0xdf, 0x7d];

/// The request's object UUID base (dea00000-6c97-11d1-8271-…); the node normally carries the
/// device instance, which an implicit read does not know, so it is left zero.
const OBJECT_UUID: [u8; 16] =
    [0x00, 0x00, 0xa0, 0xde, 0x97, 0x6c, 0xd1, 0x11, 0x82, 0x71, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

const PORT: u16 = 34964;
const INDEX_IM0: u16 = 0xAFF0;
const BLOCK_IM0: u16 = 0x0020;

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
}

/// A handful of PROFINET vendor numbers worth a name; blank for the rest, as the hub maps the id.
fn vendor_name(id: u16) -> &'static str {
    match id {
        0x002A => "Siemens",
        _ => "",
    }
}

/// What a PROFINET device says of itself in its I&M0 record.
#[derive(Debug, Clone)]
pub struct Im0 {
    pub vendor_id: u16,
    pub order_id: String,
    pub serial_number: String,
    // Parsed and ready; the hub has no slot for a hardware revision yet.
    #[allow(dead_code)]
    pub hardware_revision: u16,
    pub software_revision: String,
}

/// Read I&M0 over PNIO-CM and record the device's model and firmware.
pub fn pnio_cm(ip: Ipv4Addr, f: &mut super::Found) {
    let Some(res) = query(ip) else { return };
    if let Some(m) = parse_im0(&res) {
        f.add("profinet-io", vendor_name(m.vendor_id), &m.order_id, &m.software_revision);
        if f.serial.is_empty() && !m.serial_number.is_empty() {
            f.serial = m.serial_number.clone();
        }
    }
}

/// One Read Implicit request, one answer of at most 4 KB. Our own UDP socket, ~2s read timeout.
fn query(ip: Ipv4Addr) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    sock.send_to(&read_implicit_request(INDEX_IM0, 0xFFFF), (ip, PORT)).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = sock.recv(&mut buf).ok().filter(|n| *n > 0)?;
    buf.truncate(n);
    Some(buf)
}

/// A DCE/RPC connectionless (type 4) REQUEST PDU to the Context Manager, opnum 2 (Read Implicit),
/// carrying an IODReadReq for `index` (API 0, slot 0, subslot 1). The RPC wrapper is NDR
/// little-endian; the PROFINET blocks inside are big-endian, as the standard fixes them.
fn read_implicit_request(index: u16, record_len: u32) -> Vec<u8> {
    // ── IODReadReqHeader block: 64 bytes, PROFINET fields big-endian ──
    let mut block = Vec::with_capacity(64);
    block.extend(0x0009u16.to_be_bytes()); // BlockType: IODReadReqHeader
    block.extend(0x003Cu16.to_be_bytes()); // BlockLength: 60 (bytes after this field)
    block.extend([0x01, 0x00]); // BlockVersion 1.0
    block.extend(0u16.to_be_bytes()); // SeqNumber
    block.extend([0u8; 16]); // ARUUID: zero for an implicit read (no established AR)
    block.extend(0u32.to_be_bytes()); // API 0
    block.extend(0u16.to_be_bytes()); // SlotNumber 0
    block.extend(1u16.to_be_bytes()); // SubslotNumber 1
    block.extend(0u16.to_be_bytes()); // Padding
    block.extend(index.to_be_bytes()); // Index (0xAFF0 = I&M0)
    block.extend(record_len.to_be_bytes()); // RecordDataLength (how much to read back)
    block.extend([0u8; 24]); // RWPadding → 64 bytes total

    // ── NDR argument header (little-endian), 20 bytes: a conformant array of the block bytes ──
    let args = block.len() as u32; // 64
    let mut body = Vec::with_capacity(20 + block.len());
    body.extend(args.to_le_bytes()); // ArgsMaximum
    body.extend(args.to_le_bytes()); // ArgsLength
    body.extend(args.to_le_bytes()); // MaximumCount
    body.extend(0u32.to_le_bytes()); // Offset
    body.extend(args.to_le_bytes()); // ActualCount
    body.extend_from_slice(&block);

    // ── DCE/RPC connectionless header: 80 bytes ──
    let mut pdu = Vec::with_capacity(80 + body.len());
    pdu.push(4); // rpc_vers = 4 (connectionless)
    pdu.push(0); // ptype = 0 (request)
    pdu.push(0x20); // flags1: idempotent
    pdu.push(0x00); // flags2
    pdu.extend([0x10, 0x00, 0x00]); // drep: little-endian integers, ASCII, IEEE float
    pdu.push(0x00); // serial_hi
    pdu.extend(OBJECT_UUID); // object UUID
    pdu.extend(DEVICE_INTERFACE); // interface UUID (Device / Context Manager)
    pdu.extend(activity_uuid()); // activity UUID (unique per client run)
    pdu.extend(0u32.to_le_bytes()); // server boot time
    pdu.extend(1u32.to_le_bytes()); // interface version 1.0
    pdu.extend(0u32.to_le_bytes()); // sequence number
    pdu.extend(2u16.to_le_bytes()); // opnum = 2 (Read Implicit)
    pdu.extend(0xFFFFu16.to_le_bytes()); // interface hint
    pdu.extend(0xFFFFu16.to_le_bytes()); // activity hint
    pdu.extend((body.len() as u16).to_le_bytes()); // body length
    pdu.extend(0u16.to_le_bytes()); // fragment number
    pdu.push(0); // auth protocol: none
    pdu.push(0); // serial_lo
    pdu.extend_from_slice(&body);
    pdu
}

/// A per-run activity UUID. No RNG dependency: seed from the clock and set the version/variant bits.
fn activity_uuid() -> [u8; 16] {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x1234_5678_9abc_def0);
    let mut u = [0u8; 16];
    u[..8].copy_from_slice(&n.to_le_bytes());
    u[8..].copy_from_slice(&n.rotate_left(29).to_le_bytes());
    u[6] = (u[6] & 0x0f) | 0x40; // version 4
    u[8] = (u[8] & 0x3f) | 0x80; // DCE variant
    u
}

/// Find the I&M0 BlockHeader (type 0x0020, BlockVersionHigh 0x01) anywhere past the DCE/RPC and
/// PROFINET read-response headers, then read the fixed I&M0 fields that follow it. All I&M0
/// multi-byte integers are big-endian. Short or truncated answers yield `None`, never a panic.
fn parse_im0(buf: &[u8]) -> Option<Im0> {
    let [th, tl] = BLOCK_IM0.to_be_bytes();
    let at = (0..buf.len().saturating_sub(5)).find(|&i| buf[i] == th && buf[i + 1] == tl && buf[i + 4] == 0x01)?;
    let d = buf.get(at + 6..)?; // past BlockType(2) BlockLength(2) BlockVersion(2)
    let be16 = |o: usize| Some(u16::from_be_bytes([*d.get(o)?, *d.get(o + 1)?]));

    let vendor_id = be16(0)?; // VendorIDHigh/Low
    let order_id = text(d.get(2..22)?); // OrderID, 20-byte ASCII
    let serial_number = text(d.get(22..38)?); // IM_Serial_Number, 16-byte ASCII
    let hardware_revision = be16(38)?; // IM_Hardware_Revision
    let sw = d.get(40..44)?; // IM_Software_Revision: prefix char + 3 numbers
    let software_revision = format!("{} {}.{}.{}", sw[0] as char, sw[1], sw[2], sw[3]);
    // IM_Revision_Counter, Profile_ID, Profile_Specific_Type, Version and Supported follow; the
    // hub does not need them for the model and firmware.
    Some(Im0 { vendor_id, order_id, serial_number, hardware_revision, software_revision })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic IODReadRes: a stand-in DCE/RPC + IODReadResHeader (no 0x0020 marker, so the
    /// parser must skip it), then a Siemens I&M0 block.
    fn im0_answer() -> Vec<u8> {
        let mut r = vec![0u8; 80]; // DCE/RPC CL response header, zeroed
        (r[0], r[1]) = (0x04, 0x02); // rpc_vers 4, ptype 2 (response)
        r.extend([0u8; 20]); // NDR argument header
        let mut res_hdr = vec![0u8; 64]; // IODReadResHeader (block type 0x8009), zeroed body
        (res_hdr[0], res_hdr[1], res_hdr[4], res_hdr[5]) = (0x80, 0x09, 0x01, 0x00);
        r.extend(res_hdr);

        // ── I&M0 block ──
        r.extend([0x00, 0x20]); // BlockType 0x0020
        r.extend([0x00, 0x38]); // BlockLength 56
        r.extend([0x01, 0x00]); // BlockVersion 1.0
        r.extend([0x00, 0x2A]); // VendorID 0x002A (Siemens)
        r.extend(ascii(b"6ES7 511-1AK02-0AB0", 20)); // OrderID
        r.extend(ascii(b"PLC-00-1A2B3C", 16)); // IM_Serial_Number
        r.extend([0x00, 0x03]); // IM_Hardware_Revision = 3
        r.extend([b'V', 2, 9, 2]); // IM_Software_Revision "V 2.9.2"
        r.extend([0x00, 0x00]); // IM_Revision_Counter
        r.extend([0x00, 0x00]); // IM_Profile_ID
        r.extend([0x00, 0x00]); // IM_Profile_Specific_Type
        r.extend([0x01, 0x00]); // IM_Version
        r.extend([0x00, 0x1E]); // IM_Supported
        r
    }

    /// `s` right-padded with spaces to `n` bytes, as PROFINET stores its ASCII fields.
    fn ascii(s: &[u8], n: usize) -> Vec<u8> {
        let mut b = vec![b' '; n];
        b[..s.len()].copy_from_slice(s);
        b
    }

    #[test]
    fn parses_siemens_im0() {
        let m = parse_im0(&im0_answer()).expect("I&M0 should parse");
        assert_eq!(m.vendor_id, 0x002A);
        assert_eq!(vendor_name(m.vendor_id), "Siemens");
        assert_eq!(m.order_id, "6ES7 511-1AK02-0AB0");
        assert_eq!(m.serial_number, "PLC-00-1A2B3C");
        assert_eq!(m.hardware_revision, 3);
        assert_eq!(m.software_revision, "V 2.9.2");
    }

    #[test]
    fn a_request_is_well_formed() {
        let req = read_implicit_request(INDEX_IM0, 0xFFFF);
        assert_eq!(req.len(), 80 + 20 + 64); // RPC header + NDR header + IODReadReqHeader
        assert_eq!(&req[..2], &[4, 0]); // version 4, request
        assert_eq!(&req[24..40], &DEVICE_INTERFACE); // Context Manager interface UUID
        assert_eq!(&req[68..70], &[2, 0]); // opnum 2, little-endian
        assert_eq!(&req[100..104], &[0x00, 0x09, 0x00, 0x3C]); // IODReadReqHeader block
        assert_eq!(&req[134..136], &INDEX_IM0.to_be_bytes()); // Index 0xAFF0 inside the block
    }

    #[test]
    fn short_answers_do_not_panic() {
        let full = im0_answer();
        for n in 0..=full.len() {
            let _ = parse_im0(&full[..n]);
        }
        assert!(parse_im0(&[]).is_none());
    }
}
