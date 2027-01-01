// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The identification request of three OT protocols. Each is the one its standard or vendor
//! defines for reading what a module is; none reads or writes process data.

use std::io::Read;
use std::net::Ipv4Addr;

use super::{ask, tcp, Found};

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
}

/// S7 "module identification" (SZL 0x0011): order number and firmware.
pub fn s7(ip: Ipv4Addr, port: u16, f: &mut Found) {
    // S7-300 CPUs sit in slot 2, S7-1200/1500 in slot 1 (or 0).
    for slot in [2u8, 1, 0] {
        let Some(mut s) = tcp(ip, port) else { return };
        let cotp = [3, 0, 0, 22, 17, 0xe0, 0, 0, 0, 1, 0, 0xc1, 2, 1, 0, 0xc2, 2, 1, slot, 0xc0, 1, 0x0a];
        if ask(&mut s, &cotp).is_none_or(|r| r.get(5) != Some(&0xd0)) {
            continue;
        }
        let setup = [3, 0, 0, 25, 2, 0xf0, 0x80, 0x32, 1, 0, 0, 0, 1, 0, 8, 0, 0, 0xf0, 0, 0, 1, 0, 1, 1, 0xe0];
        if ask(&mut s, &setup).is_none_or(|r| r.get(7) != Some(&0x32)) {
            continue;
        }
        let szl = [3, 0, 0, 33, 2, 0xf0, 0x80, 0x32, 7, 0, 0, 0, 2, 0, 8, 0, 8, 0, 1, 0x12, 4, 0x11, 0x44, 1, 0, 0xff, 9, 0, 4, 0, 0x11, 0, 0];
        let Some(r) = ask(&mut s, &szl) else { continue };
        let (order, fw) = s7_records(&r);
        if !order.is_empty() {
            f.add("s7", "Siemens", &order, &fw);
            // SZL 0x001C (component identification): read the module serial number (index 5).
            // Same request as 0x0011 with the SZL-ID low byte changed; a failure just skips serial.
            let mut szlc = szl;
            szlc[30] = 0x1c;
            if let Some(rc) = ask(&mut s, &szlc) {
                if let Some(serial) = s7_component(&rc, 5) {
                    if f.serial.is_empty() {
                        f.serial = serial;
                    }
                }
            }
            return;
        }
    }
}

/// SZL 0x001C (component identification) holds one string per index: 1 = automation-system name,
/// 2 = module name, 4 = copyright, 5 = serial number, 7 = module type name. The record length is
/// read from the SZL header (it differs from 0x0011), so the fields are not assumed to be 28 bytes.
fn s7_component(r: &[u8], index: u16) -> Option<String> {
    // Same header as s7_records: LENTHDR (one record's length) at 37, record count N at 39,
    // records from 41. Each record is index (2) then the value.
    let rec = u16::from_be_bytes([*r.get(37)?, *r.get(38)?]) as usize;
    let n = u16::from_be_bytes([*r.get(39)?, *r.get(40)?]) as usize;
    if rec < 3 {
        return None;
    }
    for c in r.get(41..)?.chunks_exact(rec).take(n.min(64)) {
        if u16::from_be_bytes([c[0], c[1]]) == index {
            return Some(text(&c[2..rec]));
        }
    }
    None
}

/// Header, then records of 28 bytes: index, order number (20), type, version (4). Index 1 is the
/// module, 7 its firmware, whose version is 'V' and three numbers.
fn s7_records(r: &[u8]) -> (String, String) {
    let (mut order, mut fw) = (String::new(), String::new());
    // TPKT 4, COTP 3, S7 header 10, parameters 12, return code and size 4, SZL id/index/length/count 8.
    for c in r.get(41..).unwrap_or_default().chunks_exact(28) {
        match u16::from_be_bytes([c[0], c[1]]) {
            1 => order = text(&c[2..22]),
            7 if c[24] == b'V' => fw = format!("V{}.{}.{}", c[25], c[26], c[27]),
            _ => {}
        }
    }
    (order, fw)
}

/// Modbus function 43/14, Read Device Identification: vendor, product code and revision (the
/// basic objects), then product name, model name and the user-assigned application name (the
/// regular objects) where the device offers them.
pub fn modbus(ip: Ipv4Addr, port: u16, f: &mut Found) {
    // Basic read (conformity 1) from object 0: 0 VendorName, 1 ProductCode, 2 Revision.
    let mut o = modbus_id(ip, port, 1, 0);
    if o.is_empty() {
        return;
    }
    // Regular read (conformity 2) from object 3: 3 VendorUrl, 4 ProductName, 5 ModelName,
    // 6 UserApplicationName. Run on a fresh connection (OT gear takes one at a time); an
    // exception or silence just leaves these objects out.
    for kv in modbus_id(ip, port, 2, 3) {
        if !o.iter().any(|x| x.0 == kv.0) {
            o.push(kv);
        }
    }
    let get = |i: u8| o.iter().find(|x| x.0 == i).map_or("", |x| x.1.as_str());
    // ModelName (5) is the cleanest model, then ProductName (4), then the bare ProductCode (1).
    f.add("modbus", get(0), prefer(&o, &[5, 4, 1]), get(2));
    // The operator-assigned application/station name, where nothing more specific named the device.
    let app = get(6);
    if f.name.is_empty() && !app.is_empty() {
        f.name = super::tidy(app);
    }
}

/// One Read-Device-Identification request (conformity `code`, starting at object `start`).
fn modbus_id(ip: Ipv4Addr, port: u16, code: u8, start: u8) -> Vec<(u8, String)> {
    let Some(mut s) = tcp(ip, port) else { return vec![] };
    let Some(r) = ask(&mut s, &[0, 1, 0, 0, 0, 5, 0xff, 0x2b, 0x0e, code, start]) else { return vec![] };
    modbus_objects(&r)
}

/// The first non-empty object value among `ids`, in order.
fn prefer<'a>(o: &'a [(u8, String)], ids: &[u8]) -> &'a str {
    ids.iter().find_map(|&i| o.iter().find(|x| x.0 == i).filter(|x| !x.1.is_empty())).map_or("", |x| x.1.as_str())
}

/// Whether an OUI-registry or Modbus vendor name is Schneider's, under any of its brands.
pub fn is_schneider(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["schneider", "telemecanique", "modicon", "square d"].iter().any(|k| n.contains(k))
}

/// Schneider UMAS over Modbus/TCP (function 0x5A), READ_ID: confirms a Schneider controller and
/// that its programming protocol is reachable from here. Whether an application password is set is
/// NOT tested: a protected controller answers READ_ID too. Run only once the device already looks
/// like Schneider, never against an arbitrary Modbus device.
pub fn umas(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let Some(mut s) = tcp(ip, port) else { return };
    // MBAP (unit 0xff) + 0x5A (UMAS) + pairing key 0x00 + UMAS function 0x02 (READ_ID).
    let Some(r) = ask(&mut s, &[0, 1, 0, 0, 0, 4, 0xff, 0x5a, 0x00, 0x02]) else { return };
    if !umas_ok(&r) {
        return;
    }
    f.add("umas", "Schneider Electric", "", "");
    if !f.sources.contains(&"umas") {
        f.sources.push("umas");
    }
    f.weak(
        "umas-reachable",
        "medium",
        "The controller's programming protocol (Schneider UMAS, port 502) can be reached from this network. Whether an application password protects it was not tested. Check that one is set, and limit who can reach port 502.".into(),
    );
    // Model and firmware come from Modbus identification: UMAS's layout needs a real capture.
}

/// A UMAS success: function 0x5A, the pairing key, then status 0xFE (0xFD is an error, and a
/// Modbus exception has function 0xDA).
fn umas_ok(r: &[u8]) -> bool {
    r.get(7) == Some(&0x5a) && r.get(9) == Some(&0xfe)
}

fn modbus_objects(r: &[u8]) -> Vec<(u8, String)> {
    let mut out = vec![];
    if r.get(7..9) != Some(&[0x2b, 0x0e]) {
        return out;
    }
    let mut at = 14;
    for _ in 0..r.get(13).copied().unwrap_or(0) {
        let Some(&[id, len]) = r.get(at..at + 2) else { break };
        let Some(v) = r.get(at + 2..at + 2 + len as usize) else { break };
        out.push((id, text(v)));
        at += 2 + len as usize;
    }
    out
}

/// EtherNet/IP ListIdentity: the whole CIP Identity object — vendor, device type, product code,
/// revision, serial number and product name (pycomm3's `ListIdentity` / Identity-object reads).
pub fn enip(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let Some(mut s) = tcp(ip, port) else { return };
    let mut req = [0u8; 24];
    req[0] = 0x63;
    let Some(mut r) = ask(&mut s, &req) else { return };
    // Some answer the header and the identity in two parts.
    if r.len() < 63 {
        let mut b = [0; 1024];
        if let Ok(n) = s.read(&mut b) {
            r.extend(&b[..n]);
        }
    }
    if let Some(id) = enip_identity(&r) {
        // The product name carries the catalog ("1756-L83E/B"); where a device omits it, fall back
        // to its CIP device-profile so the row still says what kind of thing it is.
        let model = if id.name.is_empty() { cip_device_type(id.device_type).to_string() } else { id.name.clone() };
        f.add("ethernet-ip", cip_vendor(id.vendor), &model, &id.revision);
        // Serial number: the controller's own, reported as Rockwell tools show it (8 hex digits).
        if f.serial.is_empty() && id.serial != 0 {
            f.serial = format!("{:08X}", id.serial);
        }
    }
}

/// Maker from an EtherNet/IP CIP Identity Vendor ID (the ODVA registry, the few met in the field).
/// Honeywell (3) covers the ControlEdge PLC/RTU/900 family: a ControlEdge controller with its
/// EtherNet/IP Server enabled answers List/Request Identity with this id and its own product name,
/// so the device names its own model and we supply the maker. OPC UA (opcua.rs) catches the same
/// controllers by their application description, the ControlEdge's primary interface.
fn cip_vendor(id: u16) -> &'static str {
    match id {
        1 => "Rockwell Automation",
        2 => "Namco Controls",
        3 => "Honeywell",
        4 => "Parker Hannifin",
        _ => "",
    }
}

/// The CIP device profile (Identity object "Device Type"), for the well-established ODVA profiles.
/// Used only as a model fallback when a device gives no product name, so an unlisted code is
/// harmless (it simply adds nothing).
fn cip_device_type(id: u16) -> &'static str {
    match id {
        0x00 => "generic device",
        0x02 => "AC drive",
        0x07 => "discrete I/O",
        0x0c => "communications adapter",
        0x0e => "programmable logic controller",
        0x18 => "human-machine interface",
        0x2b => "embedded component",
        _ => "",
    }
}

/// The parsed CIP Identity object from a List Identity reply.
struct CipIdentity {
    vendor: u16,
    device_type: u16,
    revision: String,
    serial: u32,
    name: String,
}

fn enip_identity(r: &[u8]) -> Option<CipIdentity> {
    let n = |i: usize| Some(u16::from_le_bytes([*r.get(i)?, *r.get(i + 1)?]));
    if r.first() != Some(&0x63) || n(26)? != 0x0c {
        return None;
    }
    // Encap header 24, item count 2, item type 2, item length 2, protocol 2, socket address 16,
    // then the Identity object: vendor(2) device_type(2) product_code(2) revision(2) status(2)
    // serial(4) name_len(1) name(n) state(1).
    let vendor = n(48)?;
    let device_type = n(50)?;
    let (major, minor) = (*r.get(54)?, *r.get(55)?);
    let serial = u32::from_le_bytes([*r.get(58)?, *r.get(59)?, *r.get(60)?, *r.get(61)?]);
    let len = *r.get(62)? as usize;
    // "1756-L83E/B" or "1769-L33ER/A LOGIX5333ER"
    let name = text(r.get(63..63 + len)?);
    Some(CipIdentity { vendor, device_type, revision: format!("{major}.{minor:03}"), serial, name })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn s7_answer() -> Vec<u8> {
        let mut r = vec![0; 41];
        for (i, order, v) in [(1u16, "6ES7 511-1AK02-0AB0 ", [0, 3, 0, 0]), (6, "6ES7 511-1AK02-0AB0 ", [0, 3, 0, 0]), (7, "Boot Loader          ", [b'V', 2, 8, 1])] {
            r.extend(i.to_be_bytes());
            r.extend(&order.as_bytes()[..20]);
            r.extend([0, 0]);
            r.extend(v);
        }
        r[3] = r.len() as u8;
        r
    }
    pub fn modbus_answer() -> Vec<u8> {
        let mut r = vec![0, 1, 0, 0, 0, 0, 0xff, 0x2b, 0x0e, 1, 1, 0, 0, 3];
        for (i, v) in [(0u8, "Schneider Electric"), (1, "BMX P34 2020"), (2, "v2.9")] {
            r.extend([i, v.len() as u8]);
            r.extend(v.as_bytes());
        }
        r
    }
    /// A regular (conformity 2) RDI answer carrying product name, model name and the
    /// user-assigned application name (objects 4, 5, 6).
    pub fn modbus_answer_ext() -> Vec<u8> {
        let mut r = vec![0, 1, 0, 0, 0, 0, 0xff, 0x2b, 0x0e, 2, 1, 0, 0, 3];
        for (i, v) in [(4u8, "Modicon M340"), (5, "BMXP342020"), (6, "Line7_Packer")] {
            r.extend([i, v.len() as u8]);
            r.extend(v.as_bytes());
        }
        r
    }

    #[test]
    fn reads_extended_modbus_identity() {
        let o = modbus_objects(&modbus_answer_ext());
        let get = |i: u8| o.iter().find(|x| x.0 == i).map_or("", |x| x.1.as_str());
        assert_eq!(get(4), "Modicon M340");
        assert_eq!(get(5), "BMXP342020");
        assert_eq!(get(6), "Line7_Packer");
    }

    #[test]
    fn model_prefers_model_name_then_product_name_then_code() {
        let o = modbus_objects(&modbus_answer_ext());
        assert_eq!(prefer(&o, &[5, 4, 1]), "BMXP342020"); // ModelName wins
        assert_eq!(prefer(&o, &[1, 4, 5]), "Modicon M340"); // ProductName when no code present
        assert_eq!(prefer(&o, &[99]), ""); // nothing matches
    }

    #[test]
    fn schneider_is_recognised_by_any_brand_name() {
        assert!(is_schneider("Schneider Automation")); // the IEEE name for OUI 00:00:54
        assert!(is_schneider("schneider electric"));
        assert!(is_schneider("Telemecanique"));
        assert!(is_schneider("Modicon"));
        assert!(is_schneider("Square D"));
        assert!(!is_schneider("Siemens AG"));
        assert!(!is_schneider(""));
    }

    #[test]
    fn only_a_umas_success_counts() {
        assert!(umas_ok(&[0, 1, 0, 0, 0, 5, 0xff, 0x5a, 0, 0xfe, 1]));
        assert!(!umas_ok(&[0, 1, 0, 0, 0, 5, 0xff, 0x5a, 0, 0xfd, 1])); // UMAS error
        assert!(!umas_ok(&[0, 1, 0, 0, 0, 3, 0xff, 0xda, 1])); // Modbus exception
        assert!(!umas_ok(&[]));
    }

    pub fn enip_answer() -> Vec<u8> {
        let name = b"1756-L83E/B";
        let mut r = vec![0; 63];
        (r[0], r[24], r[26]) = (0x63, 1, 0x0c);
        // Rockwell (1), device type 0x0e (PLC), revision 33.011, serial 0x00A1B2C3.
        (r[48], r[50], r[54], r[55], r[62]) = (1, 0x0e, 33, 11, name.len() as u8);
        r[58..62].copy_from_slice(&0x00A1B2C3u32.to_le_bytes());
        r.extend(name);
        r
    }

    /// SZL 0x001C: header (41), then 34-byte records of index (2) + a 32-byte string.
    pub fn s7_component_answer() -> Vec<u8> {
        let mut r = vec![0; 41];
        r[37] = 0;
        r[38] = 34; // LENTHDR: one record is 34 bytes
        r[40] = 3; // three records
        for (i, v) in [(1u16, "S7-1500 station_1"), (5, "S C-X4U284992018"), (7, "6ES7 511-1AK02-0AB0")] {
            r.extend(i.to_be_bytes());
            let mut field = v.as_bytes().to_vec();
            field.resize(32, 0);
            r.extend(field);
        }
        r
    }

    #[test]
    fn reads_the_three() {
        assert_eq!(s7_records(&s7_answer()), ("6ES7 511-1AK02-0AB0".into(), "V2.8.1".into()));
        assert_eq!(s7_component(&s7_component_answer(), 5), Some("S C-X4U284992018".into()));
        assert_eq!(s7_component(&s7_component_answer(), 7), Some("6ES7 511-1AK02-0AB0".into()));
        assert_eq!(modbus_objects(&modbus_answer())[1..], [(1, "BMX P34 2020".to_string()), (2, "v2.9".to_string())]);
        let id = enip_identity(&enip_answer()).expect("identity");
        assert_eq!((id.vendor, id.name.as_str(), id.revision.as_str(), id.serial), (1, "1756-L83E/B", "33.011", 0x00A1B2C3));
    }

    #[test]
    fn enriches_a_rockwell_controllogix() {
        let id = enip_identity(&enip_answer()).expect("identity");
        assert_eq!(cip_vendor(id.vendor), "Rockwell Automation");
        assert_eq!(cip_device_type(id.device_type), "programmable logic controller");
        let mut f = super::Found::default();
        f.add("ethernet-ip", cip_vendor(id.vendor), &id.name, &id.revision);
        if f.serial.is_empty() && id.serial != 0 {
            f.serial = format!("{:08X}", id.serial);
        }
        assert_eq!((f.maker.as_str(), f.model.as_str(), f.firmware.as_str(), f.serial.as_str()),
            ("Rockwell Automation", "1756-L83E/B", "33.011", "00A1B2C3"));
    }

    #[test]
    fn falls_back_to_device_profile_when_unnamed() {
        // A device that answers List Identity with no product name still gets a kind from its
        // CIP device profile (here a Rockwell communications adapter).
        let mut r = vec![0u8; 63];
        (r[0], r[24], r[26]) = (0x63, 1, 0x0c);
        (r[48], r[50]) = (1, 0x0c); // Rockwell, comms adapter; name length byte (62) stays 0
        let id = enip_identity(&r).expect("identity");
        assert_eq!(id.name, "");
        assert_eq!(cip_device_type(id.device_type), "communications adapter");
    }

    /// A List Identity answer from a Honeywell ControlEdge controller (CIP Vendor ID 3).
    fn honeywell_enip_answer() -> Vec<u8> {
        let name = b"ControlEdge 900";
        let mut r = vec![0; 63];
        (r[0], r[24], r[26]) = (0x63, 1, 0x0c);
        (r[48], r[54], r[55], r[62]) = (3, 5, 2, name.len() as u8);
        r.extend(name);
        r
    }

    #[test]
    fn reads_a_honeywell_controledge() {
        assert_eq!(cip_vendor(3), "Honeywell");
        assert_eq!(cip_vendor(1), "Rockwell Automation");
        assert_eq!(cip_vendor(9999), "");
        let id = enip_identity(&honeywell_enip_answer()).expect("identity");
        assert_eq!(id.vendor, 3);
        assert_eq!(id.name, "ControlEdge 900");
        assert_eq!(id.revision, "5.002");
        let mut f = super::Found::default();
        f.add("ethernet-ip", cip_vendor(id.vendor), &id.name, &id.revision);
        assert_eq!(f.maker, "Honeywell");
        assert_eq!(f.model, "ControlEdge 900");
        assert!(f.sources.contains(&"ethernet-ip"));
    }

    #[test]
    fn cut_answers_do_not_panic() {
        for full in [s7_answer(), modbus_answer(), enip_answer(), honeywell_enip_answer(), s7_component_answer()] {
            for n in 0..full.len() {
                s7_records(&full[..n]);
                s7_component(&full[..n], 5);
                modbus_objects(&full[..n]);
                enip_identity(&full[..n]);
            }
        }
    }
}
