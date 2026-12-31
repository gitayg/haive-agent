// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! BACnet/IP device identification. A Who-Is finds the device object, then confirmed ReadProperty
//! requests read its model, firmware and vendor. Over UDP 47808; only reads, never writes.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use super::Found;

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string()
}

/// Ask a device what it is: Who-Is for its object id and vendor, then ReadProperty for the rest.
pub fn bacnet(ip: Ipv4Addr, f: &mut Found) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
    if sock.set_read_timeout(Some(Duration::from_secs(2))).is_err() {
        return;
    }
    let dst = SocketAddr::new(IpAddr::V4(ip), 47808);
    let mut buf = [0u8; 1500];

    if sock.send_to(&who_is(), dst).is_err() {
        return;
    }
    let (instance, _vendor) = match recv(&sock, &mut buf).and_then(i_am) {
        Some(x) => x,
        None => return,
    };

    // model-name 70, firmware-revision 44, application-software-version 12, vendor-name 121,
    // object-name 77. Each is its own datagram; a missing or odd reply just drops that field.
    let mut got: BTreeMap<u32, String> = BTreeMap::new();
    for (i, prop) in [70u32, 44, 12, 121, 77].into_iter().enumerate() {
        if sock.send_to(&read_property_req(instance, prop, i as u8), dst).is_err() {
            continue;
        }
        if let Some((p, v)) = recv(&sock, &mut buf).and_then(read_property) {
            if !v.is_empty() {
                got.insert(p, v);
            }
        }
    }

    let get = |p: u32| got.get(&p).map(String::as_str).unwrap_or("");
    let firmware = if get(44).is_empty() { get(12) } else { get(44) };
    f.add("bacnet", get(121), get(70), firmware);
}

fn recv<'a>(sock: &UdpSocket, buf: &'a mut [u8]) -> Option<&'a [u8]> {
    let (n, _) = sock.recv_from(buf).ok()?;
    buf.get(..n)
}

// ───────────────────────── requests ─────────────────────────

/// Wrap an APDU in an NPDU (version 1) and a BVLC Original-Unicast-NPDU, filling in the length.
fn frame(apdu: &[u8], control: u8) -> Vec<u8> {
    let len = (4 + 2 + apdu.len()) as u16;
    let mut m = vec![0x81, 0x0A]; // BVLC: type BACnet/IP, function Original-Unicast-NPDU.
    m.extend(len.to_be_bytes());
    m.extend([0x01, control]); // NPDU: version 1, control.
    m.extend(apdu);
    m
}

/// Unconfirmed-request Who-Is (0x08), no device-instance range.
fn who_is() -> Vec<u8> {
    frame(&[0x10, 0x08], 0x00)
}

/// Confirmed-request ReadProperty (0x0C) of object (device, `instance`) for one property.
fn read_property_req(instance: u32, prop: u32, invoke: u8) -> Vec<u8> {
    // Object identifier: object type 8 (device) in the high 10 bits, instance in the low 22.
    let objid = (8u32 << 22) | (instance & 0x003F_FFFF);
    // PDU type 0 (confirmed, unsegmented); then max-segments 0 / max-APDU 5 (1476); invoke; service.
    let mut apdu = vec![0x00, 0x05, invoke, 0x0C];
    apdu.push(0x0C); // context tag 0, length 4: objectIdentifier.
    apdu.extend(objid.to_be_bytes());
    // context tag 1: propertyIdentifier (enumerated), one byte below 256, else two.
    if prop < 256 {
        apdu.extend([0x19, prop as u8]);
    } else {
        apdu.push(0x1A);
        apdu.extend((prop as u16).to_be_bytes());
    }
    frame(&apdu, 0x04) // NPDU control: expecting reply.
}

// ───────────────────────── replies ─────────────────────────

/// Skip the BVLC header and the NPDU (with any routing fields) to the APDU.
fn apdu(msg: &[u8]) -> Option<&[u8]> {
    if msg.first() != Some(&0x81) {
        return None;
    }
    let npdu = msg.get(4..)?; // BVLC is four bytes.
    let control = *npdu.get(1)?; // version, control.
    if control & 0x80 != 0 {
        return None; // A network-layer message carries no APDU.
    }
    let mut at = 2;
    if control & 0x20 != 0 {
        // Destination: DNET(2), DLEN(1), DADR(DLEN).
        at += 3 + *npdu.get(at + 2)? as usize;
    }
    if control & 0x08 != 0 {
        // Source: SNET(2), SLEN(1), SADR(SLEN).
        at += 3 + *npdu.get(at + 2)? as usize;
    }
    if control & 0x20 != 0 {
        at += 1; // Hop count follows when a destination is present.
    }
    npdu.get(at..)
}

/// One BACnet tag: its number, whether it is a context tag, its LVT (6 opens, 7 closes a context
/// group), the data bytes, and how many bytes the tag and its data took.
fn next_tag(b: &[u8]) -> Option<(u8, bool, u8, &[u8], usize)> {
    let &t = b.first()?;
    let mut num = t >> 4;
    let context = t & 0x08 != 0;
    let lvt = t & 0x07;
    let mut at = 1;
    if num == 0x0F {
        num = *b.get(at)?; // Extended tag number.
        at += 1;
    }
    if lvt == 6 || lvt == 7 {
        return Some((num, context, lvt, &[], at)); // Opening or closing tag: no data.
    }
    let len = if lvt == 5 {
        let first = *b.get(at)? as usize; // Extended length.
        at += 1;
        if first == 254 {
            let l = u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]) as usize;
            at += 2;
            l
        } else if first == 255 {
            let l = u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]) as usize;
            at += 4;
            l
        } else {
            first
        }
    } else {
        lvt as usize
    };
    let data = b.get(at..at + len)?;
    Some((num, context, lvt, data, at + len))
}

fn be_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64)
}

/// An application value as text: a CharacterString's characters (its first byte is the encoding),
/// or the number of an unsigned or an enumerated.
fn app_value(tag: u8, data: &[u8]) -> String {
    match tag {
        7 => text(data.get(1..).unwrap_or_default()),
        2 | 9 => be_uint(data).to_string(),
        _ => text(data),
    }
}

/// From an I-Am: the device object instance (low 22 bits) and the vendor id (the last unsigned).
fn i_am(msg: &[u8]) -> Option<(u32, u16)> {
    let apdu = apdu(msg)?;
    // Unconfirmed-request (0x10), service I-Am (0x00).
    if apdu.first() != Some(&0x10) || apdu.get(1) != Some(&0x00) {
        return None;
    }
    let mut at = 2;
    let mut instance = None;
    let mut vendor = 0u16;
    while let Some(slice) = apdu.get(at..) {
        let Some((num, context, _lvt, data, next)) = next_tag(slice) else { break };
        if next == 0 {
            break;
        }
        if !context {
            match num {
                // Object identifier (object type in the high 10 bits).
                12 if data.len() == 4 => instance = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]) & 0x003F_FFFF),
                // Unsigned: max-APDU first, vendor id last.
                2 => vendor = be_uint(data) as u16,
                _ => {}
            }
        }
        at += next;
    }
    Some((instance?, vendor))
}

/// From a ReadProperty-ACK: the property identifier and its value as text. The value sits inside
/// the propertyValue group (context tag 3), as one application-tagged value.
fn read_property(msg: &[u8]) -> Option<(u32, String)> {
    let apdu = apdu(msg)?;
    // ComplexACK (PDU type 3) for service ReadProperty (0x0C): type, invoke, service choice.
    if apdu.first()? & 0xF0 != 0x30 || apdu.get(2) != Some(&0x0C) {
        return None;
    }
    let mut at = 3;
    let mut prop = None;
    loop {
        let (num, context, lvt, data, next) = next_tag(apdu.get(at..)?)?;
        if next == 0 {
            return None;
        }
        if context && num == 1 {
            prop = Some(be_uint(data) as u32); // propertyIdentifier.
        } else if context && num == 3 && lvt == 6 {
            // propertyValue opens here; read the enclosed application value.
            let (vt, vc, _, vd, _) = next_tag(apdu.get(at + next..)?)?;
            return if vc { None } else { Some((prop?, app_value(vt, vd))) };
        }
        at += next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSTANCE: u32 = 260001;

    fn objid_bytes() -> [u8; 4] {
        ((8u32 << 22) | INSTANCE).to_be_bytes()
    }

    pub fn i_am_answer() -> Vec<u8> {
        let mut apdu = vec![0x10, 0x00, 0xC4]; // unconfirmed, I-Am, object-id (app tag 12, length 4).
        apdu.extend(objid_bytes());
        apdu.extend([0x22, 0x05, 0xC4]); // max APDU 1476 (app tag 2, length 2).
        apdu.extend([0x91, 0x00]); // segmentation (app tag 9, length 1).
        apdu.extend([0x21, 0x0F]); // vendor id 15 (app tag 2, length 1).
        frame(&apdu, 0x00)
    }

    pub fn read_property_answer(prop: u8, s: &str) -> Vec<u8> {
        let mut apdu = vec![0x30, 1, 0x0C, 0x0C]; // ComplexACK, invoke 1, ReadProperty, object-id.
        apdu.extend(objid_bytes());
        apdu.extend([0x19, prop]); // propertyIdentifier (context tag 1).
        apdu.push(0x3E); // open propertyValue (context tag 3).
        let mut cs = vec![0x00]; // CharacterString: first byte is the encoding (ANSI/UTF-8).
        cs.extend(s.as_bytes());
        if cs.len() < 5 {
            apdu.push(0x70 | cs.len() as u8); // app tag 7, short length.
        } else {
            apdu.extend([0x75, cs.len() as u8]); // app tag 7, extended length.
        }
        apdu.extend(&cs);
        apdu.push(0x3F); // close propertyValue.
        frame(&apdu, 0x00)
    }

    #[test]
    fn reads_instance_vendor_model_firmware() {
        assert_eq!(i_am(&i_am_answer()), Some((INSTANCE, 15)));
        assert_eq!(read_property(&read_property_answer(70, "ACME-9000")), Some((70, "ACME-9000".into())));
        assert_eq!(read_property(&read_property_answer(44, "1.2.3")), Some((44, "1.2.3".into())));
        // A short (non-extended) string is read too.
        assert_eq!(read_property(&read_property_answer(12, "A1")), Some((12, "A1".into())));
    }

    #[test]
    fn cut_answers_do_not_panic() {
        for full in [i_am_answer(), read_property_answer(70, "ACME-9000"), read_property_answer(44, "1.2.3")] {
            for n in 0..full.len() {
                i_am(&full[..n]);
                read_property(&full[..n]);
            }
        }
    }
}
