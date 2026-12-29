// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The little of SNMP (v1 and v2c, GET and GETNEXT) that reading a device's model and firmware
//! needs. Read only: there is no SET here.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Text(String),
    Oid(Vec<u32>),
    Num(i64),
    None,
}

impl Val {
    pub fn text(&self) -> Option<String> {
        match self {
            Val::Text(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        }
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    match body.len() {
        n @ 0..=127 => o.push(n as u8),
        n @ 128..=255 => o.extend([0x81, n as u8]),
        n => o.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    o.extend(body);
    o
}

fn oid_bytes(oid: &[u32]) -> Vec<u8> {
    let mut o = vec![(oid[0] * 40 + oid[1]) as u8];
    for &n in &oid[2..] {
        let mut b = vec![(n & 0x7f) as u8];
        let mut n = n >> 7;
        while n > 0 {
            b.push((n & 0x7f) as u8 | 0x80);
            n >>= 7;
        }
        o.extend(b.iter().rev());
    }
    o
}

fn request(v2: bool, community: &str, id: u8, next: bool, oids: &[&[u32]]) -> Vec<u8> {
    let binds: Vec<u8> = oids.iter().flat_map(|o| tlv(0x30, &[tlv(6, &oid_bytes(o)), vec![5, 0]].concat())).collect();
    let pdu = [tlv(2, &[id & 0x7f]), tlv(2, &[0]), tlv(2, &[0]), tlv(0x30, &binds)].concat();
    tlv(0x30, &[tlv(2, &[v2 as u8]), tlv(4, community.as_bytes()), tlv(if next { 0xa1 } else { 0xa0 }, &pdu)].concat())
}

/// (tag, body, rest). `None` on anything cut short: the bytes come from the network.
fn take(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, r) = b.split_first()?;
    let (&l, r) = r.split_first()?;
    let (len, r) = match l {
        0..=127 => (l as usize, r),
        0x81 => (*r.first()? as usize, &r[1..]),
        0x82 => ((*r.first()? as usize) << 8 | *r.get(1)? as usize, &r[2..]),
        _ => return None,
    };
    Some((tag, r.get(..len)?, &r[len..]))
}

fn oid_of(b: &[u8]) -> Option<Vec<u32>> {
    let (&f, r) = b.split_first()?;
    let mut o = vec![(f / 40).min(2) as u32, f as u32 - (f / 40).min(2) as u32 * 40];
    let mut n = 0u32;
    for &x in r {
        n = n.checked_mul(128)? | (x & 0x7f) as u32;
        if x & 0x80 == 0 {
            o.push(n);
            n = 0;
        }
    }
    Some(o)
}

fn response(b: &[u8], id: u8) -> Option<Vec<(Vec<u32>, Val)>> {
    let (_, msg, _) = take(b).filter(|x| x.0 == 0x30)?;
    let (_, _, r) = take(msg)?;
    let (_, _, r) = take(r)?;
    let (_, pdu, _) = take(r).filter(|x| x.0 == 0xa2)?;
    let (_, rid, r) = take(pdu)?;
    if rid.last() != Some(&(id & 0x7f)) {
        return None;
    }
    let (_, err, r) = take(r)?;
    let (_, _, r) = take(r)?;
    if err.iter().any(|x| *x != 0) {
        // v1 answers "no such name" for the whole request; the device did answer.
        return Some(vec![]);
    }
    let (_, mut binds, _) = take(r)?;
    let mut out = vec![];
    while !binds.is_empty() {
        let (_, vb, rest) = take(binds)?;
        binds = rest;
        let (_, o, v) = take(vb)?;
        let (t, v, _) = take(v)?;
        let val = match t {
            4 => Val::Text(String::from_utf8_lossy(v).chars().map(|c| if c.is_control() { ' ' } else { c }).take(400).collect()),
            6 => oid_of(v).map_or(Val::None, Val::Oid),
            2 | 0x41..=0x43 => Val::Num(v.iter().fold(0i64, |n, x| n << 8 | *x as i64)),
            _ => Val::None,
        };
        out.push((oid_of(o)?, val));
    }
    Some(out)
}

pub struct Snmp {
    sock: UdpSocket,
    community: String,
    v2: bool,
    id: u8,
}

pub const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
pub const SYS_OBJECT: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 2, 0];

impl Snmp {
    /// `None` unless the device answers to `community`.
    pub fn open(ip: Ipv4Addr, port: u16, community: &str) -> Option<(Snmp, String)> {
        for v2 in [true, false] {
            let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
            sock.connect((ip, port)).ok()?;
            sock.set_read_timeout(Some(Duration::from_millis(900))).ok()?;
            let mut s = Snmp { sock, community: community.to_string(), v2, id: 0 };
            if let Some(r) = s.ask(false, &[SYS_DESCR]) {
                return Some((s, r.first().and_then(|x| x.1.text()).unwrap_or_default()));
            }
        }
        None
    }

    fn ask(&mut self, next: bool, oids: &[&[u32]]) -> Option<Vec<(Vec<u32>, Val)>> {
        self.id = self.id.wrapping_add(1);
        self.sock.send(&request(self.v2, &self.community, self.id, next, oids)).ok()?;
        let mut b = [0u8; 4096];
        for _ in 0..3 {
            let n = self.sock.recv(&mut b).ok()?;
            if let Some(r) = response(&b[..n], self.id) {
                return Some(r);
            }
        }
        None
    }

    pub fn get(&mut self, oid: &[u32]) -> Option<String> {
        self.ask(false, &[oid])?.into_iter().next()?.1.text()
    }

    pub fn object_id(&mut self) -> Option<Vec<u32>> {
        match self.ask(false, &[SYS_OBJECT])?.into_iter().next()?.1 {
            Val::Oid(o) => Some(o),
            _ => None,
        }
    }

    /// The first non-empty text under `base`, looking at no more than `most` entries.
    pub fn first(&mut self, base: &[u32], most: usize) -> Option<String> {
        let mut at = base.to_vec();
        for _ in 0..most {
            let (o, v) = self.ask(true, &[&at])?.into_iter().next()?;
            if !o.starts_with(base) || o <= at {
                return None;
            }
            if let Some(t) = v.text() {
                return Some(t);
            }
            at = o;
        }
        None
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A device that answers `community` with `mib`, for the tests of what reads it.
    pub fn fake(community: &'static str, mib: Vec<(Vec<u32>, &'static str)>) -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut b = [0u8; 2048];
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let (_, msg, _) = take(&b[..n]).unwrap();
                let (_, ver, r) = take(msg).unwrap();
                let (_, com, r) = take(r).unwrap();
                if com != community.as_bytes() {
                    continue;
                }
                let (kind, pdu, _) = take(r).unwrap();
                let (_, id, r) = take(pdu).unwrap();
                let (_, _, r) = take(r).unwrap();
                let (_, _, r) = take(r).unwrap();
                let (_, binds, _) = take(r).unwrap();
                let (_, vb, _) = take(binds).unwrap();
                let want = oid_of(take(vb).unwrap().1).unwrap();
                let hit = if kind == 0xa1 { mib.iter().filter(|x| x.0 > want).min_by_key(|x| x.0.clone()) } else { mib.iter().find(|x| x.0 == want) };
                let bind = match hit {
                    Some((o, v)) => {
                        // "oid:1.3.6…" is a value of that type.
                        let v = v.strip_prefix("oid:").map_or_else(|| tlv(4, v.as_bytes()), |x| tlv(6, &oid_bytes(&x.split('.').map(|n| n.parse().unwrap()).collect::<Vec<u32>>())));
                        [tlv(6, &oid_bytes(o)), v].concat()
                    }
                    None => [tlv(6, &oid_bytes(&want)), vec![0x80, 0]].concat(),
                };
                let pdu = [tlv(2, id), tlv(2, &[0]), tlv(2, &[0]), tlv(0x30, &tlv(0x30, &bind))].concat();
                let _ = s.send_to(&tlv(0x30, &[tlv(2, ver), tlv(4, com), tlv(0xa2, &pdu)].concat()), from);
            }
        });
        port
    }

    #[test]
    fn the_bytes_of_a_known_request() {
        // snmpget -v2c -c public … sysDescr.0
        let want = [0x30, 0x26, 2, 1, 1, 4, 6, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x19, 2, 1, 1, 2, 1, 0, 2, 1, 0, 0x30, 0x0e, 0x30, 0x0c, 6, 8, 0x2b, 6, 1, 2, 1, 1, 1, 0, 5, 0];
        assert_eq!(request(true, "public", 1, false, &[SYS_DESCR]), want);
        assert_eq!(oid_of(&oid_bytes(&[1, 3, 6, 1, 4, 1, 14988, 1])), Some(vec![1, 3, 6, 1, 4, 1, 14988, 1]));
    }

    #[test]
    fn reads_and_walks_and_needs_the_right_community() {
        let base = [1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 13];
        let port = fake("ro", vec![(SYS_DESCR.to_vec(), "RouterOS RB4011"), ([&base[..], &[1]].concat(), ""), ([&base[..], &[2]].concat(), "C9300-24P"), (vec![1, 3, 7], "past the end")]);
        let ip = Ipv4Addr::LOCALHOST;
        assert!(Snmp::open(ip, port, "public").is_none());
        let (mut s, d) = Snmp::open(ip, port, "ro").unwrap();
        assert_eq!(d, "RouterOS RB4011");
        assert_eq!(s.first(&base, 9).as_deref(), Some("C9300-24P"));
        assert_eq!(s.first(&[1, 3, 6, 1, 9], 9), None);
        assert_eq!(s.get(&[1, 3, 6, 5, 0]), None);
    }

    #[test]
    fn cut_or_hostile_answers_are_nothing() {
        let good = tlv(0x30, &[tlv(2, &[1]), tlv(4, b"x"), tlv(0xa2, &[tlv(2, &[1]), tlv(2, &[0]), tlv(2, &[0]), tlv(0x30, &tlv(0x30, &[tlv(6, &oid_bytes(SYS_DESCR)), tlv(4, b"hi")].concat()))].concat())].concat());
        assert!(response(&good, 1).is_some());
        for n in 0..good.len() {
            let _ = response(&good[..n], 1);
        }
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] = 0xff;
            let _ = response(&b, 1);
        }
    }
}
