// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The little of SNMP (v1, v2c and v3; GET, GETNEXT and GETBULK) that reading a device's model and
//! firmware, and a switch's tables, needs. Read only: there is no SET here.
//!
//! With v3, an answer counts only if it carries the user's code, and is encrypted when the login
//! is. The one thing taken from an unsigned message is why the device refused.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use it_ai_crypto::usm::{self, Auth, Priv};

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Bytes(Vec<u8>),
    Oid(Vec<u32>),
    Num(i64),
    None,
}

impl Val {
    pub fn text(&self) -> Option<String> {
        match self {
            Val::Bytes(b) => {
                let s: String = String::from_utf8_lossy(b).chars().map(|c| if c.is_control() { ' ' } else { c }).take(400).collect();
                Some(s.trim().to_string()).filter(|s| !s.is_empty())
            }
            _ => None,
        }
    }
    pub fn bytes(&self) -> &[u8] {
        if let Val::Bytes(b) = self { b } else { &[] }
    }
    pub fn num(&self) -> Option<i64> {
        if let Val::Num(n) = self { Some(*n) } else { None }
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

const GET: u8 = 0xa0;
const NEXT: u8 = 0xa1;
const RESPONSE: u8 = 0xa2;
const BULK: u8 = 0xa5;
const REPORT: u8 = 0xa8;
/// Entries asked for at once.
const MANY: u32 = 20;

fn int(n: u32) -> Vec<u8> {
    let b = [&[0], &n.to_be_bytes()[..]].concat();
    // As short as it can be with its first bit 0, which says it is not negative.
    let i = (0..4).find(|&i| b[i] != 0 || b[i + 1] & 0x80 != 0).unwrap_or(4);
    tlv(2, &b[i..])
}

fn pdu(kind: u8, id: u32, oids: &[&[u32]]) -> Vec<u8> {
    let binds: Vec<u8> = oids.iter().flat_map(|o| tlv(0x30, &[tlv(6, &oid_bytes(o)), vec![5, 0]].concat())).collect();
    tlv(kind, &[int(id), int(0), int(if kind == BULK { MANY } else { 0 }), tlv(0x30, &binds)].concat())
}

fn request(v2: bool, community: &str, pdu: &[u8]) -> Vec<u8> {
    tlv(0x30, &[int(v2 as u32), tlv(4, community.as_bytes()), pdu.to_vec()].concat())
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

fn number(b: &[u8]) -> u32 {
    b.iter().fold(0u32, |n, x| n << 8 | *x as u32)
}

/// The PDU of a v1 or v2c message.
fn plain(b: &[u8]) -> Option<&[u8]> {
    let (_, msg, _) = take(b).filter(|x| x.0 == 0x30)?;
    let (_, _, r) = take(msg)?;
    Some(take(r)?.2)
}

fn response(pdu: &[u8], id: u32) -> Option<Vec<(Vec<u32>, Val)>> {
    let (_, pdu, _) = take(pdu).filter(|x| x.0 == RESPONSE)?;
    let (_, rid, r) = take(pdu)?;
    if number(rid) != id {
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
            // 0x40: an IPv4 address, as its four bytes.
            4 | 0x40 => Val::Bytes(v.to_vec()),
            6 => oid_of(v).map_or(Val::None, Val::Oid),
            2 | 0x41..=0x43 => Val::Num(v.iter().fold(0i64, |n, x| n << 8 | *x as i64)),
            _ => Val::None,
        };
        out.push((oid_of(o)?, val));
    }
    Some(out)
}

/// A read-only SNMPv3 user.
#[derive(Clone)]
pub struct Login {
    pub user: String,
    pub auth: Auth,
    pub auth_pass: String,
    /// With its password; without it the answers cross the network readable, though not forgeable.
    pub privacy: Option<(Priv, String)>,
}

struct User {
    name: String,
    auth: Auth,
    auth_key: Vec<u8>,
    priv_key: Vec<u8>,
    engine: Vec<u8>,
    boots: u32,
    /// The device's clock when `at` was.
    time: u32,
    at: Instant,
    context: String,
}

enum Who {
    Community { name: String, v2: bool },
    User(Box<User>),
}

pub struct Snmp {
    sock: UdpSocket,
    who: Who,
    id: u32,
    /// When to stop walking tables.
    pub until: Option<Instant>,
}

/// What a v3 message says of its sender.
struct V3<'a> {
    engine: &'a [u8],
    boots: u32,
    time: u32,
    /// It carries the user's code.
    signed: bool,
    pdu: Vec<u8>,
}

fn iv(boots: u32, time: u32, salt: &[u8; 8]) -> [u8; 16] {
    let mut iv = [0; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    iv
}

/// `user`: none for the question every device answers, which engine it is.
fn seal(kind: u8, id: u32, user: Option<(&User, u32)>, salt: [u8; 8], pdu: &[u8]) -> Option<Vec<u8>> {
    let none: &[u8] = &[];
    let (engine, context) = user.map_or((none, none), |(u, _)| (&u.engine, u.context.as_bytes()));
    let mut data = tlv(0x30, &[tlv(4, engine), tlv(4, context), pdu.to_vec()].concat());
    let mut flags = if kind == RESPONSE || kind == REPORT { 0 } else { 4 };
    let (mut mac, mut salted) = (0, vec![]);
    if let Some((u, time)) = user {
        flags |= 1;
        mac = u.auth.mac_len();
        if !u.priv_key.is_empty() {
            flags |= 2;
            salted = salt.to_vec();
            data = tlv(4, &usm::encrypt(&u.priv_key, iv(u.boots, time, &salt), &data)?);
        }
    }
    let (boots, time, name) = user.map_or((0, 0, ""), |(u, t)| (u.boots, t, &u.name));
    let salted = tlv(4, &salted);
    let security = tlv(0x30, &[tlv(4, engine), int(boots), int(time), tlv(4, name.as_bytes()), tlv(4, &vec![0; mac]), salted.clone()].concat());
    let head = tlv(0x30, &[int(id), int(65507), tlv(4, &[flags]), int(3)].concat());
    let mut m = tlv(0x30, &[int(3), head, tlv(4, &security), data.clone()].concat());
    if let Some((u, _)) = user {
        // The code covers the message with zeros in its place, which is before the salt and the data.
        let code = u.auth.mac(&u.auth_key, &m);
        let at = m.len() - data.len() - salted.len() - mac;
        m[at..at + mac].copy_from_slice(&code);
    }
    Some(m)
}

/// `None` also for one that says it is signed or encrypted and is not by this user's keys.
fn unseal<'a>(b: &'a [u8], id: u32, user: Option<&User>) -> Option<V3<'a>> {
    let (_, msg, _) = take(b).filter(|x| x.0 == 0x30)?;
    let (_, version, r) = take(msg)?;
    let (_, head, r) = take(r)?;
    let (_, security, data) = take(r)?;
    let (_, mid, h) = take(head)?;
    let (_, _, h) = take(h)?;
    let flags = *take(h)?.1.first()?;
    if number(version) != 3 || number(mid) != id {
        return None;
    }
    let (_, s, _) = take(security)?;
    let (_, engine, s) = take(s)?;
    let (_, boots, s) = take(s)?;
    let (_, time, s) = take(s)?;
    let (_, _, s) = take(s)?;
    let (_, code, s) = take(s)?;
    let (_, salt, _) = take(s)?;
    let (boots, time) = (number(boots), number(time));
    let signed = flags & 1 == 1;
    if signed {
        let u = user?;
        let at = code.as_ptr() as usize - b.as_ptr() as usize;
        let mut zeroed = b.to_vec();
        zeroed.get_mut(at..at + code.len())?.fill(0);
        let want = u.auth.mac(&u.auth_key, &zeroed);
        if engine != u.engine || code.len() != want.len() || code.iter().zip(&want).fold(0, |n, (a, b)| n | (a ^ b)) != 0 {
            return None;
        }
    }
    let scoped = if flags & 2 == 2 {
        let (_, c, _) = take(data).filter(|x| signed && x.0 == 4)?;
        usm::decrypt(&user?.priv_key, iv(boots, time, salt.try_into().ok()?), c)?
    } else {
        // A user whose answers are encrypted gets no others, except a refusal.
        if user.is_some_and(|u| signed && !u.priv_key.is_empty()) && data_kind(data) != Some(REPORT) {
            return None;
        }
        data.to_vec()
    };
    let (_, s, _) = take(&scoped).filter(|x| x.0 == 0x30)?;
    let (_, _, s) = take(s)?;
    let (_, _, pdu) = take(s)?;
    Some(V3 { engine, boots, time, signed, pdu: pdu.to_vec() })
}

fn data_kind(data: &[u8]) -> Option<u8> {
    let (_, s, _) = take(data)?;
    let (_, _, s) = take(s)?;
    take(s)?.2.first().copied()
}

/// Which of usmStats (1.3.6.1.6.3.15.1.1.N) a report counts.
fn reason(pdu: &[u8]) -> Option<u32> {
    let (_, p, _) = take(pdu).filter(|x| x.0 == REPORT)?;
    let r = take(take(take(p)?.2)?.2)?.2;
    let (_, binds, _) = take(r)?;
    let (_, vb, _) = take(binds)?;
    oid_of(take(vb)?.1)?.strip_prefix(&[1, 3, 6, 1, 6, 3, 15, 1, 1])?.first().copied()
}

/// Late: the device's clock is not where we thought; it said where it is.
const LATE: u32 = 2;
const WRONG_KEY: u32 = 6;

fn refusal(n: u32) -> &'static str {
    match n {
        1 => "the device does not accept this kind of login for this user: check whether it expects encryption",
        3 => "the device does not know this user",
        5 => "wrong authentication password, or another authentication method is set on the device",
        WRONG_KEY => "wrong encryption password, or another encryption method is set on the device",
        _ => "the device refused the login",
    }
}

pub const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
pub const SYS_OBJECT: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 2, 0];
type Rows = Vec<(Vec<u32>, Val)>;

impl Snmp {
    fn new(ip: Ipv4Addr, port: u16, who: Who) -> Option<Snmp> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        sock.connect((ip, port)).ok()?;
        sock.set_read_timeout(Some(Duration::from_millis(900))).ok()?;
        // 31 bits: an answer that did not see the question cannot guess it.
        let id = u32::from_be_bytes(it_ai_crypto::random_bytes().ok()?) >> 1;
        Some(Snmp { sock, who, id, until: None })
    }

    /// `None` unless the device answers to `community`.
    pub fn open(ip: Ipv4Addr, port: u16, community: &str) -> Option<(Snmp, String)> {
        for v2 in [true, false] {
            let mut s = Snmp::new(ip, port, Who::Community { name: community.to_string(), v2 })?;
            if let Some(r) = s.ask(GET, &[SYS_DESCR]) {
                return Some((s, r.first().and_then(|x| x.1.text()).unwrap_or_default()));
            }
        }
        None
    }

    /// `Err("")` when the device does not speak v3 at all, else why it refused.
    pub fn open_v3(ip: Ipv4Addr, port: u16, l: &Login) -> Result<(Snmp, String), &'static str> {
        let mut s = Snmp::new(ip, port, Who::Community { name: String::new(), v2: true }).ok_or("")?;
        s.next_id();
        let hello = seal(GET, s.id, None, [0; 8], &pdu(GET, s.id, &[])).ok_or("")?;
        s.sock.send(&hello).map_err(|_| "")?;
        let mut b = vec![0; 65535];
        let (engine, boots, time) = (0..3)
            .find_map(|_| {
                let n = s.sock.recv(&mut b).ok()?;
                let v = unseal(&b[..n], s.id, None).filter(|v| (5..=32).contains(&v.engine.len()))?;
                Some((v.engine.to_vec(), v.boots, v.time))
            })
            .ok_or("")?;
        let auth_key = l.auth.key(l.auth_pass.as_bytes(), &engine);
        let ways = match &l.privacy {
            None => vec![None],
            // The two ways to lengthen a key differ only where the hash is shorter than it.
            Some((Priv::Aes256, _)) if auth_key.len() < 32 => vec![Some(Priv::Aes256), Some(Priv::Aes256Cisco)],
            Some((p, _)) => vec![Some(*p)],
        };
        let mut why = match l.privacy {
            Some(_) => "the device did not answer an encrypted request: check the encryption password and method",
            None => "the device did not answer: check the user and its password",
        };
        for p in ways {
            let priv_key = p.zip(l.privacy.as_ref()).map(|(p, (_, pass))| p.key(l.auth, pass.as_bytes(), &engine)).unwrap_or_default();
            s.who = Who::User(Box::new(User { name: l.user.clone(), auth: l.auth, auth_key: auth_key.clone(), priv_key, engine: engine.clone(), boots, time, at: Instant::now(), context: String::new() }));
            match s.ask_v3(GET, &[SYS_DESCR]) {
                // It knows the user, and lets it read nothing this way.
                Ok(r) if r.is_empty() => return Err(refusal(1)),
                Ok(r) => return Ok((s, r.first().and_then(|x| x.1.text()).unwrap_or_default())),
                Err(Some(WRONG_KEY)) => why = refusal(WRONG_KEY),
                Err(Some(n)) => return Err(refusal(n)),
                // Some drop what they cannot decrypt.
                Err(None) => {}
            }
        }
        Err(why)
    }

    fn next_id(&mut self) {
        self.id = self.id.wrapping_add(1) & 0x7fff_ffff;
    }

    fn ask(&mut self, kind: u8, oids: &[&[u32]]) -> Option<Rows> {
        let Who::Community { name, v2 } = &self.who else { return self.ask_v3(kind, oids).ok() };
        let (name, v2) = (name.clone(), *v2);
        self.next_id();
        self.sock.send(&request(v2, &name, &pdu(kind, self.id, oids))).ok()?;
        let mut b = vec![0u8; 65535];
        for _ in 0..3 {
            let n = self.sock.recv(&mut b).ok()?;
            if let Some(r) = plain(&b[..n]).and_then(|p| response(p, self.id)) {
                return Some(r);
            }
        }
        None
    }

    /// `Err` with the number of the refusal, if it was one.
    fn ask_v3(&mut self, kind: u8, oids: &[&[u32]]) -> Result<Rows, Option<u32>> {
        let mut b = vec![0u8; 65535];
        for again in [false, true] {
            self.next_id();
            let id = self.id;
            let Who::User(u) = &mut self.who else { return Err(None) };
            let time = u.time.saturating_add(u.at.elapsed().as_secs() as u32);
            let salt = it_ai_crypto::random_bytes().map_err(|_| None)?;
            let m = seal(kind, id, Some((u, time)), salt, &pdu(kind, id, oids)).ok_or(None)?;
            self.sock.send(&m).map_err(|_| None)?;
            let mut late = false;
            for _ in 0..3 {
                let n = self.sock.recv(&mut b).map_err(|_| None)?;
                let Some(v) = unseal(&b[..n], id, Some(u)) else { continue };
                if let Some(r) = response(&v.pdu, id).filter(|_| v.signed) {
                    return Ok(r);
                }
                match reason(&v.pdu) {
                    Some(LATE) if v.signed && !again => {
                        (u.boots, u.time, u.at) = (v.boots, v.time, Instant::now());
                        late = true;
                        break;
                    }
                    None if v.pdu.first() != Some(&REPORT) => {}
                    r => return Err(r),
                }
            }
            if !late {
                break;
            }
        }
        Err(None)
    }

    /// The same device, asked about one VLAN: Cisco keeps a table of addresses per VLAN.
    pub fn of_vlan(&self, vlan: u32) -> Option<Snmp> {
        let who = match &self.who {
            Who::Community { name, v2 } => Who::Community { name: format!("{name}@{vlan}"), v2: *v2 },
            Who::User(u) => Who::User(Box::new(User { name: u.name.clone(), auth_key: u.auth_key.clone(), priv_key: u.priv_key.clone(), engine: u.engine.clone(), context: format!("vlan-{vlan}"), ..**u })),
        };
        Some(Snmp { sock: self.sock.try_clone().ok()?, who, id: self.id ^ 0x2aaa_aaaa, until: self.until })
    }

    /// Everything under `base`, by what follows it, up to `most` entries. `None` if the device did
    /// not answer at all.
    pub fn walk(&mut self, base: &[u32], most: usize) -> Option<Rows> {
        let bulk = !matches!(self.who, Who::Community { v2: false, .. });
        let (mut at, mut out) = (base.to_vec(), vec![]);
        while out.len() < most && self.until.is_none_or(|t| Instant::now() < t) {
            let r = match self.ask(if bulk { BULK } else { NEXT }, &[&at]) {
                Some(r) => r,
                None if at == base => return None,
                None => break,
            };
            if r.is_empty() {
                break;
            }
            for (o, v) in r {
                if !o.starts_with(base) || o <= at {
                    return Some(out);
                }
                out.push((o[base.len()..].to_vec(), v));
                at = o;
            }
        }
        out.truncate(most);
        Some(out)
    }

    pub fn get(&mut self, oid: &[u32]) -> Option<String> {
        self.ask(GET, &[oid])?.into_iter().next()?.1.text()
    }

    pub fn object_id(&mut self) -> Option<Vec<u32>> {
        match self.ask(GET, &[SYS_OBJECT])?.into_iter().next()?.1 {
            Val::Oid(o) => Some(o),
            _ => None,
        }
    }

    /// The first non-empty text under `base`, looking at no more than `most` entries.
    pub fn first(&mut self, base: &[u32], most: usize) -> Option<String> {
        let mut at = base.to_vec();
        for _ in 0..most {
            let (o, v) = self.ask(NEXT, &[&at])?.into_iter().next()?;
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

    pub fn hex(x: &str) -> Vec<u8> {
        (0..x.len() / 2).map(|i| u8::from_str_radix(&x[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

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
                let hit = if kind != GET { mib.iter().filter(|x| x.0 > want).min_by_key(|x| x.0.clone()) } else { mib.iter().find(|x| x.0 == want) };
                let bind = match hit {
                    Some((o, v)) => {
                        // "oid:1.3.6…", "int:5" and "hex:0aff" are values of that type.
                        let v = match v.split_once(':').unwrap_or(("", v)) {
                            ("oid", x) => tlv(6, &oid_bytes(&x.split('.').map(|n| n.parse().unwrap()).collect::<Vec<u32>>())),
                            ("int", x) => int(x.parse().unwrap()),
                            ("hex", x) => tlv(4, &hex(x)),
                            _ => tlv(4, v.as_bytes()),
                        };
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
        assert_eq!(request(true, "public", &pdu(GET, 1, &[SYS_DESCR])), want);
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
        let response = |b: &[u8], id| plain(b).and_then(|p| super::response(p, id));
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

    fn login(privacy: Option<Priv>) -> Login {
        Login { user: "monitor".into(), auth: Auth::Sha256, auth_pass: "a password".into(), privacy: privacy.map(|p| (p, "another one".into())) }
    }

    /// A v3 device whose first word on its clock is zero, as many do, so it must be asked twice.
    /// `spoil` changes each signed answer before it is sent.
    fn fake_v3(spoil: fn(&mut Vec<u8>)) -> u16 {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = s.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (engine, l) = (b"\x80\0\x1f\x88engine".to_vec(), login(Some(Priv::Aes128)));
            let mut me = User { name: l.user.clone(), auth: l.auth, auth_key: l.auth.key(b"a password", &engine), priv_key: Priv::Aes128.key(l.auth, b"another one", &engine), engine: engine.clone(), boots: 7, time: 5000, at: Instant::now(), context: String::new() };
            let mut b = [0u8; 4096];
            let count = |id: u32, n: u32| tlv(REPORT, &[int(id), int(0), int(0), tlv(0x30, &tlv(0x30, &[tlv(6, &oid_bytes(&[1, 3, 6, 1, 6, 3, 15, 1, 1, n, 0])), tlv(0x41, &[1])].concat()))].concat());
            while let Ok((n, from)) = s.recv_from(&mut b) {
                let id = number(take(take(take(take(&b[..n]).unwrap().1).unwrap().2).unwrap().1).unwrap().1);
                let out = match unseal(&b[..n], id, Some(&me)).unwrap() {
                    v if !v.signed => {
                        let key = std::mem::take(&mut me.auth_key);
                        let mut m = seal(REPORT, id, None, [0; 8], &count(id, 4)).unwrap();
                        me.auth_key = key;
                        // The engine goes in where the unsigned form has none.
                        m = { let (_, x, _) = take(&m).unwrap(); let (_, _, r) = take(x).unwrap(); let (_, h, r) = take(r).unwrap(); let (_, _, d) = take(r).unwrap();
                            let sec = tlv(0x30, &[tlv(4, &engine), int(0), int(0), tlv(4, b""), tlv(4, b""), tlv(4, b"")].concat());
                            tlv(0x30, &[int(3), tlv(0x30, h), tlv(4, &sec), d.to_vec()].concat()) };
                        m
                    }
                    v => {
                        let pdu = if v.boots != 7 { count(id, LATE) } else { tlv(RESPONSE, &[int(id), int(0), int(0), tlv(0x30, &tlv(0x30, &[tlv(6, &oid_bytes(SYS_DESCR)), tlv(4, b"a switch")].concat()))].concat()) };
                        let mut m = seal(RESPONSE, id, Some((&me, 5000)), [9; 8], &pdu).unwrap();
                        spoil(&mut m);
                        m
                    }
                };
                let _ = s.send_to(&out, from);
            }
        });
        port
    }

    #[test]
    fn v3_corrects_its_clock_and_believes_only_signed_answers() {
        let ip = Ipv4Addr::LOCALHOST;
        assert_eq!(Snmp::open_v3(ip, fake_v3(|_| {}), &login(Some(Priv::Aes128))).ok().unwrap().1, "a switch");
        assert!(Snmp::open_v3(ip, fake_v3(|m| *m.last_mut().unwrap() ^= 1), &login(Some(Priv::Aes128))).is_err());
        assert_eq!(Snmp::open_v3(ip, fake("ro", vec![]), &login(None)).err(), Some(""));
    }

    /// What net-snmp 5.9.4 answered to `snmpget -v3 -a SHA-256 -x AES-256 … sysName.0`.
    #[test]
    fn a_real_encrypted_answer() {
        let m = hex("3081a5020103301102044a1ada83020300ffe3040103020103044e304c041180001f8880afe592546cce346b0000000002010102020095040c73686132353661657332353604184a4b1d11be8e38e0740db4cd8e8113b71271a29ab3511d01040838197d00c10e6c96043d34bce0351f8f312f98d386f16873c00cd494eb40ef8e3d38a087ce693df200ea134f1d70ef9ffc58b348fca617f135fae598165a09e1b7bf8bc7f823a1");
        let id = number(take(take(take(take(&m).unwrap().1).unwrap().2).unwrap().1).unwrap().1);
        let engine = hex("80001f8880afe592546cce346b00000000");
        let mut u = User { name: "sha256aes256".into(), auth: Auth::Sha256, auth_key: Auth::Sha256.key(b"authpass-sha256", &engine), priv_key: Priv::Aes256.key(Auth::Sha256, b"privpass-aes256", &engine), engine, boots: 0, time: 0, at: Instant::now(), context: String::new() };
        let v = unseal(&m, id, Some(&u)).unwrap();
        let (_, p, _) = take(&v.pdu).unwrap();
        assert_eq!(response(&v.pdu, number(take(p).unwrap().1)).unwrap()[0].1.text().as_deref(), Some("core-sw1"));
        for n in 0..m.len() {
            assert!(unseal(&m[..n], id, Some(&u)).is_none());
            let mut b = m.clone();
            b[n] ^= 0x10;
            assert!(unseal(&b, id, Some(&u)).is_none_or(|v| !v.signed), "byte {n}");
        }
        u.auth_key[0] ^= 1;
        assert!(unseal(&m, id, Some(&u)).is_none());
    }
}
