// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Host fingerprint over the management ports a Windows PC or file-share host exposes, read-only:
//!
//!   - NetBIOS node status (UDP 137): one datagram returns the computer's NetBIOS name, its
//!     workgroup/domain and (via the messenger <03> name) the logged-in user.
//!   - Intel AMT / vPro (TCP 16992 plaintext, 16993 TLS): the management web server's `Server:`
//!     banner names the AMT/ME firmware version; an exposed AMT port is itself a finding, because
//!     it controls the PC below the OS.
//!   - WinRM (TCP 5985 HTTP, 5986 HTTPS) and RDP (TCP 3389): the banner confirms Windows, and the
//!     TLS certificate's subject CN usually carries the host name.
//!
//! Nothing is written, logged into or changed: one short request per port, no credentials.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use super::{tcp, tidy, Found};

// ───────────────────────── NetBIOS node status (UDP 137) ─────────────────────────

/// Ask the host its NetBIOS names. Sets the device name from the computer's <00> unique name when
/// nothing more exact is known; the workgroup and user are parsed but
/// not reported: there is no field for them, and neither says which system it runs.
pub fn netbios(ip: Ipv4Addr, f: &mut Found) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { return };
    if sock.set_read_timeout(Some(Duration::from_millis(1200))).is_err() {
        return;
    }
    let dst = SocketAddr::new(IpAddr::V4(ip), 137);
    if sock.send_to(&nbstat_query(), dst).is_err() {
        return;
    }
    let mut buf = [0u8; 1500];
    let Ok((n, _)) = sock.recv_from(&mut buf) else { return };
    if let Some(info) = parse_nbstat(&buf[..n]) {
        if f.name.is_empty() && !info.computer.is_empty() {
            f.name = tidy(&info.computer);
        }
        if !f.sources.contains(&"netbios") {
            f.sources.push("netbios");
        }
    }
}

/// A NetBIOS node-status request for the wildcard name "*" (encoded CKAAAA…).
fn nbstat_query() -> Vec<u8> {
    let mut q = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    q.push(0x20); // encoded-name length (32)
    q.push(b'C'); // '*' -> 0x2A -> nibbles 2,A -> 'C','K'
    q.push(b'K');
    for _ in 0..30 {
        q.push(b'A'); // 15 NUL bytes, each nibble 0 -> 'A','A'
    }
    q.push(0x00); // name terminator
    q.extend([0x00, 0x21]); // question type NBSTAT
    q.extend([0x00, 0x01]); // class IN
    q
}

#[derive(Default, Debug, PartialEq)]
struct NbInfo {
    computer: String,
    workgroup: String,
    user: String,
}

/// Parse a NetBIOS node-status response: header (12) + the answer's encoded name (34) + type/class/
/// TTL/RDLENGTH (10), then RDATA — a one-byte name count followed by that many 18-byte entries
/// (16-byte name + 2-byte flags). Suffix byte (name[15]): 0x00 = computer/workgroup, 0x03 =
/// messenger (logged-in user). The group-flag (0x8000) separates the workgroup from the computer.
fn parse_nbstat(b: &[u8]) -> Option<NbInfo> {
    let base = 12 + 34 + 2 + 2 + 4 + 2; // = 56: start of the name count
    let num = (*b.get(base)? as usize).min(100);
    let mut at = base + 1;
    let mut info = NbInfo::default();
    for _ in 0..num {
        let name = b.get(at..at + 16)?;
        let flags = u16::from_be_bytes([*b.get(at + 16)?, *b.get(at + 17)?]);
        let suffix = name[15];
        let group = flags & 0x8000 != 0;
        let nm: String = String::from_utf8_lossy(&name[..15]).chars().filter(|c| !c.is_control()).collect();
        let nm = nm.trim().to_string();
        at += 18;
        if nm.is_empty() || nm == "__MSBROWSE__" {
            continue;
        }
        if group {
            if suffix == 0x00 && info.workgroup.is_empty() {
                info.workgroup = nm;
            }
        } else if suffix == 0x00 && info.computer.is_empty() {
            info.computer = nm;
        } else if suffix == 0x03 && info.user.is_empty() && !nm.eq_ignore_ascii_case(&info.computer) {
            info.user = nm; // the messenger <03> name that is not the computer's own = the user
        }
    }
    if info.computer.is_empty() && info.workgroup.is_empty() {
        return None;
    }
    Some(info)
}

// ───────────────────────── Intel AMT / vPro (TCP 16992 / 16993) ─────────────────────────

/// AMT's plaintext management web server (16992): its `Server:` banner carries the ME/AMT version.
pub fn amt(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let Some(server) = http_server_header(ip, port) else { return };
    if !server.contains("Active Management Technology") {
        return;
    }
    // AMT is a part inside the PC: its name and version are not the PC's maker, model or firmware.
    let ver = amt_version(&server).map(|v| format!(" {v}")).unwrap_or_default();
    if !f.sources.contains(&"amt") {
        f.sources.push("amt");
    }
    f.weak(
        "amt-exposed",
        "high",
        format!("Intel AMT/vPro{ver} out-of-band management answers on the network (port {port}); it can power, reimage and control this PC below the operating system. Restrict it to a management network or disable it in the firmware."),
    );
    f.weak(
        "amt-plaintext",
        "medium",
        "Intel AMT is reachable over plaintext HTTP (port 16992); its console traffic and digest login cross the network readable. Require TLS (16993) and turn 16992 off.".into(),
    );
}

/// The TLS AMT port (16993): open, and with a certificate. The port number alone is not proof of
/// AMT, so the finding says "looks like".
pub fn amt_tls(ip: Ipv4Addr, f: &mut Found) {
    let Some(mut s) = tcp(ip, 16993) else { return };
    let Some(cn) = tls_cn_on(&mut s) else { return };
    if f.name.is_empty() {
        f.name = tidy(&cn);
    }
    f.weak(
        "amt-exposed",
        "medium",
        "Port 16993 answers with TLS, which looks like Intel AMT/vPro: it can power and control a PC below the operating system. If it is AMT, restrict it to a management network or disable it in the firmware.".into(),
    );
}

/// "Intel(R) Active Management Technology 12.0.64" -> "12.0.64".
fn amt_version(server: &str) -> Option<String> {
    let tail = server.split("Active Management Technology").nth(1)?.trim();
    let tok = tail.split_whitespace().next()?;
    tok.starts_with(|c: char| c.is_ascii_digit()).then(|| tok.to_string())
}

// ───────────────────────── WinRM (5985 / 5986) and RDP (3389) ─────────────────────────

/// WinRM over HTTP (5985): the `Server: Microsoft-HTTPAPI/2.0` banner confirms Windows.
pub fn winrm(ip: Ipv4Addr, port: u16, f: &mut Found) {
    let Some(server) = http_server_header(ip, port) else { return };
    if server.contains("Microsoft-HTTPAPI") {
        if f.os.is_empty() {
            f.os = "Windows (WinRM / WS-Management)".into();
        }
        if !f.sources.contains(&"winrm") {
            f.sources.push("winrm");
        }
    }
}

/// RDP (3389): the X.224 negotiation confirms Remote Desktop, and when it selects TLS the server's
/// certificate CN names the host. Standard RDP Security (no TLS/NLA) is flagged.
pub fn rdp(ip: Ipv4Addr, f: &mut Found) {
    let Some(mut s) = tcp(ip, 3389) else { return };
    let Some(proto) = rdp_negotiate(&mut s) else { return };
    if f.os.is_empty() {
        f.os = "Remote Desktop host (usually Windows)".into();
    }
    if !f.sources.contains(&"rdp") {
        f.sources.push("rdp");
    }
    if proto == 0 {
        f.weak(
            "rdp-no-nla",
            "medium",
            "Remote Desktop accepts the legacy Standard RDP Security (no TLS, no Network Level Authentication); it is open to man-in-the-middle and credential capture. Require NLA.".into(),
        );
    }
    // PROTOCOL_SSL (1) or PROTOCOL_HYBRID/CredSSP (2): the socket now speaks TLS, so read the cert.
    if (proto == 1 || proto == 2) && f.name.is_empty() {
        if let Some(cn) = tls_cn_on(&mut s) {
            f.name = tidy(&cn);
            if !f.sources.contains(&"tls-cert") {
                f.sources.push("tls-cert");
            }
        }
    }
}

/// Connect, do a TLS handshake, and take the host name from the certificate subject CN. `hint` is
/// set as the OS note when a name is found and none is known yet (empty = leave the OS alone).
pub fn tls_cn(ip: Ipv4Addr, port: u16, f: &mut Found, hint: &str) {
    let Some(mut s) = tcp(ip, port) else { return };
    if let Some(cn) = tls_cn_on(&mut s) {
        if f.name.is_empty() {
            f.name = tidy(&cn);
        }
        if f.os.is_empty() && !hint.is_empty() {
            f.os = hint.into();
        }
        if !f.sources.contains(&"tls-cert") {
            f.sources.push("tls-cert");
        }
    }
}

/// Send one HTTP GET and return the `Server:` response header, if any.
fn http_server_header(ip: Ipv4Addr, port: u16) -> Option<String> {
    let mut s = tcp(ip, port)?;
    let req = format!("GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\nUser-Agent: MoorAI-fingerprint\r\nAccept: */*\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = vec![0u8; 2048];
    let n = s.read(&mut buf).ok().filter(|n| *n > 0)?;
    for line in String::from_utf8_lossy(&buf[..n]).lines() {
        if let Some(v) = line.get(..7).filter(|p| p.eq_ignore_ascii_case("server:")) .map(|_| line[7..].trim().to_string()) {
            return Some(v);
        }
    }
    None
}

// ───────────────────────── RDP X.224 negotiation ─────────────────────────

/// X.224 Connection Request with an RDP Negotiation Request asking for TLS+CredSSP.
const RDP_CR: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, // TPKT: version 3, length 19
    0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR: LI 14, code 0xE0, dst/src ref, class 0
    0x01, 0x00, 0x08, 0x00, // RDP Neg Req: type 1, flags 0, length 8
    0x03, 0x00, 0x00, 0x00, // requestedProtocols = SSL | HYBRID
];

/// Send the connection request and read the confirm. `Some(selected_protocol)` when the host is
/// RDP (0 = legacy Standard RDP Security, 1 = TLS, 2 = CredSSP/NLA); `None` when it is not RDP.
fn rdp_negotiate(s: &mut TcpStream) -> Option<u32> {
    s.write_all(&RDP_CR).ok()?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).ok()?;
    if hdr[0] != 0x03 {
        return None; // not a TPKT: not RDP
    }
    let total = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if !(7..=4096).contains(&total) {
        return None;
    }
    let mut rest = vec![0u8; total - 4];
    s.read_exact(&mut rest).ok()?;
    if rest.get(1) != Some(&0xd0) {
        return None; // X.224 code is not Connection Confirm
    }
    // A Negotiation Failure is type 0x03. Only "TLS not allowed" (2) and "no certificate" (3) mean
    // the host falls back to legacy security; any other reason says nothing about it.
    if rest.get(6) == Some(&0x03) {
        return Some(if matches!(rest.get(10), Some(2 | 3)) { 0 } else { u32::MAX });
    }
    // An RDP Negotiation Response is type 0x02, length 0x0008, then the selected protocol (u32 LE).
    if let Some(w) = rest.windows(8).find(|w| w[0] == 0x02 && w[2] == 0x08 && w[3] == 0x00) {
        return Some(u32::from_le_bytes([w[4], w[5], w[6], w[7]]));
    }
    Some(0) // confirmed, but no negotiation response: legacy Standard RDP Security
}

// ───────────────────────── minimal TLS: read the server certificate CN ─────────────────────────

/// Send a TLS 1.2 ClientHello on an open socket and return the first certificate's subject CN.
fn tls_cn_on(s: &mut TcpStream) -> Option<String> {
    s.write_all(&client_hello()).ok()?;
    let der = read_server_cert(s)?;
    cn_from_cert(subject_of(&der)?)
}

/// One DER element: (tag, content, what follows it).
fn der_next(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, l) = (*b.first()?, *b.get(1)? as usize);
    let (len, at) = if l < 0x80 {
        (l, 2)
    } else {
        let n = l & 0x7f;
        if n == 0 || n > 3 {
            return None;
        }
        (b.get(2..2 + n)?.iter().fold(0, |a, x| a << 8 | *x as usize), 2 + n)
    };
    Some((tag, b.get(at..at + len)?, &b[at + len..]))
}

/// The subject of a certificate. The issuer, which has a CN of its own, comes before it.
fn subject_of(der: &[u8]) -> Option<&[u8]> {
    let (_, cert, _) = der_next(der)?;
    let (_, mut rest, _) = der_next(cert)?;
    if rest.first() == Some(&0xa0) {
        rest = der_next(rest)?.2; // version
    }
    for _ in 0..4 {
        rest = der_next(rest)?.2; // serial, signature algorithm, issuer, validity
    }
    der_next(rest).map(|x| x.1)
}

/// A TLS 1.2 ClientHello (no SNI, so the server returns its default certificate; offers only up to
/// 1.2 so the Certificate message is in the clear rather than encrypted as in TLS 1.3).
fn client_hello() -> Vec<u8> {
    let suites: &[u16] = &[0xc02f, 0xc030, 0xc02b, 0xc02c, 0x009c, 0x009d, 0xc013, 0xc014, 0x002f, 0x0035];
    let mut h = vec![3, 3]; // client_version TLS 1.2
    h.extend(it_ai_crypto::random_bytes::<32>().unwrap_or([7; 32]));
    h.push(0); // session_id length 0
    h.extend((suites.len() as u16 * 2).to_be_bytes());
    suites.iter().for_each(|c| h.extend(c.to_be_bytes()));
    h.extend([1, 0]); // compression methods: null
    let mut ext = Vec::new();
    ext.extend([0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x17, 0x00, 0x18, 0x00, 0x1d]); // supported_groups
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // ec_point_formats: uncompressed
    let sigs: &[u16] = &[0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806];
    ext.extend([0x00, 0x0d]); // signature_algorithms
    ext.extend(((sigs.len() * 2 + 2) as u16).to_be_bytes());
    ext.extend(((sigs.len() * 2) as u16).to_be_bytes());
    sigs.iter().for_each(|x| ext.extend(x.to_be_bytes()));
    h.extend((ext.len() as u16).to_be_bytes());
    h.extend(ext);
    let mut msg = vec![1u8, (h.len() >> 16) as u8, (h.len() >> 8) as u8, h.len() as u8]; // handshake: client_hello + 3-byte len
    msg.extend(h);
    let mut rec = vec![0x16, 3, 1]; // record: handshake, version 3.1 for compatibility
    rec.extend((msg.len() as u16).to_be_bytes());
    rec.extend(msg);
    rec
}

/// Read TLS handshake records, reassemble the handshake byte stream, and return the first
/// certificate in the Certificate (type 11) message.
fn read_server_cert(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut hs: Vec<u8> = Vec::new();
    let mut hdr = [0u8; 5];
    for _ in 0..24 {
        if s.read_exact(&mut hdr).is_err() {
            break;
        }
        if hdr[0] != 0x16 {
            break; // not a handshake record (e.g. an alert): give up cleanly
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len == 0 || len > (1 << 14) {
            break;
        }
        let mut rec = vec![0u8; len];
        if s.read_exact(&mut rec).is_err() {
            break;
        }
        hs.extend_from_slice(&rec);
        if let Some(cert) = first_cert(&hs) {
            return Some(cert);
        }
        if hs.len() > (1 << 18) {
            break;
        }
    }
    None
}

/// Walk the reassembled handshake messages and return the first certificate from a Certificate
/// (type 11) message. `None` means not present yet (the caller reads more) or malformed.
fn first_cert(hs: &[u8]) -> Option<Vec<u8>> {
    let u24 = |b: &[u8]| ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
    let mut i = 0;
    while i + 4 <= hs.len() {
        let len = u24(&hs[i + 1..i + 4]);
        let start = i + 4;
        let end = start.checked_add(len)?;
        if end > hs.len() {
            return None; // message not fully read yet
        }
        if hs[i] == 11 {
            let body = &hs[start..end];
            let list = body.get(3..)?; // skip certificates_length (3)
            let clen = u24(list.get(..3)?);
            let der = list.get(3..3 + clen)?;
            return Some(der.to_vec());
        }
        i = end;
    }
    None
}

/// The first Common Name in a certificate's subject, found by its AttributeType OID (2.5.4.3).
fn cn_from_cert(der: &[u8]) -> Option<String> {
    const CN_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
    let mut i = 0;
    while i + 7 <= der.len() {
        if der[i..i + 5] == CN_OID {
            let tag = der[i + 5];
            // DirectoryString choices: UTF8String, PrintableString, T61/IA5/Teletex.
            if matches!(tag, 0x0c | 0x13 | 0x14 | 0x16 | 0x12) {
                let len = der[i + 6] as usize;
                if len > 0 && len < 0x80 {
                    if let Some(s) = der.get(i + 7..i + 7 + len) {
                        let cn = String::from_utf8_lossy(s).trim().to_string();
                        if !cn.is_empty() {
                            return Some(cn);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests;
