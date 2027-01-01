// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use super::*;

fn u24(n: usize) -> [u8; 3] {
    [(n >> 16) as u8, (n >> 8) as u8, n as u8]
}

// ───────────────────────── NetBIOS ─────────────────────────

fn name_entry(name: &str, suffix: u8, group: bool) -> Vec<u8> {
    let mut e = vec![b' '; 15];
    for (i, b) in name.bytes().take(15).enumerate() {
        e[i] = b;
    }
    e.push(suffix);
    let flags: u16 = if group { 0x8000 } else { 0x0000 };
    e.extend(flags.to_be_bytes());
    e
}

fn nbstat_response(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut r = vec![0u8; 12]; // header
    r.push(0x20); // encoded name
    r.extend([b'A'; 32]);
    r.push(0x00);
    r.extend([0x00, 0x21]); // type NBSTAT
    r.extend([0x00, 0x01]); // class IN
    r.extend([0x00, 0x00, 0x00, 0x00]); // ttl
    r.extend([0x00, 0x00]); // rdlength (not validated)
    r.push(entries.len() as u8); // name count
    for e in entries {
        r.extend(e);
    }
    r.extend([0x00, 0x0c, 0x29, 0x11, 0x22, 0x33]); // adapter MAC
    r
}

#[test]
fn reads_computer_workgroup_and_user() {
    let r = nbstat_response(&[
        name_entry("WORKSTATION01", 0x00, false), // computer (unique)
        name_entry("WORKSTATION01", 0x03, false), // messenger for the computer itself
        name_entry("ADMIN", 0x03, false),         // messenger for the logged-in user
        name_entry("WORKGROUP", 0x00, true),      // workgroup/domain (group)
    ]);
    let info = parse_nbstat(&r).expect("parsed");
    assert_eq!(info.computer, "WORKSTATION01");
    assert_eq!(info.workgroup, "WORKGROUP");
    assert_eq!(info.user, "ADMIN");
}

#[test]
fn nbstat_ignores_browser_election_name() {
    let r = nbstat_response(&[name_entry("__MSBROWSE__", 0x01, true), name_entry("PC7", 0x00, false)]);
    let info = parse_nbstat(&r).expect("parsed");
    assert_eq!(info.computer, "PC7");
    assert!(info.workgroup.is_empty());
}

#[test]
fn nbstat_rejects_an_empty_answer() {
    let r = nbstat_response(&[]);
    assert_eq!(parse_nbstat(&r), None);
}

#[test]
fn nbstat_does_not_panic_on_a_cut_answer() {
    let full = nbstat_response(&[name_entry("HOST", 0x00, false), name_entry("LAB", 0x00, true)]);
    for n in 0..=full.len() {
        let _ = parse_nbstat(&full[..n]);
    }
}

#[test]
fn nbstat_query_is_a_node_status_for_the_wildcard() {
    let q = nbstat_query();
    assert_eq!(q.len(), 50);
    assert_eq!(&q[4..6], &[0x00, 0x01]); // qdcount: one question
    assert_eq!(q[12], 0x20); // encoded-name length
    assert_eq!(&q[13..15], b"CK"); // '*' first-level encoded
    assert_eq!(&q[q.len() - 4..], &[0x00, 0x21, 0x00, 0x01]); // NBSTAT, class IN
}

// ───────────────────────── Intel AMT banner ─────────────────────────

#[test]
fn amt_version_is_read_from_the_server_banner() {
    assert_eq!(amt_version("Intel(R) Active Management Technology 12.0.64"), Some("12.0.64".to_string()));
    assert_eq!(amt_version("Intel(R) Active Management Technology 16.1.25.2020"), Some("16.1.25.2020".to_string()));
}

#[test]
fn amt_version_is_absent_without_a_number() {
    assert_eq!(amt_version("Intel(R) Active Management Technology"), None);
    assert_eq!(amt_version("nginx/1.24.0"), None);
}

// ───────────────────────── TLS certificate CN ─────────────────────────

#[test]
fn cn_is_read_from_a_utf8_string() {
    let mut der = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 10];
    der.extend(b"WIN-ABC123");
    assert_eq!(cn_from_cert(&der), Some("WIN-ABC123".to_string()));
}

#[test]
fn cn_is_read_from_a_printable_string() {
    let mut der = vec![0xaa, 0xbb, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 7];
    der.extend(b"srv.lan");
    assert_eq!(cn_from_cert(&der), Some("srv.lan".to_string()));
}

#[test]
fn cn_absent_when_there_is_no_common_name() {
    // The organizationName OID (2.5.4.10), not CN: must not be mistaken for a host name.
    let mut der = vec![0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 4];
    der.extend(b"Acme");
    assert_eq!(cn_from_cert(&der), None);
}

// ───────────────────────── TLS handshake: first certificate ─────────────────────────

fn handshake_with_cert(cert: &[u8]) -> Vec<u8> {
    let mut hs = Vec::new();
    // ServerHello (type 2), 4-byte body, comes first and must be skipped.
    hs.push(2);
    hs.extend(u24(4));
    hs.extend([0u8; 4]);
    // Certificate (type 11): certificates_length, then cert_length + DER.
    let mut list = Vec::new();
    list.extend(u24(cert.len()));
    list.extend(cert);
    let mut body = Vec::new();
    body.extend(u24(list.len()));
    body.extend(&list);
    hs.push(11);
    hs.extend(u24(body.len()));
    hs.extend(&body);
    hs
}

#[test]
fn first_cert_is_pulled_after_the_server_hello() {
    let cert = b"--fake-der-certificate--";
    let hs = handshake_with_cert(cert);
    assert_eq!(first_cert(&hs), Some(cert.to_vec()));
}

#[test]
fn first_cert_waits_for_a_complete_message() {
    let cert = b"--fake-der-certificate--";
    let hs = handshake_with_cert(cert);
    // Truncated mid-certificate: None (the reader asks for more), never a panic or a partial.
    assert_eq!(first_cert(&hs[..hs.len() - 3]), None);
    for n in 0..=hs.len() {
        let _ = first_cert(&hs[..n]);
    }
}

fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
    let mut o = vec![tag, 0x82, (v.len() >> 8) as u8, v.len() as u8];
    o.extend(v);
    o
}

#[test]
fn the_host_name_is_the_subject_not_the_issuer() {
    let name = |n: &str| {
        let mut v = vec![0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, n.len() as u8];
        v.extend(n.as_bytes());
        tlv(0x30, &v)
    };
    let tbs = [tlv(0xa0, &[2, 1, 2]), tlv(2, &[1]), tlv(0x30, &[]), name("Corp Issuing CA"), tlv(0x30, &[]), name("pc7.corp.lan")].concat();
    let der = tlv(0x30, &tlv(0x30, &tbs));
    assert_eq!(cn_from_cert(subject_of(&der).unwrap()).as_deref(), Some("pc7.corp.lan"));
    for n in 0..der.len() {
        let _ = subject_of(&der[..n]);
    }
}
