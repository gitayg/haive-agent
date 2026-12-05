// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Post-quantum TLS, both directions the agent speaks it, in-process (no network):
//! the outbound ureq client (relay, file pulls, updates) and the LAN listener
//! (tiny_http `ssl-rustls`). Each side is built exactly as production builds it.
//!
//! Run in both builds: `cargo test -p it-ai-agent --test pq_tls` and the same with
//! `--features fips`, where the client and listener offer SECP256R1MLKEM768 first and never
//! X25519 (docs/FIPS-MODE.md).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

const PQ: &dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;
const CLASSICAL: &dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519;
const FIPS_PQ: &dyn SupportedKxGroup = aws_lc_rs::kx_group::SECP256R1MLKEM768;
const FIPS: bool = cfg!(feature = "fips");

fn provider_with(groups: &[&'static dyn SupportedKxGroup]) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider { kx_groups: groups.to_vec(), ..aws_lc_rs::default_provider() })
}

/// A TLS server that offers ONLY X25519MLKEM768, for one connection. Sends the group it
/// negotiated (None when the client offered nothing it accepts) once the handshake ends.
fn pq_only_server() -> (u16, mpsc::Receiver<Option<String>>) {
    server_offering(PQ)
}

/// [`pq_only_server`] for any one group.
fn server_offering(group: &'static dyn SupportedKxGroup) -> (u16, mpsc::Receiver<Option<String>>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::from_pem_slice(ck.key_pair.serialize_pem().as_bytes()).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(provider_with(&[group]))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut conn = rustls::ServerConnection::new(Arc::new(cfg)).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                break;
            }
        }
        let _ = tx.send(conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())));
    });
    (port, rx)
}

/// The agent's outbound client is ureq's default agent (`ureq::get`, `AgentBuilder::new()`):
/// it must offer X25519MLKEM768. It does not trust this self-signed server, so the call
/// fails on the certificate, which comes after the key exchange the server recorded.
#[test]
fn ureq_default_client_negotiates_x25519mlkem768() {
    let (port, group) = pq_only_server();
    let err = ureq::AgentBuilder::new().build().get(&format!("https://localhost:{port}/")).call().unwrap_err();
    let got = group.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(got.as_deref(), Some("X25519MLKEM768"), "client error: {err}");
    assert!(err.to_string().contains("UnknownIssuer"), "{err}");
}

/// The FIPS client's first group is the hybrid SECP256R1MLKEM768 (P-256 + ML-KEM-768). The
/// default client does not offer it, so the server finds nothing in common.
#[test]
fn ureq_default_client_negotiates_secp256r1mlkem768_in_a_fips_build() {
    let (port, group) = server_offering(FIPS_PQ);
    let err = ureq::AgentBuilder::new().build().get(&format!("https://localhost:{port}/")).call().unwrap_err();
    let got = group.recv_timeout(Duration::from_secs(10)).unwrap();
    if FIPS {
        assert_eq!(got.as_deref(), Some("secp256r1MLKEM768"), "client error: {err}");
        assert!(err.to_string().contains("UnknownIssuer"), "{err}");
    } else {
        assert_eq!(got, None, "client error: {err}");
    }
}

/// A FIPS client never offers X25519, so a server with only X25519 fails the handshake.
#[test]
fn ureq_default_client_and_an_x25519_only_server() {
    let (port, group) = server_offering(CLASSICAL);
    let err = ureq::AgentBuilder::new().build().get(&format!("https://localhost:{port}/")).call().unwrap_err();
    let got = group.recv_timeout(Duration::from_secs(10)).unwrap();
    if FIPS {
        assert_eq!(got, None, "client error: {err}");
        assert!(!err.to_string().contains("UnknownIssuer"), "the handshake must fail before the certificate: {err}");
    } else {
        assert_eq!(got.as_deref(), Some("X25519"), "client error: {err}");
    }
}

/// A cert/key pair the way the agent gets one: `tls.rs` (rcgen self-signed) or the hub's
/// `ca.rs` `sign_leaf` (an ECDSA P-256 leaf signed by the hub CA). Returns
/// (cert_pem, key_pem, root the client trusts).
fn agent_cert(hub_signed: bool) -> (Vec<u8>, Vec<u8>, CertificateDer<'static>) {
    let sans = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    if !hub_signed {
        let ck = rcgen::generate_simple_self_signed(sans).unwrap();
        let root = CertificateDer::from(ck.cert.der().to_vec());
        return (ck.cert.pem().into_bytes(), ck.key_pair.serialize_pem().into_bytes(), root);
    }
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(sans).unwrap().signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    let root = CertificateDer::from(ca_cert.der().to_vec());
    (leaf.pem().into_bytes(), leaf_key.serialize_pem().into_bytes(), root)
}

/// The agent's LAN listener (`http.rs` `build_server`): tiny_http `Server::https`.
fn lan_server(cert: Vec<u8>, key: Vec<u8>) -> u16 {
    let server = tiny_http::Server::https("127.0.0.1:0", tiny_http::SslConfig { certificate: cert, private_key: key }).unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for rq in server.incoming_requests() {
            let _ = rq.respond(tiny_http::Response::from_string("ok"));
        }
    });
    port
}

/// Connects offering ONLY `group`; returns the negotiated group and the HTTP response.
fn lan_get(port: u16, root: CertificateDer<'static>, group: &'static dyn SupportedKxGroup) -> Result<(String, String), String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let cfg = rustls::ClientConfig::builder_with_provider(provider_with(&[group]))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    let mut resp = String::new();
    let _ = tls.read_to_string(&mut resp);
    let got = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).ok_or("no group")?;
    Ok((got, resp))
}

fn lan_negotiates(hub_signed: bool, group: &'static dyn SupportedKxGroup, want: &str) {
    let (cert, key, root) = agent_cert(hub_signed);
    let port = lan_server(cert, key);
    let (got, resp) = lan_get(port, root, group).unwrap();
    assert_eq!(got, want);
    assert!(resp.starts_with("HTTP/1.1 200") && resp.ends_with("ok"), "{resp}");
}

#[test]
fn lan_listener_negotiates_x25519mlkem768_with_a_pq_only_client() {
    lan_negotiates(false, PQ, "X25519MLKEM768");
    lan_negotiates(true, PQ, "X25519MLKEM768");
}

#[test]
fn lan_listener_falls_back_to_x25519_for_a_classical_client() {
    if FIPS {
        for hub_signed in [false, true] {
            let (cert, key, root) = agent_cert(hub_signed);
            let port = lan_server(cert, key);
            assert!(lan_get(port, root, CLASSICAL).is_err(), "a FIPS listener must refuse X25519");
        }
        return;
    }
    lan_negotiates(false, CLASSICAL, "X25519");
    lan_negotiates(true, CLASSICAL, "X25519");
}

#[test]
fn lan_listener_negotiates_secp256r1mlkem768_in_a_fips_build() {
    if FIPS {
        lan_negotiates(false, FIPS_PQ, "secp256r1MLKEM768");
        lan_negotiates(true, FIPS_PQ, "secp256r1MLKEM768");
    } else {
        let (cert, key, root) = agent_cert(false);
        assert!(lan_get(lan_server(cert, key), root, FIPS_PQ).is_err(), "the default listener does not offer it");
    }
}

#[test]
fn the_agent_is_built_the_way_it_says() {
    assert_eq!(it_ai_crypto::FIPS, FIPS);
    assert_eq!(it_ai_crypto::fips_mode().is_ok(), FIPS, "{:?}", it_ai_crypto::fips_mode());
}

// LAN certificates, docs/PQ-SIGNATURES.md part 3. Chains made with OpenSSL 4.1.0 (`req -newkey
// ML-DSA-65` / `ec P-256`, crates/crypto/src/testdata/lan): an ECDSA CA + leaf and an ML-DSA-65
// CA + leaf, SANs localhost and 127.0.0.1.
const LEAF_ECDSA: (&str, &str) = (include_str!("../../crypto/src/testdata/lan/leaf-ecdsa.pem"), include_str!("../../crypto/src/testdata/lan/leaf-ecdsa.key"));
const LEAF_MLDSA: (&str, &str) = (include_str!("../../crypto/src/testdata/lan/leaf-mldsa65.pem"), include_str!("../../crypto/src/testdata/lan/leaf-mldsa65.key"));
const CA_ECDSA: &str = include_str!("../../crypto/src/testdata/lan/ca-ecdsa.pem");
const CA_MLDSA: &str = include_str!("../../crypto/src/testdata/lan/ca-mldsa65.pem");
const PQ_ALPN: &[u8] = b"itai-pq/1";

fn pair(p: (&str, &str)) -> tiny_http::SslConfig {
    tiny_http::SslConfig { certificate: p.0.as_bytes().to_vec(), private_key: p.1.as_bytes().to_vec() }
}

/// The LAN listener as `http.rs` `build_server` builds it: `Server::https_pq` with the ECDSA
/// chain and, when the agent holds one, the ML-DSA-65 chain.
fn lan_server_pq(pq: bool) -> u16 {
    let server = tiny_http::Server::https_pq("127.0.0.1:0", pair(LEAF_ECDSA), pq.then(|| pair(LEAF_MLDSA))).unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for rq in server.incoming_requests() {
            let _ = rq.respond(tiny_http::Response::from_string("ok"));
        }
    });
    port
}

fn leaf_der(pem: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem.as_bytes()).unwrap().to_vec()
}

struct Seen {
    leaf: Vec<u8>,
    alpn: Option<Vec<u8>>,
    resp: String,
}

/// A controller: trusts `cas`, offers `alpn`, and the signature schemes of `provider`.
fn controller_get(port: u16, cas: &[&str], alpn: &[&[u8]], provider: CryptoProvider) -> Result<Seen, String> {
    let mut roots = rustls::RootCertStore::empty();
    for ca in cas {
        roots.add(CertificateDer::from_pem_slice(ca.as_bytes()).unwrap()).unwrap();
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let mut conn = rustls::ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    let mut resp = String::new();
    let _ = tls.read_to_string(&mut resp);
    let leaf = conn.peer_certificates().and_then(|c| c.first()).ok_or("no peer certificate")?.to_vec();
    Ok(Seen { leaf, alpn: conn.alpn_protocol().map(|a| a.to_vec()), resp })
}

fn assert_served(seen: &Seen, leaf_pem: &str, what: &str) {
    assert!(seen.leaf == leaf_der(leaf_pem), "{what}: the wrong chain was served");
    assert!(seen.resp.starts_with("HTTP/1.1 200") && seen.resp.ends_with("ok"), "{what}: {}", seen.resp);
}

/// A 3.24+ controller (both CAs, ALPN `itai-pq/1` + `http/1.1`) gets the ML-DSA-65 chain from an
/// agent holding one, verifies it, and the connection settles on http/1.1.
#[test]
fn a_pq_controller_gets_the_ml_dsa_chain() {
    let port = lan_server_pq(true);
    let seen = controller_get(port, &[CA_ECDSA, CA_MLDSA], &[PQ_ALPN, b"http/1.1"], it_ai_crypto::tls::provider()).unwrap();
    assert_served(&seen, LEAF_MLDSA.0, "pq controller");
    assert_eq!(seen.alpn.as_deref(), Some(&b"http/1.1"[..]));
    // It verified the ML-DSA chain: trusting only the ML-DSA CA works, only the ECDSA CA does not.
    assert_served(&controller_get(port, &[CA_MLDSA], &[PQ_ALPN, b"http/1.1"], it_ai_crypto::tls::provider()).unwrap(), LEAF_MLDSA.0, "ml-dsa CA only");
    let err = controller_get(port, &[CA_ECDSA], &[PQ_ALPN, b"http/1.1"], it_ai_crypto::tls::provider()).err().unwrap();
    assert!(err.contains("UnknownIssuer"), "{err}");
}

/// A 3.22/3.23 controller: ECDSA CA only, ALPN `http/1.1` (reqwest without http2) or none, and
/// ML-DSA-65 in its signature_algorithms (rustls 0.23.48 offers it by default). It gets ECDSA.
#[test]
fn an_older_controller_offering_ml_dsa_still_gets_ecdsa() {
    let provider = it_ai_crypto::tls::provider();
    assert!(
        provider.signature_verification_algorithms.supported_schemes().contains(&rustls::SignatureScheme::ML_DSA_65),
        "the old-controller case needs ML-DSA-65 in signature_algorithms"
    );
    let port = lan_server_pq(true);
    for alpn in [&[&b"http/1.1"[..]][..], &[]] {
        let seen = controller_get(port, &[CA_ECDSA], alpn, it_ai_crypto::tls::provider()).unwrap();
        assert_served(&seen, LEAF_ECDSA.0, "old controller");
    }
}

/// `itai-pq/1` without ML-DSA-65 among the signature schemes: ECDSA (the ML-DSA key could not
/// sign the handshake).
#[test]
fn the_alpn_signal_alone_without_ml_dsa_gets_ecdsa() {
    let mut provider = it_ai_crypto::tls::provider();
    let mut algs = provider.signature_verification_algorithms;
    let mapping: Vec<_> = algs.mapping.iter().filter(|(s, _)| !matches!(s, rustls::SignatureScheme::ML_DSA_44 | rustls::SignatureScheme::ML_DSA_65 | rustls::SignatureScheme::ML_DSA_87)).cloned().collect();
    algs.mapping = Box::leak(mapping.into_boxed_slice());
    provider.signature_verification_algorithms = algs;
    let seen = controller_get(lan_server_pq(true), &[CA_ECDSA, CA_MLDSA], &[PQ_ALPN, b"http/1.1"], provider).unwrap();
    assert_served(&seen, LEAF_ECDSA.0, "no ml-dsa offered");
}

/// A 3.24+ controller and an agent holding only ECDSA (an older hub gave it no ML-DSA leaf).
#[test]
fn a_pq_controller_and_an_ecdsa_only_agent() {
    let seen = controller_get(lan_server_pq(false), &[CA_ECDSA, CA_MLDSA], &[PQ_ALPN, b"http/1.1"], it_ai_crypto::tls::provider()).unwrap();
    assert_served(&seen, LEAF_ECDSA.0, "ecdsa-only agent");
}

/// The second chain must be ML-DSA-65: an ECDSA pair there is refused when the listener is built.
#[test]
fn the_pq_chain_must_be_ml_dsa_65() {
    let err = tiny_http::Server::https_pq("127.0.0.1:0", pair(LEAF_ECDSA), Some(pair(LEAF_ECDSA))).err().unwrap();
    assert!(err.to_string().contains("not ML-DSA-65"), "{err}");
}
