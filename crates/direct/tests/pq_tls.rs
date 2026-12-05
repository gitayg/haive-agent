// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Post-quantum TLS for the controllers' reqwest clients (`itai`, `it-ai-mcp`, the
//! LAN-direct leg), in-process (no network): a client built the way production builds
//! it must reach a server that offers ONLY X25519MLKEM768.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// One connection, X25519MLKEM768 only. Answers `200 ok` when the handshake completes and
/// sends the group it negotiated (None when the client offered nothing it accepts).
fn pq_only_server() -> (u16, String, mpsc::Receiver<Option<String>>) {
    server_offering(aws_lc_rs::kx_group::X25519MLKEM768)
}

const FIPS: bool = cfg!(feature = "fips");

/// [`pq_only_server`] for any one group.
fn server_offering(group: &'static dyn SupportedKxGroup) -> (u16, String, mpsc::Receiver<Option<String>>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = CertificateDer::from(ck.cert.der().to_vec());
    let key = PrivateKeyDer::from_pem_slice(ck.key_pair.serialize_pem().as_bytes()).unwrap();
    let provider = CryptoProvider { kx_groups: vec![group], ..aws_lc_rs::default_provider() };
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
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
        if !conn.is_handshaking() {
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut req = [0u8; 4096];
            let _ = tls.read(&mut req);
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = tls.flush();
        }
    });
    (port, ck.cert.pem(), rx)
}

fn negotiated(rx: mpsc::Receiver<Option<String>>) -> Option<String> {
    rx.recv_timeout(Duration::from_secs(10)).unwrap()
}

/// The LAN-direct client (`Controller::ca_client`) and a client given `HAIVE_CAFILE`:
/// production's provider install plus an extra trusted root. The request succeeds.
#[tokio::test]
async fn a_client_trusting_the_server_negotiates_x25519mlkem768() {
    it_ai_direct::install_crypto_provider();
    let (port, ca, group) = pq_only_server();
    let client = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
        .build()
        .unwrap();
    let resp = client.get(format!("https://localhost:{port}/")).send().await;
    assert_eq!(negotiated(group).as_deref(), Some("X25519MLKEM768"), "{resp:?}");
    assert_eq!(resp.unwrap().text().await.unwrap(), "ok");
}

/// The hub client (`build_client` in itai / it-ai-mcp, no cafile): it does not trust this
/// self-signed server, so it fails on the certificate, after the key exchange the server
/// recorded.
#[tokio::test]
async fn the_hub_client_negotiates_x25519mlkem768() {
    it_ai_direct::install_crypto_provider();
    let (port, _, group) = pq_only_server();
    let err = reqwest::Client::builder().build().unwrap().get(format!("https://localhost:{port}/")).send().await.unwrap_err();
    assert_eq!(negotiated(group).as_deref(), Some("X25519MLKEM768"), "{err:?}");
    assert!(format!("{err:?}").contains("UnknownIssuer"), "{err:?}");
}

/// The FIPS hub client (`--features fips`) offers SECP256R1MLKEM768 first; the default one
/// does not offer it at all.
#[tokio::test]
async fn the_hub_client_negotiates_secp256r1mlkem768_in_a_fips_build() {
    it_ai_direct::install_crypto_provider();
    let (port, _, group) = server_offering(aws_lc_rs::kx_group::SECP256R1MLKEM768);
    let err = reqwest::Client::builder().build().unwrap().get(format!("https://localhost:{port}/")).send().await.unwrap_err();
    if FIPS {
        assert_eq!(negotiated(group).as_deref(), Some("secp256r1MLKEM768"), "{err:?}");
        assert!(format!("{err:?}").contains("UnknownIssuer"), "{err:?}");
    } else {
        assert_eq!(negotiated(group), None, "{err:?}");
    }
}

/// A FIPS client never offers X25519: against a server with only X25519 the handshake fails.
#[tokio::test]
async fn the_hub_client_and_an_x25519_only_server() {
    it_ai_direct::install_crypto_provider();
    let (port, _, group) = server_offering(aws_lc_rs::kx_group::X25519);
    let err = reqwest::Client::builder().build().unwrap().get(format!("https://localhost:{port}/")).send().await.unwrap_err();
    if FIPS {
        assert_eq!(negotiated(group), None, "{err:?}");
        assert!(!format!("{err:?}").contains("UnknownIssuer"), "the handshake must fail before the certificate: {err:?}");
    } else {
        assert_eq!(negotiated(group).as_deref(), Some("X25519"), "{err:?}");
    }
}

#[test]
fn the_installed_provider_is_fips_exactly_in_a_fips_build() {
    it_ai_direct::install_crypto_provider();
    assert_eq!(rustls::crypto::CryptoProvider::get_default().unwrap().fips(), FIPS);
}
