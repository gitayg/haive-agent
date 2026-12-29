// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The rustls provider for every TLS client and server in the process (ureq, reqwest,
//! the agent's LAN listener).
//!
//! Default build: rustls's aws-lc-rs provider as before (X25519MLKEM768 first, with an
//! X25519 share beside it; ChaCha20-Poly1305 allowed).
//!
//! FIPS build: `default_fips_provider()` (AES-GCM suites only; rustls compiles ChaCha20 out
//! under its `fips` feature) with the key exchange groups of docs/FIPS-MODE.md:
//! SECP256R1MLKEM768, then SECP256R1, then SECP384R1, never X25519. X25519MLKEM768 is kept,
//! second, because rustls reports it `fips()` in FIPS mode (ML-KEM-768 is its first share,
//! which under SP 800-56C rev 2 is the approved one) — and only while it does: every group is
//! kept only if its `fips()` is true.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

#[cfg(feature = "fips")]
pub fn provider() -> CryptoProvider {
    use rustls::crypto::aws_lc_rs::kx_group;
    let groups = [kx_group::SECP256R1MLKEM768, kx_group::X25519MLKEM768, kx_group::SECP256R1, kx_group::SECP384R1];
    CryptoProvider { kx_groups: groups.into_iter().filter(|g| g.fips()).collect(), ..rustls::crypto::default_fips_provider() }
}

#[cfg(not(feature = "fips"))]
pub fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Make [`provider`] the process default, for clients that build their own config from it
/// (reqwest, built with `rustls-tls-webpki-roots-no-provider`). In a FIPS build, also asserts
/// that a config built from the installed default the way reqwest builds one is `fips()`.
pub fn install_default() {
    let _ = provider().install_default();
    if crate::FIPS {
        let p = CryptoProvider::get_default().expect("a process default provider was just installed");
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(p))
            .with_safe_default_protocol_versions()
            .expect("the FIPS provider supports TLS 1.2 and 1.3")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert_client(&cfg);
    }
}

/// In a FIPS build, panic unless `cfg.fips()`. A FIPS build that built a non-FIPS TLS config is
/// a bug, not a condition to carry on through.
pub fn assert_client(cfg: &rustls::ClientConfig) {
    assert!(!crate::FIPS || cfg.fips(), "FIPS build: a TLS client config is not FIPS (rustls ClientConfig::fips() is false)");
}

pub fn assert_server(cfg: &rustls::ServerConfig) {
    assert!(!crate::FIPS || cfg.fips(), "FIPS build: a TLS server config is not FIPS (rustls ServerConfig::fips() is false)");
}

/// The ALPN id a 3.24+ controller offers (beside `http/1.1`) to ask an agent's LAN listener for
/// its ML-DSA-65 chain, docs/PQ-SIGNATURES.md part 3. The listener never selects it.
pub const PQ_CHAIN_ALPN: &[u8] = b"itai-pq/1";

/// Whether a PEM certificate chain and PEM private key are an ML-DSA-65 leaf and its key (the key
/// loads in [`provider`], signs ML-DSA-65, and matches the leaf). An older hub answers an
/// `"alg": "ml-dsa-65"` certificate request with an ECDSA leaf: false.
pub fn is_mldsa65_pair(cert_pem: &[u8], key_pem: &[u8]) -> bool {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let (Ok(chain), Ok(key)) = (CertificateDer::pem_slice_iter(cert_pem).collect::<Result<Vec<_>, _>>(), PrivateKeyDer::from_pem_slice(key_pem)) else {
        return false;
    };
    match rustls::sign::CertifiedKey::from_der(chain, key, &provider()) {
        Ok(ck) => ck.key.choose_scheme(&[rustls::SignatureScheme::ML_DSA_65]).is_some() && ck.keys_match().is_ok(),
        Err(_) => false,
    }
}

/// The controller's LAN-direct client config: trusts the hub's ECDSA CA (`/m/ca`) and, from hub
/// 3.43.0, its ML-DSA-65 CA (`/m/ca-mldsa`). Only with the ML-DSA CA does it offer ALPN
/// [`PQ_CHAIN_ALPN`] (before `http/1.1`): the signal tells an agent "I trust your ML-DSA chain", so
/// it is never sent without that trust. None if the ECDSA CA does not parse; an ML-DSA CA that
/// does not parse is left out, signal and all.
pub fn lan_client_config(ca: &[u8], ca_mldsa: Option<&[u8]>) -> Option<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    fn add(roots: &mut rustls::RootCertStore, pem: &[u8]) -> Option<()> {
        let ders = CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>().ok()?;
        let (added, _) = roots.add_parsable_certificates(ders);
        (added > 0).then_some(())
    }
    let mut roots = rustls::RootCertStore::empty();
    add(&mut roots, ca)?;
    let pq = ca_mldsa.and_then(|pem| add(&mut roots, pem)).is_some();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = match pq {
        true => vec![PQ_CHAIN_ALPN.to_vec(), b"http/1.1".to_vec()],
        false => vec![b"http/1.1".to_vec()],
    };
    assert_client(&cfg);
    Some(cfg)
}

/// A client that takes any certificate, for asking devices on the local network (cameras,
/// printers, switches) what they are: they present self-signed ones. Whoever answers can claim
/// anything, so use it only to read what is treated as a claim, and never send a secret over it.
pub fn unverified_client() -> Arc<rustls::ClientConfig> {
    let p = Arc::new(provider());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&p))
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(p)))
        .with_no_client_auth();
    assert_client(&cfg);
    Arc::new(cfg)
}

#[derive(Debug)]
struct AnyCert(Arc<CryptoProvider>);

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer, d: &rustls::DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
