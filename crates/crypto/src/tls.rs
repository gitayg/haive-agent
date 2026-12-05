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
