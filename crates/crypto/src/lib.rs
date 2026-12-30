// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The one place the agent, `itai` and `it-ai-mcp` get their cryptography from.
//!
//! The default build keeps what each call site used before (sha2, ed25519-dalek's
//! `verify_strict`, a hand-written HMAC, the OS random number generator). The FIPS build
//! (`--features fips`, docs/FIPS-MODE.md) does every one of these through `aws-lc-rs` on the
//! AWS-LC FIPS module, and its TLS through `rustls::crypto::default_fips_provider()`. Call
//! sites never branch on the build; they call this crate.

#[cfg(feature = "fips")]
mod awslc;
#[cfg(not(feature = "fips"))]
mod rustcrypto;
#[cfg(not(feature = "fips"))]
mod osrng;
mod ed25519;
mod mldsa;
#[cfg(not(feature = "fips"))]
pub mod legacy;
/// Length of a raw ML-DSA-65 public key.
pub use mldsa::PUBLIC_KEY_LEN as MLDSA65_PUBLIC_LEN;
pub mod browserbox;
pub mod pq;
pub mod tls;
pub mod usm;

#[cfg(feature = "fips")]
use awslc as imp;
#[cfg(not(feature = "fips"))]
use rustcrypto as imp;

pub use imp::Sha256;

/// True in a FIPS build.
pub const FIPS: bool = cfg!(feature = "fips");

/// Whether the AWS-LC FIPS module is loaded and passed its power-on self-tests. Always an
/// error in the default build, which links the non-FIPS AWS-LC.
pub fn fips_mode() -> Result<(), &'static str> {
    aws_lc_rs::try_fips_mode()
}

/// The first thing a FIPS build's `main` does: refuse to run unless the FIPS module is
/// loaded and passed its self-tests. Does nothing in the default build.
pub fn startup_gate() {
    if FIPS {
        if let Err(e) = fips_mode() {
            eprintln!("FIPS build: the AWS-LC FIPS module is not in FIPS mode ({e}); refusing to start");
            std::process::exit(1);
        }
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    imp::hmac_sha256(key, msg)
}

/// N bytes from a cryptographically secure generator (in a FIPS build, the module's DRBG).
pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    imp::fill_random(&mut b)?;
    Ok(b)
}

/// A raw 64-byte ed25519 signature over `msg` by the raw 32-byte public `key`. False on any
/// malformed input, never panics. Rejects what ed25519-dalek's `verify_strict` rejects
/// (small-order keys and `R`, non-canonical `s`), in both builds.
pub fn ed25519_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    ed25519::verify(key, msg, sig)
}

/// Length of a raw ML-DSA-65 public key (FIPS 204), and of one of its signatures.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = mldsa::PUBLIC_KEY_LEN;
pub const MLDSA65_SIGNATURE_LEN: usize = mldsa::SIGNATURE_LEN;

/// A pure ML-DSA-65 signature (empty context) over `msg` by the raw 1952-byte public `key`, as
/// `openssl pkeyutl -sign -rawin` makes one. False on any malformed input, never panics.
pub fn mldsa65_verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    mldsa::verify(key, msg, sig)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests;
