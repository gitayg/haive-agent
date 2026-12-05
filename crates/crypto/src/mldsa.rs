// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// ML-DSA-65 (FIPS 204) verify, docs/PQ-SIGNATURES.md: pure ML-DSA with an empty context string,
// the raw 1952-byte public key, a 3309-byte signature. aws-lc-rs in both builds (no `unstable`
// feature needed from 1.18): in the FIPS build that is the AWS-LC FIPS module.

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};

pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

pub fn verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    // aws-lc-rs also parses a DER SubjectPublicKeyInfo here; the contract is the raw key only.
    key.len() == PUBLIC_KEY_LEN && sig.len() == SIGNATURE_LEN && UnparsedPublicKey::new(&ML_DSA_65, key).verify(msg, sig).is_ok()
}
