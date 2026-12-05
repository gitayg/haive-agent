// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Signatures on self-update binaries.
//!
//! CI signs every release asset with each key in [`UPDATE_KEYS`] and publishes
//! one detached signature per key next to it, at `<asset><suffix>`. A self-update
//! is applied ONLY if the signature for EVERY configured algorithm verifies over
//! the exact bytes — so a malicious/compromised hub, a MITM on a plaintext LAN
//! `/bin/` fetch, or an unauthenticated `/update` caller cannot push a trojaned
//! binary. This is the primary defense; transport (HTTPS) is secondary.
//!
//! All, not any: adding an algorithm (ML-DSA, say) adds a requirement, so a
//! binary is then only as forgeable as the strongest key, never the weakest.

/// One release-signing key: its algorithm, public key, the suffix its detached
/// signature is published under, and how to check that signature.
pub(crate) struct UpdateKey {
    // Names the entry for people and tests; verification goes by `verify`.
    #[allow(dead_code)]
    pub alg: &'static str,
    pub pubkey: &'static [u8],
    pub suffix: &'static str,
    verify: fn(pubkey: &[u8], bytes: &[u8], sig: &[u8]) -> bool,
}

/// Every key a release must be signed with. CI holds the private halves as repo
/// secrets (`UPDATE_SIGNING_KEY` for ed25519).
pub(crate) const UPDATE_KEYS: &[UpdateKey] =
    &[UpdateKey { alg: "ed25519", pubkey: &ED25519_PUBKEY, suffix: ".sig", verify: verify_ed25519 }];

const ED25519_PUBKEY: [u8; 32] = [
    0x00, 0x50, 0x77, 0x5c, 0x22, 0xeb, 0x07, 0xdc, 0x22, 0xd0, 0xb5, 0x29, 0xb5, 0xf6, 0x80, 0xde,
    0x6e, 0x80, 0x07, 0xbf, 0x4d, 0x7e, 0x1b, 0xe5, 0xed, 0x37, 0xb6, 0x41, 0xf5, 0xfc, 0x5f, 0x92,
];

/// A detached ed25519 signature (raw 64 bytes). False on any malformed input —
/// never panics.
fn verify_ed25519(pubkey: &[u8], bytes: &[u8], sig: &[u8]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Some(vk) = pubkey.try_into().ok().and_then(|k| VerifyingKey::from_bytes(k).ok()) else {
        return false;
    };
    let Ok(raw) = <[u8; 64]>::try_from(sig) else {
        return false;
    };
    vk.verify_strict(bytes, &Signature::from_bytes(&raw)).is_ok()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SigError {
    /// A configured algorithm's signature could not be fetched, or was empty.
    Missing,
    /// A signature was present and did not verify.
    Invalid,
}

/// Verify `bytes` against every key in [`UPDATE_KEYS`]. `fetch(suffix)` returns
/// the detached signature published at `<asset><suffix>`.
pub(crate) fn verify_update(bytes: &[u8], fetch: impl Fn(&str) -> Option<Vec<u8>>) -> Result<(), SigError> {
    verify_with(UPDATE_KEYS, bytes, fetch)
}

/// For callers that fetched only `<asset>.sig`. Once [`UPDATE_KEYS`] holds a
/// second key this refuses every update (that key's signature is missing), so
/// those callers must move to [`verify_update`] in the same change.
#[cfg(test)]
pub(crate) fn verify_update_sig(bytes: &[u8], sig: &[u8]) -> bool {
    verify_update(bytes, |suffix| (suffix == ".sig").then(|| sig.to_vec())).is_ok()
}

fn verify_with(keys: &[UpdateKey], bytes: &[u8], fetch: impl Fn(&str) -> Option<Vec<u8>>) -> Result<(), SigError> {
    for k in keys {
        let sig = fetch(k.suffix).filter(|s| !s.is_empty()).ok_or(SigError::Missing)?;
        if !(k.verify)(k.pubkey, bytes, &sig) {
            return Err(SigError::Invalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
