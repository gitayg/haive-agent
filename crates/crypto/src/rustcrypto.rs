// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The default build's implementations: what the call sites used before this crate existed.

use sha2::Digest;

pub struct Sha256(sha2::Sha256);

impl Sha256 {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Sha256(sha2::Sha256::new())
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha2::Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let (mut ipad, mut opad) = ([0x36u8; 64], [0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = sha2::Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    sha2::Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    crate::osrng::fill(buf)
}

pub fn ed25519_verify(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    use ed25519_dalek::{Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
}
