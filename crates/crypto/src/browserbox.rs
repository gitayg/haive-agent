// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! A one-time box a browser can seal to with nothing but WebCrypto: P-256 ECDH, HKDF-SHA256,
//! AES-256-GCM. For a secret typed in the dashboard that only the device should see: the hub
//! passes it on, and neither its logs nor anything between can read it. It does not protect
//! against a hub that serves a changed page or its own key; nothing in a page from that hub could.
use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use aws_lc_rs::hkdf::{Salt, HKDF_SHA256};
use aws_lc_rs::rand::SystemRandom;

pub struct OneTime {
    key: EphemeralPrivateKey,
    public: Vec<u8>,
}

impl OneTime {
    pub fn new() -> Option<OneTime> {
        let key = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).ok()?;
        let public = key.compute_public_key().ok()?.as_ref().to_vec();
        Some(OneTime { key, public })
    }

    /// Uncompressed point, 65 bytes.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Open what was sealed to this key; it is spent either way. `info` is HKDF's, and the AAD.
    pub fn open(self, peer: &[u8], info: &[u8], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
        let salt = self.public;
        let k = agree_ephemeral(self.key, UnparsedPublicKey::new(&ECDH_P256, peer), (), |s| {
            let prk = Salt::new(HKDF_SHA256, &salt).extract(s);
            let okm = prk.expand(&[info], &AES_256_GCM).map_err(|_| ())?.into();
            Ok::<UnboundKey, ()>(okm)
        })
        .ok()?;
        let mut b = ct.to_vec();
        let n = LessSafeKey::new(k).open_in_place(Nonce::try_assume_unique_for_key(iv).ok()?, Aad::from(info), &mut b).ok()?.len();
        b.truncate(n);
        Some(b)
    }
}
