// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The FIPS build's implementations: every one is a call into the AWS-LC FIPS module through
// aws-lc-rs (FIPS 180-4 SHA-256, FIPS 198-1 HMAC, SP 800-90A DRBG, FIPS 186-5 Ed25519).

use aws_lc_rs::{digest, hmac, rand, signature};

pub struct Sha256(digest::Context);

impl Sha256 {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Sha256(digest::Context::new(&digest::SHA256))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; 32] {
        self.0.finish().as_ref().try_into().expect("SHA-256 is 32 bytes")
    }
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg).as_ref().try_into().expect("HMAC-SHA-256 is 32 bytes")
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    use rand::SecureRandom;
    rand::SystemRandom::new().fill(buf).map_err(|_| "the FIPS module's random number generator failed".to_string())
}

/// AWS-LC's Ed25519 verify is the cofactorless equation without ed25519-dalek's
/// `verify_strict` checks: it accepts the identity point as a public key, with `R` = identity
/// and `s` = 0, for every message. So the key and `R` are first refused if they encode a
/// small-order point, which is what `verify_strict` refuses; the signature check itself is the
/// module's.
pub fn ed25519_verify(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let r: &[u8; 32] = sig[..32].try_into().expect("64 = 32 + 32");
    !small_order(key) && !small_order(r) && signature::UnparsedPublicKey::new(&signature::ED25519, key).verify(msg, sig).is_ok()
}

/// The encodings of the eight small-order points of edwards25519 with the sign bit cleared:
/// 0 (order 4), 1 (order 1), the two y of the order-8 points, p-1 (order 2), and the
/// non-canonical p (= 0) and p+1 (= 1). `SMALL_ORDER` in the tests checks this list against
/// curve25519-dalek's `EIGHT_TORSION`.
pub(crate) const SMALL_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf, 0xac,
        0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20, 0x53,
        0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    ],
    {
        let mut b = [0xff; 32];
        b[0] = 0xec;
        b[31] = 0x7f;
        b
    },
    {
        let mut b = [0xff; 32];
        b[0] = 0xed;
        b[31] = 0x7f;
        b
    },
    {
        let mut b = [0xff; 32];
        b[0] = 0xee;
        b[31] = 0x7f;
        b
    },
];

fn small_order(p: &[u8; 32]) -> bool {
    let mut m = *p;
    m[31] &= 0x7f;
    SMALL_ORDER.contains(&m)
}
