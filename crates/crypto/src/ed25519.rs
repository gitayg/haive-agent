// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

pub fn verify(key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (<&[u8; 32]>::try_from(key), <&[u8; 64]>::try_from(sig)) else {
        return false;
    };
    crate::imp::ed25519_verify(key, msg, sig)
}
