// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The keys and ciphers of SNMPv3's user security model: RFC 3414 (keys, MD5 and SHA-1),
//! RFC 7860 (SHA-2) and RFC 3826 (AES in CFB mode). MD5 and SHA-1 are there because older network
//! devices have nothing newer; a FIPS build does not have them, and no build has DES.

use aws_lc_rs::cipher::{DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey, AES_128, AES_256};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::{digest, hmac};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    #[cfg(not(feature = "fips"))]
    Md5,
    #[cfg(not(feature = "fips"))]
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl Auth {
    pub fn parse(s: &str) -> Option<Auth> {
        Some(match s {
            #[cfg(not(feature = "fips"))]
            "md5" => Auth::Md5,
            #[cfg(not(feature = "fips"))]
            "sha1" => Auth::Sha1,
            "sha224" => Auth::Sha224,
            "sha256" => Auth::Sha256,
            "sha384" => Auth::Sha384,
            "sha512" => Auth::Sha512,
            _ => return None,
        })
    }

    /// Bytes of the code in a message.
    pub fn mac_len(self) -> usize {
        match self {
            #[cfg(not(feature = "fips"))]
            Auth::Md5 | Auth::Sha1 => 12,
            Auth::Sha224 => 16,
            Auth::Sha256 => 24,
            Auth::Sha384 => 32,
            Auth::Sha512 => 48,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            #[cfg(not(feature = "fips"))]
            Auth::Md5 => return crate::legacy::md5(data).to_vec(),
            #[cfg(not(feature = "fips"))]
            Auth::Sha1 => return crate::legacy::sha1(data),
            Auth::Sha224 => &digest::SHA224,
            Auth::Sha256 => &digest::SHA256,
            Auth::Sha384 => &digest::SHA384,
            Auth::Sha512 => &digest::SHA512,
        };
        digest::digest(alg, data).as_ref().to_vec()
    }

    /// The code of `msg`, cut to `mac_len`.
    pub fn mac(self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let alg = match self {
            #[cfg(not(feature = "fips"))]
            Auth::Md5 => {
                // The localized key is one hash long, so never longer than a block.
                let pad = |x: u8| (0..64).map(|i| key.get(i).copied().unwrap_or(0) ^ x).collect::<Vec<u8>>();
                let inner = crate::legacy::md5(&[pad(0x36), msg.to_vec()].concat());
                return crate::legacy::md5(&[pad(0x5c), inner.to_vec()].concat())[..12].to_vec();
            }
            #[cfg(not(feature = "fips"))]
            Auth::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Auth::Sha224 => hmac::HMAC_SHA224,
            Auth::Sha256 => hmac::HMAC_SHA256,
            Auth::Sha384 => hmac::HMAC_SHA384,
            Auth::Sha512 => hmac::HMAC_SHA512,
        };
        hmac::sign(&hmac::Key::new(alg, key), msg).as_ref()[..self.mac_len()].to_vec()
    }

    /// The key of `password` on the device whose engine is `engine` (RFC 3414 A.2).
    pub fn key(self, password: &[u8], engine: &[u8]) -> Vec<u8> {
        if password.is_empty() {
            return vec![];
        }
        let long: Vec<u8> = password.iter().copied().cycle().take(1 << 20).collect();
        let ku = self.hash(&long);
        self.hash(&[&ku[..], engine, &ku].concat())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priv {
    Aes128,
    /// AES-256 with a short hash needs a longer key. No standard says how: this is what net-snmp
    /// and most makers do (draft-blumenthal-aes-usm).
    Aes256,
    /// As Cisco and some others lengthen it (draft-reeder-snmpv3-usm-3desede).
    Aes256Cisco,
}

impl Priv {
    pub fn key(self, auth: Auth, password: &[u8], engine: &[u8]) -> Vec<u8> {
        let mut k = auth.key(password, engine);
        let len = if self == Priv::Aes128 { 16 } else { 32 };
        while k.len() < len && !k.is_empty() {
            let more = if self == Priv::Aes256Cisco { auth.key(&k, engine) } else { auth.hash(&k) };
            k.extend(more);
        }
        k.truncate(len);
        k
    }
}

fn unbound(key: &[u8]) -> Option<UnboundCipherKey> {
    UnboundCipherKey::new(if key.len() == 16 { &AES_128 } else { &AES_256 }, key).ok()
}

pub fn encrypt(key: &[u8], iv: [u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    let mut b = data.to_vec();
    EncryptingKey::cfb128(unbound(key)?).ok()?.less_safe_encrypt(&mut b, EncryptionContext::Iv128(FixedLength::from(iv))).ok()?;
    Some(b)
}

pub fn decrypt(key: &[u8], iv: [u8; 16], data: &[u8]) -> Option<Vec<u8>> {
    let mut b = data.to_vec();
    let n = DecryptingKey::cfb128(unbound(key)?).ok()?.decrypt(&mut b, DecryptionContext::Iv128(FixedLength::from(iv))).ok()?.len();
    b.truncate(n);
    Some(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(not(feature = "fips"))]
    fn the_keys_of_rfc_3414() {
        let engine = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert_eq!(crate::hex(&Auth::Md5.key(b"maplesyrup", &engine)), "526f5eed9fcce26f8964c2930787d82b");
        assert_eq!(crate::hex(&Auth::Sha1.key(b"maplesyrup", &engine)), "6695febc9288e36282235fc7151f128497b38f3f");
        // RFC 2202, test 2.
        assert_eq!(crate::hex(&Auth::Md5.mac(b"Jefe", b"what do ya want for nothing?")), "750c783e6ab0b503eaa86e31");
        // draft-reeder-snmpv3-usm-3desede B.1 and B.2: the lengthened keys.
        assert_eq!(crate::hex(&Priv::Aes256Cisco.key(Auth::Md5, b"maplesyrup", &engine)), "526f5eed9fcce26f8964c2930787d82b79eff44a90650ee0a3a40abfac5acc12");
        assert_eq!(crate::hex(&Priv::Aes256Cisco.key(Auth::Sha1, b"maplesyrup", &engine)), "6695febc9288e36282235fc7151f128497b38f3f9b8b6d78936ba6e7d19dfd9c");
    }

    #[test]
    fn what_is_encrypted_comes_back_and_only_with_its_key() {
        for p in [Priv::Aes128, Priv::Aes256, Priv::Aes256Cisco] {
            let k = p.key(Auth::Sha256, b"a password", b"engine");
            assert_eq!(k.len(), if p == Priv::Aes128 { 16 } else { 32 });
            let c = encrypt(&k, [3; 16], b"seventeen bytes!!").unwrap();
            assert_eq!(decrypt(&k, [3; 16], &c).unwrap(), b"seventeen bytes!!");
            assert_ne!(decrypt(&p.key(Auth::Sha256, b"another", b"engine"), [3; 16], &c).unwrap(), b"seventeen bytes!!");
        }
        assert!(encrypt(&[], [0; 16], b"x").is_none());
    }
}
