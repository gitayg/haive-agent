use super::*;
use ed25519_dalek::{Signer, SigningKey};

const BIN: &[u8] = b"an agent binary";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sig(seed: u8, bytes: &[u8]) -> Vec<u8> {
    key(seed).sign(bytes).to_bytes().to_vec()
}

fn pubkey(seed: u8) -> &'static [u8] {
    Box::leak(Box::new(key(seed).verifying_key().to_bytes()))
}

fn ed(seed: u8, suffix: &'static str) -> UpdateKey {
    UpdateKey { alg: "ed25519", pubkey: pubkey(seed), suffix, verify: UPDATE_KEYS[0].verify }
}

/// Serves `sigs` as `(suffix, signature)` pairs; anything else is a 404.
fn serve<'a>(sigs: &'a [(&'static str, Vec<u8>)]) -> impl Fn(&str) -> Option<Vec<u8>> + 'a {
    move |suffix| sigs.iter().find(|(s, _)| *s == suffix).map(|(_, b)| b.clone())
}

#[test]
fn the_table_is_the_pinned_ed25519_key_at_dot_sig_and_ml_dsa_65_at_dot_mldsa65_sig() {
    let t: Vec<_> = UPDATE_KEYS.iter().map(|k| (k.alg, k.suffix, k.pubkey)).collect();
    let pinned: &[u8] = &[
        0x00, 0x50, 0x77, 0x5c, 0x22, 0xeb, 0x07, 0xdc, 0x22, 0xd0, 0xb5, 0x29, 0xb5, 0xf6, 0x80, 0xde,
        0x6e, 0x80, 0x07, 0xbf, 0x4d, 0x7e, 0x1b, 0xe5, 0xed, 0x37, 0xb6, 0x41, 0xf5, 0xfc, 0x5f, 0x92,
    ];
    assert_eq!(t, [("ed25519", ".sig", pinned), ("ml-dsa-65", ".mldsa65.sig", &MLDSA65_PUBKEY[..])]);
    assert_eq!(MLDSA65_PUBKEY.len(), it_ai_crypto::MLDSA65_PUBLIC_KEY_LEN);
}

/// Fails while `MLDSA65_PUBKEY` is the all-zero placeholder, so a build that still carries it
/// cannot pass CI (and could install no update: nothing verifies against it). Goes green once
/// the block is replaced with the output of `scripts/gen-mldsa-update-key.sh`.
#[test]
fn the_mldsa65_release_key_is_pinned() {
    assert!(
        MLDSA65_PUBKEY.iter().any(|b| *b != 0),
        "MLDSA65_PUBKEY in crates/agent/src/updatesig.rs is still the placeholder: run scripts/gen-mldsa-update-key.sh"
    );
}

#[test]
fn a_signature_verifies_through_the_table() {
    assert_eq!(verify_with(&[ed(1, ".sig")], BIN, serve(&[(".sig", sig(1, BIN))])), Ok(()));
}

#[test]
fn the_wrong_key_is_rejected() {
    assert_eq!(verify_with(&[ed(1, ".sig")], BIN, serve(&[(".sig", sig(2, BIN))])), Err(SigError::Invalid));
    // The production table pins the release key, which no test key matches.
    assert_eq!(verify_update(BIN, serve(&[(".sig", sig(1, BIN))])), Err(SigError::Invalid));
    assert!(!verify_update_sig(BIN, &sig(1, BIN)));
}

#[test]
fn tampered_bytes_or_signature_are_rejected() {
    let table = [ed(1, ".sig")];
    assert_eq!(verify_with(&table, b"an agent binarY", serve(&[(".sig", sig(1, BIN))])), Err(SigError::Invalid));
    let mut s = sig(1, BIN);
    s[10] ^= 1;
    assert_eq!(verify_with(&table, BIN, serve(&[(".sig", s)])), Err(SigError::Invalid));
    assert_eq!(verify_with(&table, BIN, serve(&[(".sig", sig(1, BIN)[..63].to_vec())])), Err(SigError::Invalid));
}

#[test]
fn a_signature_under_the_wrong_suffix_does_not_count() {
    let table = [ed(1, ".sig")];
    assert_eq!(verify_with(&table, BIN, serve(&[(".minisig", sig(1, BIN))])), Err(SigError::Missing));
    assert_eq!(verify_with(&table, BIN, serve(&[(".sig", Vec::new())])), Err(SigError::Missing));
}

#[test]
fn every_configured_algorithm_must_verify() {
    let table = [ed(1, ".sig"), ed(2, ".sig2")];
    let both = [(".sig", sig(1, BIN)), (".sig2", sig(2, BIN))];
    assert_eq!(verify_with(&table, BIN, serve(&both)), Ok(()));
    assert_eq!(verify_with(&table, BIN, serve(&both[..1])), Err(SigError::Missing), "second signature absent");
    assert_eq!(verify_with(&table, BIN, serve(&both[1..])), Err(SigError::Missing), "first signature absent");
    let one_bad = [(".sig", sig(1, BIN)), (".sig2", sig(3, BIN))];
    assert_eq!(verify_with(&table, BIN, serve(&one_bad)), Err(SigError::Invalid));
    // A caller that only fetches `<asset>.sig` fails closed once a second key exists.
    assert_eq!(verify_with(&table, BIN, |s: &str| (s == ".sig").then(|| sig(1, BIN))), Err(SigError::Missing));
}

/// A throwaway key from `scripts/gen-mldsa-update-key.sh` (OpenSSL 4.1.0), and its signature over
/// [`BIN`] made by the release workflow's own `sign-mldsa` step script, run locally with that key
/// as `UPDATE_SIGNING_KEY_MLDSA65` (alpine:3.22, OpenSSL 3.5.10, `openssl pkeyutl -sign -rawin`).
const CI_MLDSA_PUB: &[u8] = include_bytes!("testdata/ci-mldsa65.pub");
const CI_MLDSA_SIG: &[u8] = include_bytes!("testdata/ci-mldsa65.sig");

fn mldsa(pubkey: &'static [u8]) -> UpdateKey {
    UpdateKey { alg: "ml-dsa-65", pubkey, suffix: ".mldsa65.sig", verify: UPDATE_KEYS[1].verify }
}

/// The production table's shape with test keys: ed25519 (seed 1) and the CI-signed ML-DSA-65 key.
fn dual() -> [UpdateKey; 2] {
    [ed(1, ".sig"), mldsa(CI_MLDSA_PUB)]
}

#[test]
fn a_dual_signed_release_verifies() {
    let sigs = [(".sig", sig(1, BIN)), (".mldsa65.sig", CI_MLDSA_SIG.to_vec())];
    assert_eq!(verify_with(&dual(), BIN, serve(&sigs)), Ok(()));
}

#[test]
fn the_ml_dsa_signature_is_required() {
    assert_eq!(verify_with(&dual(), BIN, serve(&[(".sig", sig(1, BIN))])), Err(SigError::Missing));
    let empty = [(".sig", sig(1, BIN)), (".mldsa65.sig", Vec::new())];
    assert_eq!(verify_with(&dual(), BIN, serve(&empty)), Err(SigError::Missing));
}

#[test]
fn a_tampered_binary_or_ml_dsa_signature_and_the_wrong_ml_dsa_key_are_rejected() {
    let tampered = [(".sig", sig(1, b"an agent binarY")), (".mldsa65.sig", CI_MLDSA_SIG.to_vec())];
    assert_eq!(verify_with(&dual(), b"an agent binarY", serve(&tampered)), Err(SigError::Invalid), "ed25519 re-signed, ML-DSA not");
    let mut bad = CI_MLDSA_SIG.to_vec();
    bad[1000] ^= 0x40;
    let sigs = [(".sig", sig(1, BIN)), (".mldsa65.sig", bad)];
    assert_eq!(verify_with(&dual(), BIN, serve(&sigs)), Err(SigError::Invalid));
    let other: &'static [u8] = include_bytes!("../../../crypto/src/testdata/mldsa65/openssl.pub");
    let sigs = [(".sig", sig(1, BIN)), (".mldsa65.sig", CI_MLDSA_SIG.to_vec())];
    assert_eq!(verify_with(&[ed(1, ".sig"), mldsa(other)], BIN, serve(&sigs)), Err(SigError::Invalid));
    // An ed25519 signature in the ML-DSA slot is not an ML-DSA signature.
    let sigs = [(".sig", sig(1, BIN)), (".mldsa65.sig", sig(1, BIN))];
    assert_eq!(verify_with(&dual(), BIN, serve(&sigs)), Err(SigError::Invalid));
}

/// Every update path (`/update`, both auto-update loops) calls `verify_update` with a fetch of
/// `<asset><suffix>`; with the production table's shape it asks for these two files, in order.
#[test]
fn both_signature_files_are_fetched() {
    let asked = std::cell::RefCell::new(Vec::new());
    let r = verify_with(&dual(), BIN, |suffix: &str| {
        asked.borrow_mut().push(suffix.to_string());
        Some(if suffix == ".sig" { sig(1, BIN) } else { CI_MLDSA_SIG.to_vec() })
    });
    assert_eq!((r, asked.into_inner()), (Ok(()), vec![".sig".to_string(), ".mldsa65.sig".to_string()]));
}
