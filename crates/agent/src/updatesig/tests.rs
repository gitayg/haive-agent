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
fn the_table_is_the_pinned_ed25519_release_key_at_dot_sig() {
    let t: Vec<_> = UPDATE_KEYS.iter().map(|k| (k.alg, k.suffix, k.pubkey)).collect();
    let pinned: &[u8] = &[
        0x00, 0x50, 0x77, 0x5c, 0x22, 0xeb, 0x07, 0xdc, 0x22, 0xd0, 0xb5, 0x29, 0xb5, 0xf6, 0x80, 0xde,
        0x6e, 0x80, 0x07, 0xbf, 0x4d, 0x7e, 0x1b, 0xe5, 0xed, 0x37, 0xb6, 0x41, 0xf5, 0xfc, 0x5f, 0x92,
    ];
    assert_eq!(t, [("ed25519", ".sig", pinned)]);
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
