// Phase 1 of docs/PQ-CHANNEL.md: the primitives round-trip, and refuse what they must.
use super::*;

fn pair(suite: Suite) -> (Session, Session) {
    let i = Initiator::new(suite).unwrap();
    let r = respond(suite, &i.kem_pk, &i.ecdh_pk).unwrap();
    let th = transcript_hash(b"hello transcript");
    let ri = i.finish(&r.kem_ct, &r.ecdh_pk).unwrap();
    let a = Session::derive("hc1", b"sid", &th, &ri, Role::Initiator).unwrap();
    let b = Session::derive("hc1", b"sid", &th, &r.ikm, Role::Responder).unwrap();
    (a, b)
}

fn suites() -> Vec<Suite> {
    [Suite::X25519MlKem768, Suite::P256MlKem768].into_iter().filter(|s| s.allowed()).collect()
}

#[test]
fn both_sides_derive_the_same_keys_and_talk_both_ways() {
    for suite in suites() {
        let (mut c, mut s) = pair(suite);
        for i in 0..3u8 {
            let (n, ct) = c.seal(b"hdr", &[i; 100]).unwrap();
            assert_eq!(s.open(b"hdr", n, &ct).unwrap(), vec![i; 100]);
            let (n, ct) = s.seal(b"", b"reply").unwrap();
            assert_eq!(c.open(b"", n, &ct).unwrap(), b"reply");
        }
    }
}

#[test]
fn tamper_replay_reorder_and_wrong_header_are_refused() {
    let suite = Suite::default_for_build();
    let (mut c, mut s) = pair(suite);
    let (n0, ct0) = c.seal(b"h", b"zero").unwrap();
    let (n1, ct1) = c.seal(b"h", b"one").unwrap();
    assert_eq!(s.open(b"h", n1, &ct1), Err(Error::Open), "out of order");
    let mut bad = ct0.clone();
    bad[0] ^= 1;
    assert_eq!(s.open(b"h", n0, &bad), Err(Error::Open), "tampered");
    assert_eq!(s.open(b"x", n0, &ct0), Err(Error::Open), "header is authenticated");
    assert_eq!(s.open(b"h", n0, &ct0).unwrap(), b"zero");
    assert_eq!(s.open(b"h", n0, &ct0), Err(Error::Open), "replay");
    assert_eq!(s.open(b"h", n1, &ct1).unwrap(), b"one");
    // A message sealed by the responder cannot be opened as if it came from the initiator.
    let (n, ct) = s.seal(b"h", b"back").unwrap();
    let (mut c2, _) = pair(suite);
    assert_eq!(c2.open(b"h", n, &ct), Err(Error::Open), "other session's keys");
    assert_eq!(c.open(b"h", n, &ct).unwrap(), b"back");
}

#[test]
fn a_different_transcript_gives_different_keys() {
    let suite = Suite::default_for_build();
    let i = Initiator::new(suite).unwrap();
    let r = respond(suite, &i.kem_pk, &i.ecdh_pk).unwrap();
    let ri = i.finish(&r.kem_ct, &r.ecdh_pk).unwrap();
    let mut a = Session::derive("hc1", b"sid", &transcript_hash(b"one"), &ri, Role::Initiator).unwrap();
    let mut b = Session::derive("hc1", b"sid", &transcript_hash(b"two"), &r.ikm, Role::Responder).unwrap();
    let (n, ct) = a.seal(b"", b"x").unwrap();
    assert_eq!(b.open(b"", n, &ct), Err(Error::Open));
}

#[test]
fn malformed_peer_input_is_refused() {
    let suite = Suite::default_for_build();
    let i = Initiator::new(suite).unwrap();
    assert_eq!(respond(suite, &i.kem_pk[..100], &i.ecdh_pk).err(), Some(Error::Malformed));
    let r = respond(suite, &i.kem_pk, &i.ecdh_pk).unwrap();
    assert_eq!(i.finish(&r.kem_ct[..10], &r.ecdh_pk).err(), Some(Error::Malformed));
}

#[test]
fn fips_build_never_uses_x25519() {
    assert_eq!(Suite::X25519MlKem768.allowed(), !crate::FIPS);
    assert!(Suite::P256MlKem768.allowed());
    if crate::FIPS {
        assert_eq!(Suite::default_for_build(), Suite::P256MlKem768);
        assert_eq!(Initiator::new(Suite::X25519MlKem768).err(), Some(Error::Suite));
    }
    assert_eq!(Suite::from_id("hc1", "hc1-p256mlkem768-aes256gcm-sha384"), Some(Suite::P256MlKem768));
    assert_eq!(Suite::from_id("hc1", "e2e1-p256mlkem768-aes256gcm-sha384"), None);
}

#[test]
fn sealing_to_a_static_key_round_trips_and_binds_the_aad() {
    let k = KemKey::generate().unwrap();
    let pk = k.public().unwrap();
    let sealed = seal_to("apr1", &pk, b"approval apr_1", b"reboot please").unwrap();
    assert_eq!(open_from("apr1", &k, b"approval apr_1", &sealed).unwrap(), b"reboot please");
    assert!(open_from("apr1", &k, b"approval apr_2", &sealed).is_err(), "aad bound");
    assert!(open_from("audit1", &k, b"approval apr_1", &sealed).is_err(), "channel bound");
    let other = KemKey::generate().unwrap();
    assert!(open_from("apr1", &other, b"approval apr_1", &sealed).is_err(), "wrong key");
    let k2 = KemKey::from_bytes(&k.to_bytes().unwrap()).unwrap();
    assert_eq!(open_from("apr1", &k2, b"approval apr_1", &sealed).unwrap(), b"reboot please", "stored key reloads");
}

#[test]
fn mldsa_signing_verifies_with_the_existing_verifier() {
    let k = SigningKey::generate().unwrap();
    let pk = k.public();
    assert_eq!(pk.len(), crate::MLDSA65_PUBLIC_KEY_LEN);
    let sig = k.sign(b"itai/hc1/hello transcript").unwrap();
    assert!(crate::mldsa65_verify(&pk, b"itai/hc1/hello transcript", &sig));
    assert!(!crate::mldsa65_verify(&pk, b"itai/hc1/hello transcripT", &sig));
    let k2 = SigningKey::from_pkcs8(&k.to_pkcs8().unwrap()).unwrap();
    assert_eq!(k2.public(), pk);
    let f = fingerprint(&pk);
    assert_eq!(f.len(), 32 + 7);
    assert_eq!(f.matches(':').count(), 7);
}

#[test]
fn a_stored_kem_key_with_a_foreign_public_half_is_refused() {
    let (a, b) = (KemKey::generate().unwrap(), KemKey::generate().unwrap());
    let mut mixed = a.to_bytes().unwrap();
    let n = mixed.len();
    mixed[n - MLKEM768_PUBLIC_LEN..].copy_from_slice(&b.public().unwrap());
    assert!(KemKey::from_bytes(&mixed).is_err());
}

/// docs/PQ-CHANNEL.md section 8: in the FIPS build every operation of the channels is an approved
/// service of the AWS-LC FIPS module (its service indicator moves).
#[cfg(feature = "fips")]
mod fips {
    use super::*;

    fn approved<T>(f: impl FnOnce() -> T) -> (T, bool) {
        let before = unsafe { aws_lc_fips_sys::FIPS_service_indicator_before_call() };
        let r = f();
        let after = unsafe { aws_lc_fips_sys::FIPS_service_indicator_after_call() };
        (r, after != before)
    }

    #[test]
    fn the_fips_module_approves_each_channel_operation() {
        let suite = Suite::P256MlKem768;
        let (i, ok) = approved(|| Initiator::new(suite).unwrap());
        assert!(ok, "ML-KEM-768 + P-256 key generation");
        let (r, ok) = approved(|| respond(suite, &i.kem_pk, &i.ecdh_pk).unwrap());
        assert!(ok, "ML-KEM-768 encapsulate + P-256 ECDH");
        let (ikm, ok) = approved(|| i.finish(&r.kem_ct, &r.ecdh_pk).unwrap());
        assert!(ok, "ML-KEM-768 decapsulate + P-256 ECDH");
        let th = transcript_hash(b"t");
        let (mut c, ok) = approved(|| Session::derive("hc1", b"s", &th, &ikm, Role::Initiator).unwrap());
        assert!(ok, "HKDF-SHA-384");
        let mut s = Session::derive("hc1", b"s", &th, &r.ikm, Role::Responder).unwrap();
        let ((n, ct), ok) = approved(|| c.seal(b"h", b"payload").unwrap());
        assert!(ok, "AES-256-GCM seal");
        let (pt, ok) = approved(|| s.open(b"h", n, &ct).unwrap());
        assert!(ok && pt == b"payload", "AES-256-GCM open");
        let k = SigningKey::generate().unwrap();
        let (_, ok) = approved(|| k.sign(b"m").unwrap());
        assert!(ok, "ML-DSA-65 sign");
    }
}
