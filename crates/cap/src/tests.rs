use super::op_for;

#[test]
fn shell_free_file_reads_are_the_download_op() {
    for p in ["/download", "/list", "/file-status", "/stat", "/hash"] {
        assert_eq!(op_for(p, None), Some(("download", String::new())), "{p}");
    }
    assert_eq!(op_for("/statx", None), None);
    assert_eq!(op_for("/hashes", None), None);
}

#[test]
fn chunked_transfer_ops_match_the_agent_routes() {
    for p in ["/xfer-start", "/xfer-part", "xfer-part"] {
        assert_eq!(op_for(p, None), Some(("upload", String::new())), "{p}");
    }
    assert_eq!(op_for("/xfer-status", None), Some(("download", String::new())));
    assert_eq!(op_for("/xfer-part?xfer=xf_0&i=0", None), None, "the agent must pass the path without its query");
}

mod tokens {
    use super::super::{parse_and_verify, parse_and_verify_keys, verify_with, Alg, CapError, ALGS, ED25519, ML_DSA_65};
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha512};

    /// Minted by the hub's `capability::token` (RemoteScreen
    /// `crates/hub/src/capability/tests.rs` pins the same strings): seed `[7; 32]`,
    /// device `hc-golden`, op `exec`, arg `id`, iat 1700000000, nonce `[0x11; 16]`.
    const GOLDEN_PUB: &str = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const GOLDEN_V1: &str = "eyJhcmciOiJhNTYxNDUyNzBjZTZiM2JlYmQxZGQwMTJiNzM5NDg2NzdkZDYxOGQ0OTY0ODhiYzYwOGEzY2I0M2NlMzU0N2RkIiwiZGV2IjoiaGMtZ29sZGVuIiwiZXhwIjoxNzAwMDAwMDYwLCJpYXQiOjE3MDAwMDAwMDAsIm5vbmNlIjoiMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEiLCJvcCI6ImV4ZWMiLCJ2IjoxfQ.uV4nDJ5DARbCp4fnt_c_I69t_ZyoCrB2nHPZxbpGvqulLpuJH9smvkw7JA6N_1C2r8jYjentyz4TySluSPdOCg";
    const GOLDEN_V2: &str = "eyJhbGciOiJlZDI1NTE5IiwiYXJnIjoiYTU2MTQ1MjcwY2U2YjNiZWJkMWRkMDEyYjczOTQ4Njc3ZGQ2MThkNDk2NDg4YmM2MDhhM2NiNDNjZTM1NDdkZCIsImRldiI6ImhjLWdvbGRlbiIsImV4cCI6MTcwMDAwMDA2MCwiaWF0IjoxNzAwMDAwMDAwLCJub25jZSI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwib3AiOiJleGVjIiwidiI6Mn0.4lJzvganisXTSfQpJohDymi_MnsLv3HJijS3X4J0U9FVncAorLFbRdaT0P_0muLUGgHpBttQGtE6bSzz5dO3Dw";
    const NOW: u64 = 1_700_000_010;
    const NONCE: &str = "11111111111111111111111111111111";
    const MAC: &str = "test-mac";

    fn b64() -> base64::engine::GeneralPurpose {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pubkey(seed: u8) -> [u8; 32] {
        key(seed).verifying_key().to_bytes()
    }

    fn payload(envelope: &str) -> String {
        format!(
            r#"{{{envelope}"dev":"hc-t","op":"exec","arg":"{}","iat":1700000000,"exp":1700000060,"nonce":"{NONCE}"}}"#,
            super::super::arg_hash("id")
        )
    }

    fn ed_token(seed: u8, payload: &str) -> String {
        let sig = key(seed).sign(payload.as_bytes()).to_bytes();
        format!("{}.{}", b64().encode(payload), b64().encode(sig))
    }

    /// A second, test-only "algorithm": a keyed SHA-512 tag, 64 bytes like an
    /// ed25519 signature so a length check alone cannot tell them apart.
    fn mac(key: &[u8], msg: &[u8]) -> Vec<u8> {
        Sha512::new().chain_update(key).chain_update(msg).finalize().to_vec()
    }

    fn verify_mac(key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), CapError> {
        if mac(key, msg) == sig { Ok(()) } else { Err(CapError::BadSignature) }
    }

    fn mac_token(payload: &str) -> String {
        format!("{}.{}", b64().encode(payload), b64().encode(mac(b"mac-key", payload.as_bytes())))
    }

    fn two_algs() -> [Alg; 2] {
        [Alg { name: ED25519, verify: ALGS[0].verify }, Alg { name: MAC, verify: verify_mac }]
    }

    fn check_two(tok: &str, keys: &[(&str, &[u8])]) -> Result<&'static str, CapError> {
        verify_with(&two_algs(), tok, keys, "hc-t", "exec", "id", NOW).map(|p| p.alg)
    }

    fn check(tok: &str) -> Result<&'static str, CapError> {
        parse_and_verify(tok, &pubkey(1), "hc-t", "exec", "id", NOW).map(|p| p.alg)
    }

    fn swap_payload(tok: &str, from: &str, to: &str) -> String {
        let (p, s) = tok.split_once('.').unwrap();
        let p = String::from_utf8(b64().decode(p).unwrap()).unwrap().replace(from, to);
        format!("{}.{s}", b64().encode(p))
    }

    #[test]
    fn the_table_is_ed25519_and_ml_dsa_65() {
        assert_eq!(ALGS.iter().map(|a| a.name).collect::<Vec<_>>(), ["ed25519", "ml-dsa-65"]);
    }

    #[test]
    fn hub_minted_v1_and_v2_tokens_verify() {
        let pk = super::super::pubkey_from_hex(GOLDEN_PUB).unwrap();
        for tok in [GOLDEN_V1, GOLDEN_V2] {
            let p = parse_and_verify(tok, &pk, "hc-golden", "exec", "id", NOW).expect("hub token verifies");
            assert_eq!((p.alg, p.nonce.as_str(), p.exp), (ED25519, NONCE, 1_700_000_060));
        }
        assert_eq!(parse_and_verify(GOLDEN_V1, &pubkey(1), "hc-golden", "exec", "id", NOW).err(), Some(CapError::BadSignature));
    }

    #[test]
    fn v1_still_means_ed25519() {
        assert_eq!(check(&ed_token(1, &payload(r#""v":1,"#))), Ok(ED25519));
    }

    #[test]
    fn v2_ed25519_verifies() {
        assert_eq!(check(&ed_token(1, &payload(r#""v":2,"alg":"ed25519","#))), Ok(ED25519));
    }

    #[test]
    fn v2_with_an_unknown_alg_fails_closed() {
        assert_eq!(check(&ed_token(1, &payload(r#""v":2,"alg":"ml-dsa-87","#))), Err(CapError::UnsupportedAlg));
        // A known alg this verifier holds no key for (an agent without the hub's ML-DSA key).
        assert_eq!(check(&ed_token(1, &payload(r#""v":2,"alg":"ml-dsa-65","#))), Err(CapError::UnsupportedAlg));
    }

    #[test]
    fn malformed_envelopes_are_refused() {
        for env in [r#""v":2,"#, r#""v":2,"alg":7,"#, r#""v":1,"alg":"ed25519","#, r#""v":3,"alg":"ed25519","#, ""] {
            assert_eq!(check(&ed_token(1, &payload(env))), Err(CapError::Malformed), "{env}");
        }
    }

    #[test]
    fn tampering_is_a_bad_signature() {
        for env in [r#""v":1,"#, r#""v":2,"alg":"ed25519","#] {
            let tok = ed_token(1, &payload(env));
            assert_eq!(check(&swap_payload(&tok, "hc-t", "hc-u")), Err(CapError::BadSignature), "payload {env}");
            let mut sig = b64().decode(tok.split_once('.').unwrap().1).unwrap();
            sig[0] ^= 1;
            let forged = format!("{}.{}", tok.split_once('.').unwrap().0, b64().encode(sig));
            assert_eq!(check(&forged), Err(CapError::BadSignature), "sig {env}");
            assert_eq!(check(&ed_token(2, &payload(env))), Err(CapError::BadSignature), "other key {env}");
        }
    }

    #[test]
    fn each_alg_verifies_with_its_own_key() {
        let ed = pubkey(1);
        let keys: [(&str, &[u8]); 2] = [(ED25519, &ed), (MAC, b"mac-key")];
        assert_eq!(check_two(&ed_token(1, &payload(r#""v":2,"alg":"ed25519","#)), &keys), Ok(ED25519));
        assert_eq!(check_two(&mac_token(&payload(r#""v":2,"alg":"test-mac","#)), &keys), Ok(MAC));
    }

    /// The declared `alg` picks the check — a token is never accepted by trying
    /// the algorithms the verifier knows in turn.
    #[test]
    fn a_token_is_checked_only_by_the_alg_it_declares() {
        let ed = pubkey(1);
        let keys: [(&str, &[u8]); 2] = [(ED25519, &ed), (MAC, b"mac-key")];
        // Validly ed25519-signed, but declaring the other algorithm.
        assert_eq!(check_two(&ed_token(1, &payload(r#""v":2,"alg":"test-mac","#)), &keys), Err(CapError::BadSignature));
        // Validly MAC-signed, but declaring ed25519.
        assert_eq!(check_two(&mac_token(&payload(r#""v":2,"alg":"ed25519","#)), &keys), Err(CapError::BadSignature));
        // A v1 token (implicitly ed25519) carrying a MAC signature.
        assert_eq!(check_two(&mac_token(&payload(r#""v":1,"#)), &keys), Err(CapError::BadSignature));
    }

    #[test]
    fn swapping_alg_to_another_supported_value_is_refused() {
        let ed = pubkey(1);
        let keys: [(&str, &[u8]); 2] = [(ED25519, &ed), (MAC, b"mac-key")];
        let tok = ed_token(1, &payload(r#""v":2,"alg":"ed25519","#));
        assert_eq!(check_two(&swap_payload(&tok, "ed25519", MAC), &keys), Err(CapError::BadSignature));
        let tok = mac_token(&payload(r#""v":2,"alg":"test-mac","#));
        assert_eq!(check_two(&swap_payload(&tok, MAC, "ed25519"), &keys), Err(CapError::BadSignature));
    }

    #[test]
    fn a_supported_alg_without_a_key_is_refused() {
        let ed = pubkey(1);
        let only_ed: [(&str, &[u8]); 1] = [(ED25519, &ed)];
        assert_eq!(check_two(&mac_token(&payload(r#""v":2,"alg":"test-mac","#)), &only_ed), Err(CapError::UnsupportedAlg));
        let only_mac: [(&str, &[u8]); 1] = [(MAC, b"mac-key")];
        assert_eq!(check_two(&ed_token(1, &payload(r#""v":1,"#)), &only_mac), Err(CapError::UnsupportedAlg));
        assert_eq!(
            parse_and_verify_keys(&mac_token(&payload(r#""v":2,"alg":"test-mac","#)), &[(MAC, b"mac-key")], "hc-t", "exec", "id", NOW).err(),
            Some(CapError::UnsupportedAlg),
            "the production table does not know the test alg even when handed a key for it"
        );
    }

    /// ML-DSA-65 tokens (docs/PQ-SIGNATURES.md). `GOLDEN_MLDSA` is GOLDEN_V2's payload with
    /// `"alg":"ml-dsa-65"`, signed by aws-lc-rs with the key from seed `[7; 32]`
    /// (`PqdsaKeyPair::from_seed`, FIPS 204 KeyGen from ξ) and checked with OpenSSL 4.1.0
    /// (`openssl pkeyutl -verify -rawin`). The hub can derive the same public key from the same seed.
    mod mldsa {
        use super::*;
        use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};

        const GOLDEN_MLDSA: &str = include_str!("testdata/golden-mldsa65.token");
        const GOLDEN_MLDSA_PUB: &str = include_str!("testdata/golden-mldsa65.pub.hex");

        fn pair(seed: u8) -> PqdsaKeyPair {
            PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[seed; 32]).unwrap()
        }

        fn mldsa_token(seed: u8, payload: &str) -> String {
            let mut sig = vec![0u8; it_ai_crypto::MLDSA65_SIGNATURE_LEN];
            pair(seed).sign(payload.as_bytes(), &mut sig).unwrap();
            format!("{}.{}", b64().encode(payload), b64().encode(sig))
        }

        fn mldsa_check(tok: &str, keys: &[(&str, &[u8])]) -> Result<&'static str, CapError> {
            parse_and_verify_keys(tok, keys, "hc-t", "exec", "id", NOW).map(|p| p.alg)
        }

        #[test]
        fn the_golden_token_verifies_and_its_key_comes_from_the_seed() {
            let pk = super::super::super::mldsa65_pubkey_from_hex(GOLDEN_MLDSA_PUB).unwrap();
            assert_eq!(pk, pair(7).public_key().as_ref());
            let p = parse_and_verify_keys(GOLDEN_MLDSA, &[(ML_DSA_65, &pk)], "hc-golden", "exec", "id", NOW).expect("verifies");
            assert_eq!((p.alg, p.nonce.as_str(), p.exp), (ML_DSA_65, NONCE, 1_700_000_060));
            // ~4.7 KB: what the X-IT-AI-Capability header carries.
            assert_eq!(GOLDEN_MLDSA.len(), 4687);
        }

        #[test]
        fn v2_ml_dsa_65_verifies_with_its_key() {
            let pk = pair(1).public_key().as_ref().to_vec();
            assert_eq!(mldsa_check(&mldsa_token(1, &payload(r#""v":2,"alg":"ml-dsa-65","#)), &[(ML_DSA_65, &pk)]), Ok(ML_DSA_65));
        }

        #[test]
        fn tampering_the_wrong_key_and_a_short_signature_are_refused() {
            let pk = pair(1).public_key().as_ref().to_vec();
            let keys: [(&str, &[u8]); 1] = [(ML_DSA_65, &pk)];
            let tok = mldsa_token(1, &payload(r#""v":2,"alg":"ml-dsa-65","#));
            assert_eq!(mldsa_check(&swap_payload(&tok, "hc-t", "hc-u"), &keys), Err(CapError::BadSignature));
            let (p64, s64) = tok.split_once('.').unwrap();
            let mut sig = b64().decode(s64).unwrap();
            sig[0] ^= 1;
            assert_eq!(mldsa_check(&format!("{p64}.{}", b64().encode(&sig)), &keys), Err(CapError::BadSignature));
            assert_eq!(mldsa_check(&format!("{p64}.{}", b64().encode(&sig[..64])), &keys), Err(CapError::Malformed));
            assert_eq!(mldsa_check(&mldsa_token(2, &payload(r#""v":2,"alg":"ml-dsa-65","#)), &keys), Err(CapError::BadSignature));
        }

        /// The agent that holds the hub's ML-DSA key passes only that key: every ed25519 token,
        /// v1 or v2, is then refused, however validly signed.
        #[test]
        fn a_verifier_holding_only_the_ml_dsa_key_refuses_ed25519() {
            let pk = pair(1).public_key().as_ref().to_vec();
            let only_mldsa: [(&str, &[u8]); 1] = [(ML_DSA_65, &pk)];
            assert_eq!(mldsa_check(&ed_token(1, &payload(r#""v":1,"#)), &only_mldsa), Err(CapError::UnsupportedAlg));
            assert_eq!(mldsa_check(&ed_token(1, &payload(r#""v":2,"alg":"ed25519","#)), &only_mldsa), Err(CapError::UnsupportedAlg));
            // An ed25519 signature under an ML-DSA declaration is checked as ML-DSA, and fails.
            assert_eq!(mldsa_check(&ed_token(1, &payload(r#""v":2,"alg":"ml-dsa-65","#)), &only_mldsa), Err(CapError::Malformed));
            // A v1 envelope cannot carry an ML-DSA signature.
            assert_eq!(mldsa_check(&mldsa_token(1, &payload(r#""v":1,"#)), &only_mldsa), Err(CapError::UnsupportedAlg));
        }

        #[test]
        fn the_hex_key_is_exactly_1952_bytes_of_hex() {
            let good = GOLDEN_MLDSA_PUB.trim();
            assert!(super::super::super::mldsa65_pubkey_from_hex(&format!("{good}\n")).is_some());
            assert_eq!(super::super::super::mldsa65_pubkey_from_hex(&good[2..]), None);
            assert_eq!(super::super::super::mldsa65_pubkey_from_hex(&format!("+{}", &good[1..])), None);
            assert_eq!(super::super::super::mldsa65_pubkey_from_hex(&good[..64]), None);
        }
    }
}

#[test]
fn background_jobs_have_their_own_grants() {
    let start = serde_json::json!({"cmd": "make build", "cwd": "/src"});
    assert_eq!(op_for("/jobs/start", Some(&start)), Some(("job_start", "make build".to_string())));
    assert_eq!(op_for("jobs/stop", None), Some(("job_stop", String::new())));
    assert_eq!(op_for("/jobs/logs", None), Some(("logs", String::new())));
    assert_eq!(op_for("/jobs/list", None), Some(("logs", String::new())));
}

#[test]
fn an_actor_label_travels_as_ascii_and_comes_back_whole() {
    for label in ["claude-code · LMmOS.local · pid 54077 (approved by a36080d0)", "dashboard", "100% sure", "\u{05d0}\u{05d1} · x", ""] {
        let h = crate::actor_encode(label);
        assert!(h.bytes().all(|b| (0x20..0x7f).contains(&b)), "{h}");
        assert_eq!(crate::actor_decode(&h), label);
    }
    assert_eq!(crate::actor_encode("a\nb\u{7}c"), "abc");
    assert_eq!(crate::actor_encode(&"x".repeat(200)).len(), 80);
    // A label from an older sender, not encoded: unchanged (a stray `%` too).
    assert_eq!(crate::actor_decode("plain · old"), "plain · old");
    assert_eq!(crate::actor_decode("50%"), "50%");
}
