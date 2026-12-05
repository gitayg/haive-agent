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
    use super::super::{parse_and_verify, parse_and_verify_keys, verify_with, Alg, CapError, ALGS, ED25519};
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
    fn the_table_is_ed25519_only() {
        assert_eq!(ALGS.iter().map(|a| a.name).collect::<Vec<_>>(), ["ed25519"]);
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
}
