use super::*;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn fips_mode_is_on_exactly_in_the_fips_build() {
    assert_eq!(fips_mode().is_ok(), FIPS, "{:?}", fips_mode());
}

#[test]
fn sha256_matches_fips_180_4() {
    assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let mut h = Sha256::new();
    h.update(b"a");
    h.update(b"bc");
    assert_eq!(hex(&h.finalize()), sha256_hex(b"abc"));
}

#[test]
fn hmac_sha256_matches_rfc4231() {
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex(&hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First")),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn random_bytes_are_not_constant() {
    let (a, b) = (random_bytes::<32>().unwrap(), random_bytes::<32>().unwrap());
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
}

const RFC8032_PUB: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const RFC8032_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";

#[test]
fn ed25519_verifies_rfc8032_test_1() {
    assert!(ed25519_verify(&unhex(RFC8032_PUB), b"", &unhex(RFC8032_SIG)));
    assert!(!ed25519_verify(&unhex(RFC8032_PUB), b"x", &unhex(RFC8032_SIG)));
    let mut bad = unhex(RFC8032_SIG);
    bad[0] ^= 1;
    assert!(!ed25519_verify(&unhex(RFC8032_PUB), b"", &bad));
    assert!(!ed25519_verify(&unhex(RFC8032_PUB)[..31], b"", &unhex(RFC8032_SIG)));
    assert!(!ed25519_verify(&unhex(RFC8032_PUB), b"", &unhex(RFC8032_SIG)[..63]));
}

/// The identity point as the public key, `R` = identity and `s` = 0: `[s]B == R + [k]A` holds for
/// every message under the cofactorless equation. `verify_strict` refuses the small-order key.
#[test]
fn ed25519_refuses_a_small_order_key_in_both_builds() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut sig = [0u8; 64];
    sig[0] = 1;
    assert!(!ed25519_verify(&identity, b"any message", &sig));
}

#[cfg(feature = "fips")]
#[test]
fn the_small_order_list_is_the_eight_torsion_points_plus_non_canonical_0_and_1() {
    let mut want: Vec<[u8; 32]> = curve25519_dalek::constants::EIGHT_TORSION
        .iter()
        .map(|t| {
            let mut b = t.compress().to_bytes();
            b[31] &= 0x7f;
            b
        })
        .collect();
    let p = |low: u8| {
        let mut b = [0xff; 32];
        b[0] = low;
        b[31] = 0x7f;
        b
    };
    want.extend([p(0xed), p(0xee)]);
    want.sort();
    want.dedup();
    let mut got = super::awslc::SMALL_ORDER.to_vec();
    got.sort();
    assert_eq!(got, want);
}

/// RFC 8032 test 1 with `L` added to `s`: same point, non-canonical scalar. Refused by both.
#[test]
fn ed25519_refuses_a_non_canonical_s() {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut sig = unhex(RFC8032_SIG);
    let mut carry = 0u16;
    for i in 0..32 {
        let v = sig[32 + i] as u16 + L[i] as u16 + carry;
        sig[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert_eq!(carry, 0);
    assert!(!ed25519_verify(&unhex(RFC8032_PUB), b"", &sig));
}

mod tls_config {
    use super::super::{tls, FIPS};
    use rustls::crypto::aws_lc_rs::kx_group;
    use rustls::CipherSuite;

    fn names(p: &rustls::crypto::CryptoProvider) -> Vec<rustls::NamedGroup> {
        p.kx_groups.iter().map(|g| g.name()).collect()
    }

    #[test]
    fn groups_are_the_contracts() {
        let p = tls::provider();
        if FIPS {
            assert_eq!(
                names(&p),
                [kx_group::SECP256R1MLKEM768, kx_group::X25519MLKEM768, kx_group::SECP256R1, kx_group::SECP384R1].map(|g| g.name())
            );
            assert!(p.kx_groups.iter().all(|g| g.fips()));
        } else {
            assert_eq!(names(&p), names(&rustls::crypto::aws_lc_rs::default_provider()));
            assert_eq!(p.kx_groups[0].name(), kx_group::X25519MLKEM768.name());
        }
    }

    #[test]
    fn fips_suites_are_aes_gcm_only() {
        let suites: Vec<CipherSuite> = tls::provider().cipher_suites.iter().map(|s| s.suite()).collect();
        let chacha = suites.iter().any(|s| format!("{s:?}").contains("CHACHA20"));
        assert_eq!(chacha, !FIPS, "{suites:?}");
        if FIPS {
            assert!(suites.iter().all(|s| format!("{s:?}").contains("_GCM_")), "{suites:?}");
            assert_eq!(&suites[..2], [CipherSuite::TLS13_AES_256_GCM_SHA384, CipherSuite::TLS13_AES_128_GCM_SHA256]);
        }
    }

    fn server() -> rustls::ServerConfig {
        let ck = rcgen_free_cert();
        rustls::ServerConfig::builder_with_provider(tls::provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.0], ck.1)
            .unwrap()
    }

    /// A P-256 key and self-signed certificate (testdata/, openssl), so this crate needs no rcgen.
    fn rcgen_free_cert() -> (rustls::pki_types::CertificateDer<'static>, rustls::pki_types::PrivateKeyDer<'static>) {
        use rustls::pki_types::pem::PemObject;
        let cert = rustls::pki_types::CertificateDer::from_pem_slice(TEST_CERT.as_bytes()).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_KEY.as_bytes()).unwrap();
        (cert, key)
    }

    #[test]
    fn client_and_server_configs_are_fips_exactly_in_the_fips_build() {
        let client = rustls::ClientConfig::builder_with_provider(tls::provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert_eq!(client.fips(), FIPS);
        assert_eq!(server().fips(), FIPS);
        tls::assert_client(&client);
        tls::assert_server(&server());
    }

    #[test]
    fn a_default_provider_config_fails_the_assert_in_a_fips_build() {
        if !FIPS {
            return;
        }
        let mut p = tls::provider();
        p.kx_groups.push(kx_group::X25519);
        let cfg = rustls::ClientConfig::builder_with_provider(p.into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        assert!(!cfg.fips());
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tls::assert_client(&cfg))).is_err());
    }

    const TEST_CERT: &str = include_str!("testdata/cert.pem");
    const TEST_KEY: &str = include_str!("testdata/key.pem");
}
