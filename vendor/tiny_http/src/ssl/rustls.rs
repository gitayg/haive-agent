use crate::connection::Connection;
use crate::util::refined_tcp_stream::Stream as RefinedStream;
use std::error::Error;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

/// A wrapper around an owned Rustls connection and corresponding stream.
///
/// Uses an internal Mutex to permit disparate reader & writer threads to access the stream independently.
pub(crate) struct RustlsStream(
    Arc<Mutex<rustls::StreamOwned<rustls::ServerConnection, Connection>>>,
);

impl RustlsStream {
    pub(crate) fn peer_addr(&mut self) -> std::io::Result<Option<SocketAddr>> {
        self.0
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .sock
            .peer_addr()
    }

    pub(crate) fn shutdown(&mut self, how: Shutdown) -> std::io::Result<()> {
        self.0
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .sock
            .shutdown(how)
    }
}

impl Clone for RustlsStream {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl Read for RustlsStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .read(buf)
    }
}

impl Write for RustlsStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0
            .lock()
            .expect("Failed to lock SSL stream mutex")
            .flush()
    }
}

pub(crate) struct RustlsContext(Arc<rustls::ServerConfig>);

impl RustlsContext {
    // IT-AI patch: rustls 0.23 with the aws-lc-rs provider (upstream 0.12.0 pins rustls 0.20,
    // RUSTSEC-2024-0336), so the listener negotiates the hybrid post-quantum group
    // X25519MLKEM768 with a client that offers it and X25519 with one that does not.
    // PEM parsing moves from rustls-pemfile to rustls-pki-types; the key may be PKCS#8,
    // PKCS#1 or SEC1. The provider is it-ai-crypto's: in a FIPS build the FIPS provider, and
    // the config is asserted `fips()`.
    pub(crate) fn from_pem(
        certificates: Vec<u8>,
        private_key: Zeroizing<Vec<u8>>,
        pq: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let provider = Arc::new(it_ai_crypto::tls::provider());
        let classical = certified_key(&certificates, &private_key, &provider)?;
        // IT-AI patch: a second chain (ML-DSA-65) for clients that ask for it with ALPN
        // `itai-pq/1`; see `PqResolver`. Its key must be ML-DSA-65.
        let pq = match pq {
            Some((c, k)) => {
                let ck = certified_key(&c, &k, &provider)?;
                if ck.key.choose_scheme(&[rustls::SignatureScheme::ML_DSA_65]).is_none() {
                    return Err("the post-quantum chain's key is not ML-DSA-65".into());
                }
                Some(ck)
            }
            None => None,
        };

        let mut tls_conf = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(PqResolver { classical, pq }));
        // The server's own ALPN list: a client offering `itai-pq/1` (and `http/1.1`) settles
        // on http/1.1, so the HTTP layer never sees the signal.
        tls_conf.alpn_protocols = vec![b"http/1.1".to_vec()];
        it_ai_crypto::tls::assert_server(&tls_conf);

        Ok(Self(Arc::new(tls_conf)))
    }

    pub(crate) fn accept(
        &self,
        stream: Connection,
    ) -> Result<RustlsStream, Box<dyn Error + Send + Sync + 'static>> {
        let connection = rustls::ServerConnection::new(self.0.clone())?;
        Ok(RustlsStream(Arc::new(Mutex::new(
            rustls::StreamOwned::new(connection, stream),
        ))))
    }
}

// IT-AI patch: PEM chain + key to a rustls CertifiedKey (the key must match the leaf). PEM
// parsing is rustls-pki-types'; the key may be PKCS#8, PKCS#1 or SEC1.
fn certified_key(
    certificates: &[u8],
    private_key: &[u8],
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<rustls::sign::CertifiedKey>, Box<dyn Error + Send + Sync>> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let certificate_chain =
        CertificateDer::pem_slice_iter(certificates).collect::<Result<Vec<_>, _>>()?;
    if certificate_chain.is_empty() {
        return Err("Couldn't extract certificate chain from config.".into());
    }
    let private_key = PrivateKeyDer::from_pem_slice(private_key)?;
    Ok(Arc::new(rustls::sign::CertifiedKey::from_der(
        certificate_chain,
        private_key,
        provider,
    )?))
}

// IT-AI patch: chooses the chain per ClientHello, docs/PQ-SIGNATURES.md part 3. The ML-DSA-65
// chain goes only to a client that lists the ALPN id `itai-pq/1` (a 3.24+ controller, which
// trusts the ML-DSA CA) and offers ML-DSA-65; everything else gets the classical chain. Not by
// signature_algorithms alone: 3.22/3.23 controllers (rustls 0.23.48) offer ML-DSA-65 while
// trusting only the ECDSA CA.
#[derive(Debug)]
struct PqResolver {
    classical: Arc<rustls::sign::CertifiedKey>,
    pq: Option<Arc<rustls::sign::CertifiedKey>>,
}

impl rustls::server::ResolvesServerCert for PqResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let asks = hello
            .alpn()
            .map_or(false, |mut ids| ids.any(|id| id == it_ai_crypto::tls::PQ_CHAIN_ALPN))
            && hello
                .signature_schemes()
                .contains(&rustls::SignatureScheme::ML_DSA_65);
        match &self.pq {
            Some(pq) if asks => Some(pq.clone()),
            _ => Some(self.classical.clone()),
        }
    }
}

impl From<RustlsStream> for RefinedStream {
    fn from(stream: RustlsStream) -> Self {
        Self::Https(stream)
    }
}
