// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Post-quantum channel primitives, docs/PQ-CHANNEL.md sections 1 and 2 (phase 1): the hybrid key
// exchange (ML-KEM-768 + X25519, or + P-256 in the FIPS build), the HKDF-SHA-384 key schedule,
// counter-nonced AES-256-GCM sessions, sealing to a static ML-KEM key (approvals, audit), and
// ML-DSA-65 signing. aws-lc-rs in both builds; in the FIPS build that is the AWS-LC FIPS module.
//
// Everything here is transport-agnostic bytes in, bytes out; the handshake message encoding and
// the HC1/E2E1 flows live with their callers.

use aws_lc_rs::aead::{Aad, Nonce, TlsProtocolId, TlsRecordOpeningKey, TlsRecordSealingKey, AES_256_GCM, NONCE_LEN};
use aws_lc_rs::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256, X25519};
use aws_lc_rs::digest;
use aws_lc_rs::hkdf::{Salt, HKDF_SHA384};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, ML_DSA_65_SIGNING};

pub const MLKEM768_PUBLIC_LEN: usize = 1184;
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
pub const TAG_LEN: usize = 16;
/// A session refuses to seal past this many messages: the caller re-handshakes (section 1).
pub const MAX_MESSAGES: u64 = 1 << 24;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    /// `*-x25519mlkem768-aes256gcm-sha384`, default build only.
    X25519MlKem768,
    /// `*-p256mlkem768-aes256gcm-sha384`, both builds; the only one in the FIPS build.
    P256MlKem768,
}

impl Suite {
    /// What this build offers: P-256 in the FIPS build (X25519 is not FIPS-approved).
    pub fn default_for_build() -> Suite {
        if crate::FIPS {
            Suite::P256MlKem768
        } else {
            Suite::X25519MlKem768
        }
    }

    /// Whether this build may use the suite at all.
    pub fn allowed(self) -> bool {
        !(crate::FIPS && self == Suite::X25519MlKem768)
    }

    pub fn id(self, chan: &str) -> String {
        match self {
            Suite::X25519MlKem768 => format!("{chan}-x25519mlkem768-aes256gcm-sha384"),
            Suite::P256MlKem768 => format!("{chan}-p256mlkem768-aes256gcm-sha384"),
        }
    }

    pub fn from_id(chan: &str, id: &str) -> Option<Suite> {
        [Suite::X25519MlKem768, Suite::P256MlKem768].into_iter().find(|s| s.id(chan) == id)
    }

    fn ecdh(self) -> &'static agreement::Algorithm {
        match self {
            Suite::X25519MlKem768 => &X25519,
            Suite::P256MlKem768 => &ECDH_P256,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The suite is not allowed in this build (X25519 in FIPS).
    Suite,
    /// A peer key or ciphertext of the wrong size or form.
    Malformed,
    /// Authentication failed: wrong key, tampered message, wrong counter or header.
    Open,
    /// The session hit MAX_MESSAGES.
    Exhausted,
    Crypto,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Suite => "suite not allowed in this build",
            Error::Malformed => "malformed key or ciphertext",
            Error::Open => "message failed authentication",
            Error::Exhausted => "session exhausted: re-handshake",
            Error::Crypto => "cryptographic operation failed",
        })
    }
}

impl std::error::Error for Error {}

/// The hybrid shared secret, ML-KEM part first (SP 800-56C rev 2), zeroed on drop.
pub struct Ikm(Vec<u8>);

impl Drop for Ikm {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(|b| *b = 0);
    }
}

impl Ikm {
    fn new(kem: &[u8], ecdh: &[u8]) -> Ikm {
        let mut v = Vec::with_capacity(kem.len() + ecdh.len());
        v.extend_from_slice(kem);
        v.extend_from_slice(ecdh);
        Ikm(v)
    }
}

/// The side that starts a handshake: holds the ephemeral ML-KEM and ECDH private keys.
pub struct Initiator {
    suite: Suite,
    kem: DecapsulationKey,
    ecdh: EphemeralPrivateKey,
    /// Its public halves, to send: the ML-KEM-768 encapsulation key and the ECDH public key.
    pub kem_pk: Vec<u8>,
    pub ecdh_pk: Vec<u8>,
}

impl Initiator {
    pub fn new(suite: Suite) -> Result<Initiator, Error> {
        if !suite.allowed() {
            return Err(Error::Suite);
        }
        let kem = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Error::Crypto)?;
        let kem_pk = kem.encapsulation_key().and_then(|k| k.key_bytes()).map_err(|_| Error::Crypto)?.as_ref().to_vec();
        let ecdh = EphemeralPrivateKey::generate(suite.ecdh(), &SystemRandom::new()).map_err(|_| Error::Crypto)?;
        let ecdh_pk = ecdh.compute_public_key().map_err(|_| Error::Crypto)?.as_ref().to_vec();
        Ok(Initiator { suite, kem, ecdh, kem_pk, ecdh_pk })
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The responder's answer: its ML-KEM ciphertext and its ECDH public key.
    pub fn finish(self, kem_ct: &[u8], peer_ecdh_pk: &[u8]) -> Result<Ikm, Error> {
        if kem_ct.len() != MLKEM768_CIPHERTEXT_LEN {
            return Err(Error::Malformed);
        }
        let ss = self.kem.decapsulate(Ciphertext::from(kem_ct)).map_err(|_| Error::Malformed)?;
        let peer = UnparsedPublicKey::new(self.suite.ecdh(), peer_ecdh_pk);
        let ecdh = agreement::agree_ephemeral(self.ecdh, peer, Error::Malformed, |s| Ok(s.to_vec()))?;
        let ikm = Ikm::new(ss.as_ref(), &ecdh);
        let mut ecdh = ecdh;
        ecdh.iter_mut().for_each(|b| *b = 0);
        Ok(ikm)
    }
}

/// The responder's half: encapsulate to the initiator's ML-KEM key and do the ECDH.
pub struct Response {
    pub kem_ct: Vec<u8>,
    pub ecdh_pk: Vec<u8>,
    pub ikm: Ikm,
}

pub fn respond(suite: Suite, kem_pk: &[u8], peer_ecdh_pk: &[u8]) -> Result<Response, Error> {
    if !suite.allowed() {
        return Err(Error::Suite);
    }
    if kem_pk.len() != MLKEM768_PUBLIC_LEN {
        return Err(Error::Malformed);
    }
    let ek = EncapsulationKey::new(&ML_KEM_768, kem_pk).map_err(|_| Error::Malformed)?;
    let (ct, ss) = ek.encapsulate().map_err(|_| Error::Crypto)?;
    let mine = EphemeralPrivateKey::generate(suite.ecdh(), &SystemRandom::new()).map_err(|_| Error::Crypto)?;
    let ecdh_pk = mine.compute_public_key().map_err(|_| Error::Crypto)?.as_ref().to_vec();
    let peer = UnparsedPublicKey::new(suite.ecdh(), peer_ecdh_pk);
    let mut ecdh = agreement::agree_ephemeral(mine, peer, Error::Malformed, |s| Ok(s.to_vec()))?;
    let ikm = Ikm::new(ss.as_ref(), &ecdh);
    ecdh.iter_mut().for_each(|b| *b = 0);
    Ok(Response { kem_ct: ct.as_ref().to_vec(), ecdh_pk, ikm })
}

/// SHA-384 of a transcript (the caller's canonical encoding of every handshake field).
pub fn transcript_hash(transcript: &[u8]) -> [u8; 48] {
    let d = digest::digest(&digest::SHA384, transcript);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Sends with the c2s keys (the initiator: client, controller).
    Initiator,
    /// Sends with the s2c keys (hub, device).
    Responder,
}

/// AES-256-GCM through AWS-LC's TLS 1.3 record construction: the module itself checks that each
/// nonce is the IV XOR a strictly increasing counter, which is what makes GCM with these nonces
/// an approved service in the FIPS module (SP 800-38D 8.2.1). A plain key with caller nonces is
/// not, and the module's indicator says so.
enum Key {
    Seal(TlsRecordSealingKey),
    Open(TlsRecordOpeningKey),
}

struct Direction {
    key: Key,
    iv: [u8; NONCE_LEN],
    counter: u64,
}

impl Direction {
    fn nonce(&self, counter: u64) -> Nonce {
        let mut n = self.iv;
        for (i, b) in counter.to_be_bytes().iter().enumerate() {
            n[NONCE_LEN - 8 + i] ^= b;
        }
        Nonce::assume_unique_for_key(n)
    }
}

/// One established session, one side: seals what it sends, opens what it receives, each with its
/// own strictly increasing counter.
pub struct Session {
    chan: String,
    session_id: Vec<u8>,
    role: Role,
    send: Direction,
    recv: Direction,
}

fn expand(prk: &aws_lc_rs::hkdf::Prk, label: &str, out: &mut [u8]) -> Result<(), Error> {
    let info = [label.as_bytes()];
    prk.expand(&info, Len(out.len())).and_then(|okm| okm.fill(out)).map_err(|_| Error::Crypto)
}

struct Len(usize);

impl aws_lc_rs::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

impl Session {
    /// Key schedule, section 1: HKDF-Extract(salt = SHA-384(transcript), ikm), then the four
    /// labelled expansions. `chan` is `hc1`, `e2e1` or `apr1`.
    pub fn derive(chan: &str, session_id: &[u8], th: &[u8; 48], ikm: &Ikm, role: Role) -> Result<Session, Error> {
        let prk = Salt::new(HKDF_SHA384, th).extract(&ikm.0);
        let mut k = [[0u8; 32]; 2];
        let mut iv = [[0u8; NONCE_LEN]; 2];
        expand(&prk, &format!("itai/{chan}/c2s key"), &mut k[0])?;
        expand(&prk, &format!("itai/{chan}/s2c key"), &mut k[1])?;
        expand(&prk, &format!("itai/{chan}/c2s iv"), &mut iv[0])?;
        expand(&prk, &format!("itai/{chan}/s2c iv"), &mut iv[1])?;
        // c2s is index 0, s2c index 1: the initiator seals c2s and opens s2c.
        let (si, ri) = match role {
            Role::Initiator => (0, 1),
            Role::Responder => (1, 0),
        };
        let seal = TlsRecordSealingKey::new(&AES_256_GCM, TlsProtocolId::TLS13, &k[si]).map_err(|_| Error::Crypto)?;
        let open = TlsRecordOpeningKey::new(&AES_256_GCM, TlsProtocolId::TLS13, &k[ri]).map_err(|_| Error::Crypto)?;
        k.iter_mut().for_each(|x| x.iter_mut().for_each(|b| *b = 0));
        let send = Direction { key: Key::Seal(seal), iv: iv[si], counter: 0 };
        let recv = Direction { key: Key::Open(open), iv: iv[ri], counter: 0 };
        Ok(Session { chan: chan.to_string(), session_id: session_id.to_vec(), role, send, recv })
    }

    fn aad(&self, dir: u8, counter: u64, header: &[u8]) -> Vec<u8> {
        let mut a = Vec::with_capacity(self.chan.len() + self.session_id.len() + header.len() + 16);
        for part in [self.chan.as_bytes(), &self.session_id] {
            a.extend_from_slice(&(part.len() as u32).to_be_bytes());
            a.extend_from_slice(part);
        }
        a.push(dir);
        a.extend_from_slice(&counter.to_be_bytes());
        a.extend_from_slice(header);
        a
    }

    /// 0 = c2s, 1 = s2c: the same byte on both sides for one message.
    fn dir_byte(&self, sending: bool) -> u8 {
        u8::from(sending != (self.role == Role::Initiator))
    }

    /// Seal the next message. `header` is authenticated, not encrypted (e.g. op_class, sizes).
    /// Returns (counter, ciphertext with tag).
    pub fn seal(&mut self, header: &[u8], plaintext: &[u8]) -> Result<(u64, Vec<u8>), Error> {
        if self.send.counter >= MAX_MESSAGES {
            return Err(Error::Exhausted);
        }
        let c = self.send.counter;
        let aad = self.aad(self.dir_byte(true), c, header);
        let mut buf = plaintext.to_vec();
        let nonce = self.send.nonce(c);
        let Key::Seal(k) = &mut self.send.key else { return Err(Error::Crypto) };
        k.seal_in_place_append_tag(nonce, Aad::from(&aad[..]), &mut buf).map_err(|_| Error::Crypto)?;
        self.send.counter += 1;
        Ok((c, buf))
    }

    /// Open the next message from the peer: `counter` must be exactly the next expected one.
    pub fn open(&mut self, header: &[u8], counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        if counter != self.recv.counter || ciphertext.len() < TAG_LEN {
            return Err(Error::Open);
        }
        let aad = self.aad(self.dir_byte(false), counter, header);
        let mut buf = ciphertext.to_vec();
        let Key::Open(k) = &self.recv.key else { return Err(Error::Crypto) };
        let n = k.open_in_place(self.recv.nonce(counter), Aad::from(&aad[..]), &mut buf).map_err(|_| Error::Open)?.len();
        buf.truncate(n);
        self.recv.counter += 1;
        Ok(buf)
    }
}

/// A static ML-KEM-768 key that others seal to: the org audit key, an approver's key (section 2).
/// Stored as both halves: aws-lc-rs cannot recompute the public key from a loaded private key.
pub struct KemKey {
    dk: DecapsulationKey,
    pk: Vec<u8>,
}

impl KemKey {
    pub fn generate() -> Result<KemKey, Error> {
        let dk = DecapsulationKey::generate(&ML_KEM_768).map_err(|_| Error::Crypto)?;
        let pk = dk.encapsulation_key().and_then(|k| k.key_bytes()).map_err(|_| Error::Crypto)?.as_ref().to_vec();
        Ok(KemKey { dk, pk })
    }

    /// The stored form: FIPS 203 decapsulation key, then the 1184-byte encapsulation key.
    pub fn from_bytes(b: &[u8]) -> Result<KemKey, Error> {
        if b.len() <= MLKEM768_PUBLIC_LEN {
            return Err(Error::Malformed);
        }
        let (sk, pk) = b.split_at(b.len() - MLKEM768_PUBLIC_LEN);
        let dk = DecapsulationKey::new(&ML_KEM_768, sk).map_err(|_| Error::Malformed)?;
        // Prove the halves belong together before trusting the pair.
        let ek = EncapsulationKey::new(&ML_KEM_768, pk).map_err(|_| Error::Malformed)?;
        let (ct, ss) = ek.encapsulate().map_err(|_| Error::Crypto)?;
        let back = dk.decapsulate(Ciphertext::from(ct.as_ref())).map_err(|_| Error::Malformed)?;
        if back.as_ref() != ss.as_ref() {
            return Err(Error::Malformed);
        }
        Ok(KemKey { dk, pk: pk.to_vec() })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut v = self.dk.key_bytes().map(|k| k.as_ref().to_vec()).map_err(|_| Error::Crypto)?;
        v.extend_from_slice(&self.pk);
        Ok(v)
    }

    pub fn public(&self) -> Result<Vec<u8>, Error> {
        Ok(self.pk.clone())
    }
}

/// Seal one message to a static ML-KEM-768 public key (`apr1` approvals, audit records):
/// `kem_ct || counter-0 AES-256-GCM ciphertext`, keys from the section 1 schedule with the
/// transcript `chan || recipient key || kem_ct || aad`. No ECDH: the recipient key is ML-KEM only.
pub fn seal_to(chan: &str, recipient_pk: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if recipient_pk.len() != MLKEM768_PUBLIC_LEN {
        return Err(Error::Malformed);
    }
    let ek = EncapsulationKey::new(&ML_KEM_768, recipient_pk).map_err(|_| Error::Malformed)?;
    let (ct, ss) = ek.encapsulate().map_err(|_| Error::Crypto)?;
    let th = sealed_transcript(chan, recipient_pk, ct.as_ref(), aad);
    let ikm = Ikm::new(ss.as_ref(), &[]);
    let mut s = Session::derive(chan, &[], &th, &ikm, Role::Initiator)?;
    let (_, body) = s.seal(aad, plaintext)?;
    let mut out = ct.as_ref().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn open_from(chan: &str, key: &KemKey, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < MLKEM768_CIPHERTEXT_LEN + TAG_LEN {
        return Err(Error::Malformed);
    }
    let (ct, body) = sealed.split_at(MLKEM768_CIPHERTEXT_LEN);
    let ss = key.dk.decapsulate(Ciphertext::from(ct)).map_err(|_| Error::Open)?;
    let th = sealed_transcript(chan, &key.public()?, ct, aad);
    let ikm = Ikm::new(ss.as_ref(), &[]);
    let mut s = Session::derive(chan, &[], &th, &ikm, Role::Responder)?;
    s.open(aad, 0, body)
}

fn sealed_transcript(chan: &str, pk: &[u8], ct: &[u8], aad: &[u8]) -> [u8; 48] {
    let mut t = Vec::with_capacity(chan.len() + pk.len() + ct.len() + aad.len() + 16);
    for part in [chan.as_bytes(), pk, ct, aad] {
        t.extend_from_slice(&(part.len() as u32).to_be_bytes());
        t.extend_from_slice(part);
    }
    transcript_hash(&t)
}

/// An ML-DSA-65 signing key: hub, device, controller, approver identity (section 2).
pub struct SigningKey(PqdsaKeyPair);

impl SigningKey {
    pub fn generate() -> Result<SigningKey, Error> {
        PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).map(SigningKey).map_err(|_| Error::Crypto)
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<SigningKey, Error> {
        PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der).map(SigningKey).map_err(|_| Error::Malformed)
    }

    pub fn to_pkcs8(&self) -> Result<Vec<u8>, Error> {
        self.0.to_pkcs8v1().map(|d| d.as_ref().to_vec()).map_err(|_| Error::Crypto)
    }

    /// The raw 1952-byte public key, as `crate::mldsa65_verify` takes it.
    pub fn public(&self) -> Vec<u8> {
        self.0.public_key().as_ref().to_vec()
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        let mut sig = vec![0u8; crate::mldsa::SIGNATURE_LEN];
        let n = self.0.sign(msg, &mut sig).map_err(|_| Error::Crypto)?;
        sig.truncate(n);
        Ok(sig)
    }
}

/// Key fingerprint, section 2: first 16 bytes of SHA-256 of the raw public key, hex in groups of 4.
pub fn fingerprint(public_key: &[u8]) -> String {
    let h = crate::sha256(public_key);
    crate::hex(&h[..16]).as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(":")
}

#[cfg(test)]
mod tests;
