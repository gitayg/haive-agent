// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The file side of a chunked push: one streaming sha256 pass, then each part read
// by seek+read only when it is about to be sent, hashed, and zstd-compressed when
// that pays (docs/CHUNKED-TRANSFER.md).
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use it_ai_crypto::Sha256;
use ruzstd::encoding::{compress_to_vec, CompressionLevel};

/// Read size of the whole-file hash pass.
const HASH_CHUNK: usize = 1 << 20;

pub trait Source: Send + Sync {
    fn len(&self) -> u64;
    fn reader(&self) -> std::io::Result<Box<dyn Read + Send>>;
    fn read_at(&self, off: u64, len: usize) -> std::io::Result<Vec<u8>>;
}

pub struct FileSource {
    path: PathBuf,
    len: u64,
}

impl FileSource {
    pub fn open(path: &str) -> std::io::Result<Self> {
        Ok(FileSource { path: path.into(), len: std::fs::metadata(path)?.len() })
    }
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }

    fn reader(&self) -> std::io::Result<Box<dyn Read + Send>> {
        Ok(Box::new(std::fs::File::open(&self.path)?))
    }

    fn read_at(&self, off: u64, len: usize) -> std::io::Result<Vec<u8>> {
        let mut f = std::fs::File::open(&self.path)?;
        f.seek(SeekFrom::Start(off))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_of(src: &dyn Source) -> std::io::Result<String> {
    let mut r = src.reader()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

/// One part as it goes on the wire.
pub struct Encoded {
    /// sha256 of the decoded bytes
    pub sha256: String,
    pub enc: &'static str,
    pub body: Vec<u8>,
    pub raw_len: u64,
}

/// zstd of `raw`, when that is at least 10% smaller.
pub fn shrunk(raw: &[u8]) -> Option<Vec<u8>> {
    let z = compress_to_vec(raw, CompressionLevel::Fastest);
    (z.len() * 10 <= raw.len() * 9).then_some(z)
}

pub fn encode(raw: Vec<u8>, zstd: bool) -> Encoded {
    let sha256 = it_ai_crypto::sha256_hex(&raw);
    let raw_len = raw.len() as u64;
    match zstd.then(|| shrunk(&raw)).flatten() {
        Some(z) => Encoded { sha256, enc: "zstd", body: z, raw_len },
        None => Encoded { sha256, enc: "identity", body: raw, raw_len },
    }
}

const OFF: u8 = 0;
const UNDECIDED: u8 = 1;
const ON: u8 = 2;

/// Whether parts are compressed, decided once per transfer by the first part
/// sent, and what compression saved.
pub struct Comp {
    mode: AtomicU8,
    raw: AtomicU64,
    wire: AtomicU64,
    zparts: AtomicU64,
}

impl Comp {
    pub fn new(auto: bool) -> Self {
        Comp { mode: AtomicU8::new(if auto { UNDECIDED } else { OFF }), raw: AtomicU64::new(0), wire: AtomicU64::new(0), zparts: AtomicU64::new(0) }
    }

    pub fn undecided(&self) -> bool {
        self.mode.load(Ordering::SeqCst) == UNDECIDED
    }

    /// Settle the mode from the first part to be sent.
    pub fn decide(&self, first_part: &[u8]) {
        self.mode.store(if shrunk(first_part).is_some() { ON } else { OFF }, Ordering::SeqCst);
    }

    pub fn on(&self) -> bool {
        self.mode.load(Ordering::SeqCst) == ON
    }

    /// A part the receiver accepted.
    pub fn sent(&self, enc: &str, raw_len: u64, wire: u64) {
        self.raw.fetch_add(raw_len, Ordering::SeqCst);
        self.wire.fetch_add(wire, Ordering::SeqCst);
        if enc == "zstd" {
            self.zparts.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// `, zstd: 12 of 40 bytes sent (30%)` when any part went compressed.
    pub fn summary(&self) -> String {
        if self.zparts.load(Ordering::SeqCst) == 0 {
            return String::new();
        }
        let (raw, wire) = (self.raw.load(Ordering::SeqCst), self.wire.load(Ordering::SeqCst));
        format!(", zstd: {wire} of {raw} bytes sent ({:.0}%)", wire as f64 * 100.0 / raw.max(1) as f64)
    }
}
