// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Chunked file receive (agent 3.21.0), the device side of docs/CHUNKED-TRANSFER.md:
//! `/xfer-start`, `/xfer-part` and `/xfer-status`.
//!
//! A transfer writes its parts at their offsets into `<dest>.itai-part` and records
//! which it has in `<dest>.itai-xfer`, rewritten (temp + rename) after every part, so
//! a restarted agent or a re-sent `xfer-start` resumes where it stopped. Parts arrive
//! either pushed (`PUT /xfer-part`, the LAN route) or pulled from the hub by puller
//! threads (`pull` in `xfer-start`), possibly both at once. Every part is decoded into
//! one part-sized buffer and checked for length and sha256 before it is written; the
//! whole file is hashed once every part is in, and renamed over `dest` only on a match.

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use it_ai_crypto::Sha256;
use serde_json::{json, Value};

use crate::fetchfile::valid_sha256;

pub const MAX_PART: u64 = 32 << 20;
/// Bounds the have-bitmap a caller can make the agent allocate (one entry per part).
pub const MAX_PARTS: u64 = 1 << 20;
/// A part's body may exceed its decoded size by this much (zstd's worst case).
pub const SLACK: u64 = 1 << 20;
const MISSING_SHOWN: usize = 64;
const DEFAULT_PARALLEL: usize = 4;
const MAX_PARALLEL: usize = 8;
const NO_PROGRESS: Duration = Duration::from_secs(600);
const BACKOFF_FIRST: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct Pull {
    pub base: String,
    pub key: String,
    pub parallel: usize,
}

#[derive(Clone, Debug)]
pub struct Start {
    pub xfer: String,
    pub name: String,
    pub dir: String,
    pub size: u64,
    pub part_size: u64,
    pub parts: u64,
    pub sha256: String,
    pub pull: Option<Pull>,
}

pub fn valid_xfer(s: &str) -> bool {
    s.len() == 35 && s.starts_with("xf_") && s[3..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_start(body: &str) -> Result<Start, String> {
    let v: Value = serde_json::from_str(body).map_err(|_| "body must be a JSON object".to_string())?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let n = |k: &str| v.get(k).and_then(Value::as_u64);
    let xfer = s("xfer");
    if !valid_xfer(&xfer) {
        return Err("xfer must be xf_ and 32 lowercase hex characters".into());
    }
    let name = s("name");
    if name.is_empty() {
        return Err("need name".into());
    }
    let sha256 = valid_sha256(&s("sha256")).ok_or("need sha256: 64 hex characters")?;
    let (Some(size), Some(part_size), Some(parts)) = (n("size"), n("part_size"), n("parts")) else {
        return Err("need size, part_size and parts".into());
    };
    if part_size == 0 || part_size > MAX_PART {
        return Err(format!("part_size must be 1..={MAX_PART}"));
    }
    if parts != size.div_ceil(part_size) {
        return Err("parts must be ceil(size / part_size)".into());
    }
    if parts > MAX_PARTS {
        return Err(format!("at most {MAX_PARTS} parts: use a larger part_size"));
    }
    let pull = match v.get("pull") {
        None | Some(Value::Null) => None,
        Some(p) => {
            let base = p.get("base").and_then(Value::as_str).unwrap_or("").trim_end_matches('/').to_string();
            // Through the post-quantum channel when the agent has one (pqhub.rs).
            let base = crate::pqhub::rewrite(&base);
            let key = p.get("key").and_then(Value::as_str).unwrap_or("").to_string();
            if !(base.starts_with("http://") || base.starts_with("https://")) {
                return Err("pull.base must be an http(s) URL".into());
            }
            if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err("pull.key must be hex".into());
            }
            let parallel = p
                .get("parallel")
                .and_then(Value::as_u64)
                .map_or(DEFAULT_PARALLEL, |x| x as usize)
                .clamp(1, MAX_PARALLEL);
            Some(Pull { base, key, parallel })
        }
    };
    Ok(Start { xfer, name, dir: s("dir"), size, part_size, parts, sha256, pull })
}

fn suffixed(p: &Path, suffix: &str) -> PathBuf {
    let mut s: OsString = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

pub fn part_path(dest: &Path) -> PathBuf {
    suffixed(dest, ".itai-part")
}

pub fn state_path(dest: &Path) -> PathBuf {
    suffixed(dest, ".itai-xfer")
}

fn hex(d: impl AsRef<[u8]>) -> String {
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Read one part from `src` (already limited to the body limit), decoded per `enc`,
/// into a buffer of at most `expect + 1` bytes: exactly `expect` bytes whose sha256
/// is `sha`, or an error. A zstd frame that would expand past `expect` stops there.
pub fn decode_part(src: impl Read, enc: &str, expect: u64, sha: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(expect as usize);
    let cap = expect + 1;
    let read = match enc {
        "" | "identity" => src.take(cap).read_to_end(&mut buf),
        "zstd" => ruzstd::decoding::StreamingDecoder::new(src)
            .map_err(|e| format!("zstd: {e}"))?
            .take(cap)
            .read_to_end(&mut buf),
        other => return Err(format!("unknown encoding {other:?}")),
    };
    read.map_err(|e| format!("part body: {e}"))?;
    if buf.len() as u64 > expect {
        return Err(format!("part decodes to more than {expect} bytes"));
    }
    if (buf.len() as u64) < expect {
        return Err(format!("part decodes to {} bytes, expected {expect}", buf.len()));
    }
    if it_ai_crypto::sha256_hex(&buf) != sha {
        return Err("part sha256 mismatch".into());
    }
    Ok(buf)
}

struct Meta {
    xfer: String,
    size: u64,
    part_size: u64,
    parts: u64,
    sha256: String,
    dest: PathBuf,
}

impl Meta {
    fn part_len(&self, i: u64) -> u64 {
        let start = i * self.part_size;
        self.size.min(start + self.part_size) - start
    }
}

struct Inner {
    have: Vec<bool>,
    have_count: u64,
    in_flight: HashSet<u64>,
    pullers: usize,
    finalizing: bool,
    done: bool,
    success: bool,
    error: String,
    cancelled: bool,
    last_progress: Instant,
}

/// One transfer. `inner` is its state; `io` orders file access: a part write holds
/// it shared from its check to its state write, finishing and cancelling hold it
/// exclusively, so neither ever runs under a write in progress.
pub struct Xfer {
    meta: Meta,
    io: RwLock<()>,
    inner: Mutex<Inner>,
}

enum Wrote {
    Dup,
    New { have_count: u64, complete: bool },
}

fn registry() -> &'static Mutex<HashMap<String, Arc<Xfer>>> {
    static R: OnceLock<Mutex<HashMap<String, Arc<Xfer>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

fn lookup(xfer: &str) -> Option<Arc<Xfer>> {
    registry().lock().unwrap().get(xfer).cloned()
}

fn bitmap(have: &[bool]) -> String {
    let mut bytes = vec![0u8; have.len().div_ceil(8)];
    for (i, _) in have.iter().enumerate().filter(|(_, h)| **h) {
        bytes[i / 8] |= 1 << (i % 8);
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unbitmap(s: &str, parts: u64) -> Option<Vec<bool>> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(s).ok()?;
    if bytes.len() as u64 != parts.div_ceil(8) {
        return None;
    }
    Some((0..parts as usize).map(|i| bytes[i / 8] & (1 << (i % 8)) != 0).collect())
}

impl Xfer {
    /// The transfer for `s` at `dest`: the parts already on disk when the state file
    /// names the same xfer and sha256 (and the part file is still whole), else a
    /// fresh, empty part file of the full size.
    fn open(s: &Start, dest: PathBuf) -> Result<Xfer, String> {
        let meta = Meta {
            xfer: s.xfer.clone(),
            size: s.size,
            part_size: s.part_size,
            parts: s.parts,
            sha256: s.sha256.clone(),
            dest,
        };
        let resumed = Self::load_have(&meta);
        let fresh = resumed.is_none();
        let have = match resumed {
            Some(h) => h,
            None => {
                let f = nofollow::create_fresh(&part_path(&meta.dest)).map_err(|e| format!("create: {e}"))?;
                f.set_len(meta.size).map_err(|e| format!("create: {e}"))?;
                vec![false; meta.parts as usize]
            }
        };
        let have_count = have.iter().filter(|h| **h).count() as u64;
        let x = Xfer {
            meta,
            io: RwLock::new(()),
            inner: Mutex::new(Inner {
                have,
                have_count,
                in_flight: HashSet::new(),
                pullers: 0,
                finalizing: false,
                done: false,
                success: false,
                error: String::new(),
                cancelled: false,
                last_progress: Instant::now(),
            }),
        };
        if fresh {
            x.persist(&x.inner.lock().unwrap()).map_err(|e| format!("state: {e}"))?;
        }
        Ok(x)
    }

    fn load_have(m: &Meta) -> Option<Vec<bool>> {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(state_path(&m.dest)).ok()?).ok()?;
        let same = v.get("xfer")?.as_str()? == m.xfer
            && v.get("sha256")?.as_str()? == m.sha256
            && v.get("size")?.as_u64()? == m.size
            && v.get("part_size")?.as_u64()? == m.part_size
            && v.get("parts")?.as_u64()? == m.parts;
        let part = std::fs::symlink_metadata(part_path(&m.dest)).ok()?;
        if !same || nofollow::is_link(&part_path(&m.dest)) || !part.is_file() || part.len() != m.size {
            return None;
        }
        unbitmap(v.get("have")?.as_str()?, m.parts)
    }

    fn persist(&self, inn: &Inner) -> std::io::Result<()> {
        let m = &self.meta;
        let st = json!({
            "xfer": m.xfer, "size": m.size, "part_size": m.part_size, "parts": m.parts,
            "sha256": m.sha256, "have": bitmap(&inn.have),
        });
        let tmp = suffixed(&m.dest, ".itai-xfer.tmp");
        let mut f = nofollow::create_fresh(&tmp)?;
        f.write_all(st.to_string().as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, state_path(&m.dest))
    }

    fn has(&self, i: u64) -> bool {
        self.inner.lock().unwrap().have[i as usize]
    }

    fn have_list(&self) -> Vec<u64> {
        let inn = self.inner.lock().unwrap();
        (0..self.meta.parts).filter(|i| inn.have[*i as usize]).collect()
    }

    fn cancel(&self) {
        let _io = self.io.write().unwrap();
        self.inner.lock().unwrap().cancelled = true;
    }

    /// Write verified part `i` at its offset, durably, and record it. `complete`
    /// means this write was the last part: the caller then runs `finalize`.
    fn write_part(&self, i: u64, data: &[u8]) -> Result<Wrote, String> {
        let _io = self.io.read().unwrap();
        {
            let inn = self.inner.lock().unwrap();
            if inn.cancelled {
                return Err("transfer was replaced".into());
            }
            if inn.have[i as usize] || inn.finalizing {
                return Ok(Wrote::Dup);
            }
        }
        let write = || -> std::io::Result<()> {
            let mut f = nofollow::open_write(&part_path(&self.meta.dest))?;
            f.seek(SeekFrom::Start(i * self.meta.part_size))?;
            f.write_all(data)?;
            f.sync_data()
        };
        write().map_err(|e| format!("write part {i}: {e}"))?;
        let mut inn = self.inner.lock().unwrap();
        if inn.have[i as usize] {
            return Ok(Wrote::Dup);
        }
        inn.have[i as usize] = true;
        inn.have_count += 1;
        if let Err(e) = self.persist(&inn) {
            inn.have[i as usize] = false;
            inn.have_count -= 1;
            return Err(format!("state: {e}"));
        }
        inn.last_progress = Instant::now();
        let complete = inn.have_count == self.meta.parts;
        if complete {
            inn.finalizing = true;
        }
        Ok(Wrote::New { have_count: inn.have_count, complete })
    }

    /// Hash the whole part file; on a match rename it over `dest` and drop the state
    /// file, otherwise delete both.
    fn finalize(&self) {
        let _io = self.io.write().unwrap();
        let (part, state) = (part_path(&self.meta.dest), state_path(&self.meta.dest));
        let linked = if nofollow::is_link(&part) { Err("the part file was replaced by a link".to_string()) } else { Ok(()) };
        let res = linked.and_then(|()| file_sha256(&part)).and_then(|got| {
            if got != self.meta.sha256 {
                return Err("sha256 mismatch".to_string());
            }
            std::fs::rename(&part, &self.meta.dest).map_err(|e| format!("rename: {e}"))
        });
        match &res {
            Ok(()) => {
                let _ = std::fs::remove_file(&state);
            }
            Err(_) => {
                let _ = std::fs::remove_file(&part);
                let _ = std::fs::remove_file(&state);
            }
        }
        let mut inn = self.inner.lock().unwrap();
        inn.done = true;
        inn.success = res.is_ok();
        inn.error = res.err().unwrap_or_default();
    }

    fn status(&self) -> Value {
        let inn = self.inner.lock().unwrap();
        let m = &self.meta;
        let bytes: u64 = (0..m.parts).filter(|i| inn.have[*i as usize]).map(|i| m.part_len(i)).sum();
        let missing: Vec<u64> = (0..m.parts).filter(|i| !inn.have[*i as usize]).take(MISSING_SHOWN).collect();
        json!({
            "ok": true, "done": inn.done, "success": inn.success, "bytes": bytes,
            "parts": m.parts, "have_count": inn.have_count, "missing": missing,
            "path": m.dest.to_string_lossy(), "error": inn.error,
        })
    }

    fn start_pullers(self: &Arc<Self>, pull: &Pull, no_progress: Duration) {
        let n = {
            let mut inn = self.inner.lock().unwrap();
            if inn.done || inn.cancelled || inn.finalizing || inn.pullers > 0 {
                return;
            }
            inn.last_progress = Instant::now();
            inn.pullers = pull.parallel;
            pull.parallel
        };
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(60))
            .build();
        for _ in 0..n {
            let (x, p, a) = (self.clone(), pull.clone(), agent.clone());
            std::thread::spawn(move || {
                x.puller(&a, &p, no_progress);
                x.inner.lock().unwrap().pullers -= 1;
            });
        }
    }

    fn puller(&self, agent: &ureq::Agent, p: &Pull, no_progress: Duration) {
        loop {
            let i = {
                let mut inn = self.inner.lock().unwrap();
                if inn.done || inn.cancelled || inn.finalizing {
                    return;
                }
                let Some(i) = (0..self.meta.parts).find(|i| !inn.have[*i as usize] && !inn.in_flight.contains(i)) else {
                    return;
                };
                inn.in_flight.insert(i);
                i
            };
            let res = self.pull_one(agent, p, i, no_progress);
            let mut inn = self.inner.lock().unwrap();
            inn.in_flight.remove(&i);
            if let Err(e) = res {
                if !inn.done && !inn.cancelled {
                    eprintln!("xfer {}: {}", self.meta.xfer, crate::relaycred::scrub(&e));
                    inn.done = true;
                    inn.success = false;
                    inn.error = e;
                }
                return;
            }
        }
    }

    fn pull_one(&self, agent: &ureq::Agent, p: &Pull, i: u64, no_progress: Duration) -> Result<(), String> {
        let mut backoff = BACKOFF_FIRST;
        let wait = |backoff: &mut Duration| {
            std::thread::sleep(*backoff);
            *backoff = (*backoff * 2).min(BACKOFF_MAX);
        };
        loop {
            {
                let inn = self.inner.lock().unwrap();
                if inn.done || inn.cancelled || inn.finalizing || inn.have[i as usize] {
                    return Ok(());
                }
                if inn.last_progress.elapsed() >= no_progress {
                    return Err(format!("no part arrived for {} s", no_progress.as_secs()));
                }
            }
            let resp = match agent.get(&format!("{}/{i}?k={}", p.base, p.key)).call() {
                Ok(r) if r.status() == 200 => r,
                Ok(r) if r.status() == 204 => continue,
                Err(ureq::Error::Status(code @ (404 | 410), _)) => {
                    return Err(format!("transfer cancelled or expired on the hub (HTTP {code})"));
                }
                Ok(_) | Err(_) => {
                    wait(&mut backoff);
                    continue;
                }
            };
            let sha = resp.header("X-Part-Sha256").and_then(valid_sha256);
            let enc = resp.header("X-Part-Encoding").unwrap_or("identity").to_string();
            let limit = self.meta.part_size + SLACK;
            let data = match sha {
                Some(sha) => decode_part(resp.into_reader().take(limit), &enc, self.meta.part_len(i), &sha),
                None => Err("part without a valid X-Part-Sha256".into()),
            };
            let Ok(data) = data else {
                wait(&mut backoff);
                continue;
            };
            let complete = match self.write_part(i, &data)? {
                Wrote::New { complete, .. } => complete,
                Wrote::Dup => false,
            };
            drop(data);
            ack(agent, p, i);
            if complete {
                self.finalize();
            }
            return Ok(());
        }
    }
}

fn ack(agent: &ureq::Agent, p: &Pull, i: u64) {
    let mut backoff = BACKOFF_FIRST;
    for _ in 0..3 {
        match agent.post(&format!("{}/{i}/ack?k={}", p.base, p.key)).call() {
            Ok(_) | Err(ureq::Error::Status(404 | 410, _)) => return,
            Err(_) => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(BACKOFF_MAX);
            }
        }
    }
}

fn file_sha256(p: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(p).map_err(|e| format!("read: {e}"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Ok(hex(h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

fn err(e: impl Into<String>, code: u16) -> (Value, u16) {
    (json!({"ok": false, "error": e.into()}), code)
}

/// `POST /xfer-start` once its destination is resolved (the same sandbox `/fetch-file` uses).
pub fn start(s: Start, dest: PathBuf) -> (Value, u16) {
    start_with(s, dest, NO_PROGRESS)
}

fn start_with(s: Start, dest: PathBuf, no_progress: Duration) -> (Value, u16) {
    let x = {
        let mut reg = registry().lock().unwrap();
        let reuse = reg.get(&s.xfer).filter(|x| {
            let inn = x.inner.lock().unwrap();
            x.meta.sha256 == s.sha256
                && x.meta.dest == dest
                && x.meta.size == s.size
                && x.meta.part_size == s.part_size
                && !inn.cancelled
                && !(inn.done && !inn.success)
        });
        match reuse {
            Some(x) => x.clone(),
            None => {
                for other in reg.values().filter(|o| o.meta.dest == dest) {
                    other.cancel();
                }
                let x = match Xfer::open(&s, dest) {
                    Ok(x) => Arc::new(x),
                    Err(e) => return err(e, 500),
                };
                reg.insert(s.xfer.clone(), x.clone());
                x
            }
        }
    };
    let complete = {
        let mut inn = x.inner.lock().unwrap();
        let c = inn.have_count == x.meta.parts && !inn.finalizing;
        if c {
            inn.finalizing = true;
        }
        c
    };
    if complete {
        if x.meta.parts == 0 {
            x.finalize();
        } else {
            let x = x.clone();
            std::thread::spawn(move || x.finalize());
        }
    } else if let Some(p) = &s.pull {
        x.start_pullers(p, no_progress);
    }
    (
        json!({"ok": true, "xfer": s.xfer, "dest": x.meta.dest.to_string_lossy(), "have": x.have_list()}),
        200,
    )
}

/// `PUT /xfer-part`: the LAN route's part upload.
pub fn put_part(xfer: &str, i: Option<u64>, sha: &str, enc: &str, content_length: Option<usize>, body: impl Read) -> (Value, u16) {
    let Some(x) = lookup(xfer) else {
        return err("unknown transfer", 404);
    };
    let Some(i) = i.filter(|i| *i < x.meta.parts) else {
        return err("bad part index", 400);
    };
    let Some(sha) = valid_sha256(sha) else {
        return err("need sha256: 64 hex characters", 400);
    };
    let limit = x.meta.part_size + SLACK;
    if content_length.is_some_and(|n| n as u64 > limit) {
        return err(format!("part body over {limit} bytes"), 413);
    }
    if x.has(i) {
        return (json!({"ok": true, "dup": true}), 200);
    }
    let data = match decode_part(body.take(limit), enc, x.meta.part_len(i), &sha) {
        Ok(d) => d,
        Err(e) => return err(e, 400),
    };
    match x.write_part(i, &data) {
        Ok(Wrote::Dup) => (json!({"ok": true, "dup": true}), 200),
        Ok(Wrote::New { have_count, complete }) => {
            if complete {
                std::thread::spawn(move || x.finalize());
            }
            (json!({"ok": true, "have_count": have_count}), 200)
        }
        Err(e) => err(e, 500),
    }
}

/// `GET /xfer-status`.
pub fn status(xfer: &str) -> Value {
    match lookup(xfer) {
        Some(x) => x.status(),
        None => json!({"ok": false, "error": "unknown transfer"}),
    }
}

mod nofollow;

#[cfg(test)]
mod tests;
