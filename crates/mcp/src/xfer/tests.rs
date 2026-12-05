use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use it_ai_direct::testhub::{self, FakeHub, Req, Resp};
use rmcp::handler::server::wrapper::Parameters;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::part::{FileSource, Source};
use super::*;
use crate::testmcp::{hub, out, FAST};

const TARGET: &str = "relay://r1";
const PART: u64 = 1000;

fn tune() -> Tuning {
    Tuning {
        part_size: PART,
        hub_parallel: 6,
        lan_parallel: 4,
        no_progress: Duration::from_secs(5),
        retry: Duration::from_millis(10),
        retry_max: Duration::from_millis(40),
        poll: Duration::from_millis(10),
        part_timeout: Duration::from_secs(10),
        verify_rate: 50_000_000,
    }
}

fn sha(b: &[u8]) -> String {
    part::hex(&Sha256::digest(b))
}

/// Bytes zstd cannot shrink.
fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

fn tmp(data: &[u8]) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!("itai-xfer-{}-{}.bin", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::write(&p, data).unwrap();
    p.to_string_lossy().into_owned()
}

/// What the device holds for the transfer.
struct Dev {
    xfer: String,
    size: u64,
    part_size: u64,
    parts: u64,
    sha256: String,
    have: BTreeMap<u64, Vec<u8>>,
}

impl Dev {
    fn accept(&mut self, i: u64, part_sha: &str, enc: &str, body: &[u8]) {
        let data = if enc == "zstd" {
            let mut out = Vec::new();
            ruzstd::decoding::StreamingDecoder::new(body).unwrap().read_to_end(&mut out).unwrap();
            out
        } else {
            assert_eq!(enc, "identity");
            body.to_vec()
        };
        let want = (self.size - i * self.part_size).min(self.part_size) as usize;
        assert_eq!(data.len(), want, "part {i} decodes to its length");
        assert_eq!(sha(&data), part_sha, "part {i} sha256 is of the decoded bytes");
        self.have.insert(i, data);
    }

    fn file(&self) -> Vec<u8> {
        self.have.values().flatten().copied().collect()
    }

    fn status(&self) -> Value {
        let done = self.have.len() as u64 == self.parts;
        json!({"ok": true, "done": done, "success": done && sha(&self.file()) == self.sha256,
               "bytes": self.have.values().map(|p| p.len()).sum::<usize>(), "parts": self.parts,
               "have_count": self.have.len(), "missing": [], "path": "/dl/a.bin", "error": ""})
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Forward {
    /// the device pulls and acks a part as soon as the hub has it
    Instant,
    /// one held part reaches the device per status poll
    Trickle,
    Never,
}

struct World {
    dev: Option<Dev>,
    hub_xfer: Option<String>,
    held: Vec<(u64, String, String, Vec<u8>)>,
    forward: Forward,
    hang_part: Option<u64>,
    n429: BTreeMap<u64, usize>,
    lan_fail_part: Option<u64>,
    open_answer: Option<Resp>,
    pending_once: bool,
    held_open: Option<Req>,
    verify_polls: usize,
}

type W = Arc<Mutex<World>>;

fn world() -> W {
    Arc::new(Mutex::new(World {
        dev: None,
        hub_xfer: None,
        held: Vec::new(),
        forward: Forward::Instant,
        hang_part: None,
        n429: BTreeMap::new(),
        lan_fail_part: None,
        open_answer: None,
        pending_once: false,
        held_open: None,
        verify_polls: 0,
    }))
}

fn num(r: &Req, k: &str) -> u64 {
    r.param(k).unwrap().parse().unwrap()
}

/// The device's `/xfer-start`: keep what it has of the same transfer.
fn start(w: &mut World, xfer: &str, size: u64, part_size: u64, parts: u64, sha256: &str) -> Value {
    if !w.dev.as_ref().is_some_and(|d| d.xfer == xfer && d.sha256 == sha256) {
        w.dev = Some(Dev { xfer: xfer.into(), size, part_size, parts, sha256: sha256.into(), have: BTreeMap::new() });
    }
    json!(w.dev.as_ref().unwrap().have.keys().collect::<Vec<_>>())
}

fn open_answer(w: &mut World, r: &Req) -> Value {
    let id = match (r.param("xfer"), &w.hub_xfer) {
        (Some(x), Some(live)) if x == *live => x,
        (Some(x), _) => x,
        (None, _) => "xf_0123456789abcdef0123456789abcdef".to_string(),
    };
    w.hub_xfer = Some(id.clone());
    let have = start(w, &id, num(r, "size"), num(r, "part_size"), num(r, "parts"), &r.param("sha256").unwrap());
    json!({"ok": true, "xfer": id, "window": 8, "part_size": num(r, "part_size"), "have": have, "held": []})
}

fn handle(w: &W, r: &Req) -> Option<Resp> {
    let mut w = w.lock().unwrap();
    let p = r.path.as_str();
    Some(match p {
        "/m/capability" => testhub::json(200, json!({"ok": true, "cap": "CAP"})),
        "/m/xfer/open" => {
            if let Some(a) = w.open_answer.take() {
                return Some(a);
            }
            if w.pending_once {
                w.pending_once = false;
                w.held_open = Some(r.clone());
                return Some(testhub::json(202, json!({"ok": false, "pending_approval": true, "approval_id": "apr_9", "action": "upload", "device": "pc1", "status": "pending"})));
            }
            testhub::json(200, open_answer(&mut w, r))
        }
        "/m/approval" => {
            let q = w.held_open.take()?;
            let result = open_answer(&mut w, &q);
            testhub::json(200, json!({"ok": true, "id": "apr_9", "status": "executed", "approver": "boss@x.io", "result_status": 200, "result": result}))
        }
        _ if p.starts_with("/m/xfer/") && p.contains("/part/") => {
            let i: u64 = p.rsplit('/').next().unwrap().parse().unwrap();
            if w.hang_part == Some(i) {
                w.hang_part = None;
                return Some(testhub::hang_up());
            }
            if let Some(n) = w.n429.get_mut(&i).filter(|n| **n > 0) {
                *n -= 1;
                return Some(testhub::json(429, json!({"ok": false, "retry": true})));
            }
            let (s, e) = (r.param("sha256").unwrap(), r.param("enc").unwrap());
            if w.forward == Forward::Instant {
                w.dev.as_mut().unwrap().accept(i, &s, &e, &r.body);
            } else {
                w.held.push((i, s, e, r.body.clone()));
            }
            testhub::json(200, json!({"ok": true}))
        }
        _ if p.starts_with("/m/xfer/") && p.ends_with("/status") => {
            if w.forward == Forward::Trickle && !w.held.is_empty() {
                let (i, s, e, b) = w.held.remove(0);
                w.dev.as_mut().unwrap().accept(i, &s, &e, &b);
            }
            let d = w.dev.as_ref().unwrap();
            let mut dev = d.status();
            if dev["done"] == true && w.verify_polls > 0 {
                w.verify_polls -= 1;
                dev["done"] = json!(false);
            }
            let d = w.dev.as_ref().unwrap();
            testhub::json(200, json!({"ok": true, "parts": d.parts, "held": w.held.iter().map(|h| h.0).collect::<Vec<_>>(), "acked_count": d.have.len(), "device": dev}))
        }
        "/xfer-start" => {
            let b = r.json();
            assert!(b.get("pull").is_none(), "no pull on the LAN route: {b}");
            let u = |k: &str| b[k].as_u64().unwrap();
            let have = start(&mut w, b["xfer"].as_str().unwrap(), u("size"), u("part_size"), u("parts"), b["sha256"].as_str().unwrap());
            testhub::json(200, json!({"ok": true, "xfer": b["xfer"], "dest": "/dl/a.bin", "have": have}))
        }
        "/xfer-part" => {
            let i = num(r, "i");
            if w.lan_fail_part == Some(i) {
                w.lan_fail_part = None;
                return Some(testhub::hang_up());
            }
            let d = w.dev.as_mut().unwrap();
            assert_eq!(r.param("xfer").as_deref(), Some(d.xfer.as_str()));
            d.accept(i, &r.param("sha256").unwrap(), &r.param("enc").unwrap(), &r.body);
            testhub::json(200, json!({"ok": true, "have_count": d.have.len()}))
        }
        "/xfer-status" => testhub::json(200, w.dev.as_ref().unwrap().status()),
        "/m/stage" => testhub::json(200, json!({"ok": true, "token": "stg1"})),
        "/m/push-file" => testhub::json(200, json!({"ok": true, "job": "j1"})),
        "/m/file-status" => testhub::json(200, json!({"ok": true, "done": true, "success": true, "bytes": 3, "path": "/dl/legacy.bin"})),
        _ => return None,
    })
}

fn fake(w: &W) -> FakeHub {
    let w = w.clone();
    hub(move |r| handle(&w, r))
}

fn srv(h: &FakeHub, lan: bool) -> Srv {
    let s = Srv::with(h.url.clone(), "TOK".into(), "me@x.io".into(), FAST);
    if lan {
        s.ctl.pin_direct(TARGET, &h.url, "DT");
    }
    s
}

fn job(path: &str, compress: Compress) -> Job {
    Job { target: TARGET.into(), name: "a.bin".into(), dir: String::new(), local_path: path.into(), compress }
}

async fn send(s: &Srv, data: &[u8], compress: Compress, t: Tuning) -> String {
    let path = tmp(data);
    let r = run(s, job(&path, compress), Arc::new(FileSource::open(&path).unwrap()), t).await.unwrap();
    out(&r)
}

/// part index → how many times it was PUT, on the LAN (`/xfer-part`) or the hub.
fn puts(h: &FakeHub, lan: bool) -> BTreeMap<u64, usize> {
    let mut m = BTreeMap::new();
    for r in h.requests() {
        let i = if lan && r.path == "/xfer-part" {
            num(&r, "i")
        } else if !lan && r.path.contains("/part/") {
            r.path.rsplit('/').next().unwrap().parse().unwrap()
        } else {
            continue;
        };
        *m.entry(i).or_default() += 1;
    }
    m
}

fn once_each(parts: u64) -> BTreeMap<u64, usize> {
    (0..parts).map(|i| (i, 1)).collect()
}

#[tokio::test]
async fn hub_route_sends_every_part_and_the_short_last_one() {
    let w = world();
    let h = fake(&w);
    let data = noise(3500, 7);
    let t = send(&srv(&h, false), &data, Compress::Auto, tune()).await;
    assert!(t.starts_with("pushed 3500 bytes to /dl/a.bin via hub in "), "{t}");
    assert!(!t.contains("zstd"), "{t}");
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
    let o = &h.hits("/m/xfer/open")[0];
    let p = |k: &str| o.param(k);
    assert_eq!((o.method.as_str(), p("target"), p("name"), p("dir")), ("POST", Some(TARGET.into()), Some("a.bin".into()), None));
    assert_eq!((p("size"), p("parts"), p("part_size"), p("sha256"), p("xfer")), (Some("3500".into()), Some("4".into()), Some("1000".into()), Some(sha(&data)), None));
    let parts: Vec<Req> = h.requests().into_iter().filter(|r| r.path.contains("/part/")).collect();
    assert_eq!(parts.len(), 4);
    let mut lens: Vec<(String, usize)> = parts.iter().map(|r| (r.path.clone(), r.body.len())).collect();
    lens.sort();
    let x = "/m/xfer/xf_0123456789abcdef0123456789abcdef/part";
    assert_eq!(lens, vec![(format!("{x}/0"), 1000), (format!("{x}/1"), 1000), (format!("{x}/2"), 1000), (format!("{x}/3"), 500)]);
    assert!(parts.iter().all(|r| r.method == "PUT" && r.param("enc").as_deref() == Some("identity") && r.param("mtok").as_deref() == Some("TOK")));
    assert!(h.hits("/xfer-start").is_empty(), "a relay device never tries the LAN");
}

#[tokio::test]
async fn an_empty_file_completes_with_no_parts() {
    let w = world();
    let h = fake(&w);
    let t = send(&srv(&h, false), b"", Compress::Auto, tune()).await;
    assert!(t.starts_with("pushed 0 bytes to /dl/a.bin via hub"), "{t}");
    assert_eq!(h.hits("/m/xfer/open")[0].param("parts").as_deref(), Some("0"));
    assert!(puts(&h, false).is_empty());
}

#[tokio::test]
async fn a_429_is_retried_without_reopening() {
    let w = world();
    w.lock().unwrap().n429.insert(1, 2);
    let h = fake(&w);
    let data = noise(3000, 3);
    let t = send(&srv(&h, false), &data, Compress::Off, tune()).await;
    assert!(t.starts_with("pushed 3000 bytes"), "{t}");
    assert_eq!(puts(&h, false), BTreeMap::from([(0, 1), (1, 3), (2, 1)]));
    assert_eq!(h.hits("/m/xfer/open").len(), 1);
}

#[tokio::test]
async fn a_network_error_reopens_with_the_id_and_resends_only_what_is_missing() {
    let w = world();
    w.lock().unwrap().hang_part = Some(2);
    let h = fake(&w);
    let data = noise(6000, 5);
    let mut tn = tune();
    tn.hub_parallel = 2;
    let t = send(&srv(&h, false), &data, Compress::Off, tn).await;
    assert!(t.starts_with("pushed 6000 bytes"), "{t}");
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
    let opens = h.hits("/m/xfer/open");
    assert_eq!(opens.len(), 2);
    assert_eq!((opens[0].param("xfer"), opens[1].param("xfer").as_deref()), (None, Some("xf_0123456789abcdef0123456789abcdef")));
    let mut want = once_each(6);
    want.insert(2, 2);
    assert_eq!(puts(&h, false), want);
}

#[tokio::test]
async fn an_older_hub_or_agent_gets_stage_and_pull() {
    for old in [Some(testhub::text(404, "not found")), Some(testhub::json(200, json!({"ok": false, "legacy": true, "error": "device agent too old for chunked transfer"})))] {
        let w = world();
        w.lock().unwrap().open_answer = old;
        let h = fake(&w);
        let t = send(&srv(&h, false), b"abc", Compress::Auto, tune()).await;
        assert_eq!(t, "pushed 3 bytes to /dl/legacy.bin");
        assert_eq!(h.hits("/m/stage")[0].body, b"abc");
        assert_eq!(h.hits("/m/push-file")[0].param("token").as_deref(), Some("stg1"));
        assert!(puts(&h, false).is_empty());
    }
}

#[tokio::test]
async fn a_lan_device_gets_its_parts_directly() {
    let w = world();
    let h = fake(&w);
    let data = noise(4200, 9);
    let t = send(&srv(&h, true), &data, Compress::Auto, tune()).await;
    assert!(t.starts_with("pushed 4200 bytes to /dl/a.bin via lan in "), "{t}");
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
    let st = &h.hits("/xfer-start")[0];
    let b = st.json();
    assert!(b["xfer"].as_str().unwrap().len() == 35 && b["xfer"].as_str().unwrap().starts_with("xf_"), "{b}");
    assert_eq!((b["size"].clone(), b["parts"].clone(), b["part_size"].clone(), b["sha256"].clone()), (json!(4200), json!(5), json!(1000), json!(sha(&data))));
    assert_eq!(puts(&h, true), once_each(5));
    assert!(h.hits("/xfer-part").iter().all(|r| r.header("x-it-ai-capability") == Some("CAP") && r.param("dtok").as_deref() == Some("DT")));
    assert!(h.hits("/m/xfer/open").is_empty(), "the hub never sees the bytes");
    assert!(h.hits("/m/xfer-part").is_empty() && h.hits("/m/xfer-start").is_empty(), "never relayed");
}

#[tokio::test]
async fn a_lan_failure_switches_to_the_hub_with_the_same_id() {
    let w = world();
    w.lock().unwrap().lan_fail_part = Some(2);
    let h = fake(&w);
    let data = noise(5000, 11);
    let mut tn = tune();
    tn.lan_parallel = 1;
    let t = send(&srv(&h, true), &data, Compress::Off, tn).await;
    assert!(t.starts_with("pushed 5000 bytes to /dl/a.bin via hub in "), "{t}");
    assert!(t.contains("LAN-direct failed"), "{t}");
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
    let id = h.hits("/xfer-start")[0].json()["xfer"].as_str().unwrap().to_string();
    let opens = h.hits("/m/xfer/open");
    assert_eq!(opens.len(), 1);
    assert_eq!(opens[0].param("xfer"), Some(id));
    assert_eq!(puts(&h, true), BTreeMap::from([(0, 1), (1, 1), (2, 1)]));
    assert_eq!(puts(&h, false), BTreeMap::from([(2, 1), (3, 1), (4, 1)]), "only what the device lacks");
}

#[tokio::test]
async fn auto_compression_keeps_zstd_only_where_it_pays() {
    let w = world();
    let h = fake(&w);
    let data = [vec![0u8; 1000], noise(1000, 13), vec![b'a'; 500]].concat();
    let t = send(&srv(&h, false), &data, Compress::Auto, tune()).await;
    assert!(t.contains(", zstd: "), "{t}");
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
    let enc: BTreeMap<String, String> = h.requests().into_iter().filter(|r| r.path.contains("/part/")).map(|r| (r.path.rsplit('/').next().unwrap().to_string(), r.param("enc").unwrap())).collect();
    assert_eq!(enc, BTreeMap::from([("0".into(), "zstd".into()), ("1".into(), "identity".into()), ("2".into(), "zstd".into())]));
}

#[tokio::test]
async fn an_incompressible_first_part_stops_compression_and_off_never_tries() {
    for (data, c) in [([noise(1000, 17), vec![0u8; 2000]].concat(), Compress::Auto), (vec![0u8; 3000], Compress::Off)] {
        let w = world();
        let h = fake(&w);
        let t = send(&srv(&h, false), &data, c, tune()).await;
        assert!(t.starts_with("pushed 3000 bytes") && !t.contains("zstd"), "{t}");
        assert!(h.requests().iter().filter(|r| r.path.contains("/part/")).all(|r| r.param("enc").as_deref() == Some("identity")));
    }
}

/// Counts every read, and the hub's PUTs so far at each part read.
struct Counting {
    inner: FileSource,
    puts: Arc<AtomicUsize>,
    reads: Mutex<Vec<(u64, usize, usize)>>,
    chunk_max: Arc<AtomicUsize>,
}

struct CountingReader(Box<dyn Read + Send>, Arc<AtomicUsize>);

impl Read for CountingReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.fetch_max(n, Ordering::SeqCst);
        Ok(n)
    }
}

impl Source for Counting {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn reader(&self) -> std::io::Result<Box<dyn Read + Send>> {
        Ok(Box::new(CountingReader(self.inner.reader()?, self.chunk_max.clone())))
    }
    fn read_at(&self, off: u64, len: usize) -> std::io::Result<Vec<u8>> {
        self.reads.lock().unwrap().push((off, len, self.puts.load(Ordering::SeqCst)));
        self.inner.read_at(off, len)
    }
}

#[tokio::test]
async fn parts_are_read_one_at_a_time_as_they_are_sent() {
    const P: u64 = 256 << 10;
    let w = world();
    let n = Arc::new(AtomicUsize::new(0));
    let (w2, n2) = (w.clone(), n.clone());
    let h = hub(move |r| {
        let a = handle(&w2, r);
        if r.path.contains("/part/") {
            n2.fetch_add(1, Ordering::SeqCst);
        }
        a
    });
    let data = noise((10 * P + 1234) as usize, 19);
    let path = tmp(&data);
    let src = Arc::new(Counting { inner: FileSource::open(&path).unwrap(), puts: n.clone(), reads: Mutex::new(Vec::new()), chunk_max: Arc::new(AtomicUsize::new(0)) });
    let mut tn = tune();
    tn.part_size = P;
    tn.hub_parallel = 2;
    let r = run(&srv(&h, false), job(&path, Compress::Auto), src.clone(), tn).await.unwrap();
    assert!(out(&r).starts_with(&format!("pushed {} bytes", data.len())), "{}", out(&r));
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
    let chunk = src.chunk_max.load(Ordering::SeqCst);
    assert!(chunk > 0 && chunk <= 1 << 20, "hash pass reads at most 1 MiB at a time, read {chunk}");
    let reads = src.reads.lock().unwrap().clone();
    assert!(reads.iter().all(|r| r.1 as u64 <= P), "no read larger than a part");
    // The first read is the compression probe; then one read per part, each made
    // only once the parts two places ahead of it were uploaded.
    assert_eq!(reads.len(), 12);
    for (off, _, puts_before) in &reads[1..] {
        let i = (off / P) as usize;
        assert!(*puts_before + 2 >= i, "part {i} was read after only {puts_before} uploads");
    }
}

#[tokio::test]
async fn no_progress_fails_after_the_limit() {
    let w = world();
    w.lock().unwrap().forward = Forward::Never;
    let h = fake(&w);
    let mut tn = tune();
    tn.no_progress = Duration::from_millis(300);
    let t0 = std::time::Instant::now();
    let t = send(&srv(&h, false), &noise(2000, 23), Compress::Off, tn).await;
    assert!(t.starts_with("[error] no progress for 300ms (the device has 0 of 2 parts, transfer xf_"), "{t}");
    assert!(t0.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn slow_but_steady_progress_has_no_overall_cap() {
    let w = world();
    w.lock().unwrap().forward = Forward::Trickle;
    let h = fake(&w);
    let mut tn = tune();
    tn.no_progress = Duration::from_millis(150);
    tn.poll = Duration::from_millis(50);
    let t0 = std::time::Instant::now();
    let t = send(&srv(&h, false), &noise(8000, 29), Compress::Off, tn).await;
    assert!(t.starts_with("pushed 8000 bytes"), "{t}");
    assert!(t0.elapsed() > Duration::from_millis(350), "took {:?}, longer than the no-progress limit", t0.elapsed());
}

#[tokio::test]
async fn an_open_that_needs_approval_waits_for_it() {
    let w = world();
    w.lock().unwrap().pending_once = true;
    let h = fake(&w);
    let data = noise(1500, 31);
    let t = send(&srv(&h, false), &data, Compress::Off, tune()).await;
    let (first, rest) = t.split_once('\n').unwrap();
    assert!(first.contains("apr_9") && first.contains("boss@x.io"), "{t}");
    assert!(rest.starts_with("pushed 1500 bytes to /dl/a.bin via hub"), "{t}");
    assert_eq!(h.hits("/m/xfer/open").len(), 1, "the approved call is the hub's replay, not a resend");
    assert_eq!(w.lock().unwrap().dev.as_ref().unwrap().file(), data);
}

#[tokio::test]
async fn dry_run_only_asks_the_hub() {
    let h = hub(|r| (r.path == "/m/push-file").then(|| testhub::json(200, json!({"ok": true, "dry_run": true, "action": "upload", "tier": "change"}))));
    let s = srv(&h, false);
    let a = PushArgs { device: "pc1".into(), local_path: "/nonexistent".into(), remote_dir: Some("C:\\t".into()), dry_run: true, compress: Compress::Auto };
    let t = out(&s.push_file(Parameters(a)).await.unwrap());
    assert!(t.contains("change"), "{t}");
    let r = &h.hits("/m/push-file")[0];
    assert_eq!((r.param("dry_run").as_deref(), r.param("name").as_deref(), r.param("dir").as_deref()), (Some("1"), Some("nonexistent"), Some("C:\\t")));
    assert!(h.hits("/m/xfer/open").is_empty());
}

#[tokio::test]
async fn the_device_hashing_the_whole_file_is_not_a_stall() {
    let w = world();
    w.lock().unwrap().verify_polls = 8;
    let h = fake(&w);
    let mut tn = tune();
    tn.no_progress = Duration::from_millis(150);
    tn.poll = Duration::from_millis(50);
    tn.verify_rate = 4000;
    let t = send(&srv(&h, false), &noise(4000, 37), Compress::Off, tn).await;
    assert!(t.starts_with("pushed 4000 bytes"), "{t}");
}
