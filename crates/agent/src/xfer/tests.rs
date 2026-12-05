use super::*;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

fn sha(b: &[u8]) -> String {
    hex(Sha256::digest(b))
}

fn new_id() -> String {
    static N: AtomicU64 = AtomicU64::new(1);
    format!("xf_{:016x}{:016x}", std::process::id(), N.fetch_add(1, Ordering::SeqCst))
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("it-ai-xfer-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// `n` bytes that differ per part, so a part written at the wrong offset shows.
fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 13) as u8).collect()
}

fn req(id: &str, d: &[u8], part_size: u64) -> Start {
    Start {
        xfer: id.into(),
        name: "f.bin".into(),
        dir: String::new(),
        size: d.len() as u64,
        part_size,
        parts: (d.len() as u64).div_ceil(part_size),
        sha256: sha(d),
        pull: None,
    }
}

fn part(d: &[u8], ps: usize, i: usize) -> &[u8] {
    &d[i * ps..d.len().min((i + 1) * ps)]
}

fn put(id: &str, d: &[u8], ps: usize, i: usize) -> (Value, u16) {
    let p = part(d, ps, i);
    put_part(id, Some(i as u64), &sha(p), "identity", Some(p.len()), p)
}

fn wait_done(id: &str) -> Value {
    let t0 = Instant::now();
    loop {
        let s = status(id);
        if s["done"] == true {
            return s;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "transfer never finished: {s}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn start_fresh_creates_a_full_size_part_file_and_state() {
    let dir = tmpdir("fresh");
    let dest = dir.join("f.bin");
    let d = data(1000);
    let id = new_id();
    let (v, code) = start(req(&id, &d, 300), dest.clone());
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["ok"], true);
    assert_eq!(v["have"], json!([]));
    assert_eq!(v["dest"], dest.to_string_lossy().as_ref());
    assert_eq!(std::fs::metadata(part_path(&dest)).unwrap().len(), 1000);
    let st: Value = serde_json::from_str(&std::fs::read_to_string(state_path(&dest)).unwrap()).unwrap();
    assert_eq!(st["xfer"], id.as_str());
    assert_eq!(st["parts"], 4);
}

#[test]
fn resume_after_restart_keeps_the_parts_on_disk() {
    let dir = tmpdir("resume");
    let dest = dir.join("f.bin");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dest.clone());
    assert_eq!(put(&id, &d, 300, 1).0["have_count"], 1);
    assert_eq!(put(&id, &d, 300, 3).0["have_count"], 2);
    // An agent restart: the in-memory transfer is gone, the files are not.
    registry().lock().unwrap().remove(&id);
    let (v, _) = start(req(&id, &d, 300), dest.clone());
    assert_eq!(v["have"], json!([1, 3]), "{v}");
    // A different sha256 under the same id is a different file: start over.
    registry().lock().unwrap().remove(&id);
    let mut other = req(&id, &d, 300);
    other.sha256 = sha(b"something else");
    assert_eq!(start(other, dest).0["have"], json!([]));
}

#[test]
fn a_second_start_of_a_live_transfer_keeps_its_parts() {
    let dir = tmpdir("restart-live");
    let dest = dir.join("f.bin");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dest.clone());
    put(&id, &d, 300, 2);
    assert_eq!(start(req(&id, &d, 300), dest).0["have"], json!([2]));
}

#[test]
fn parts_out_of_order_complete_and_rename() {
    let dir = tmpdir("order");
    let dest = dir.join("f.bin");
    std::fs::write(&dest, b"old contents").unwrap();
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dest.clone());
    for i in [3, 0, 2, 1] {
        assert_eq!(put(&id, &d, 300, i).1, 200);
    }
    let s = wait_done(&id);
    assert_eq!(s["success"], true, "{s}");
    assert_eq!(s["bytes"], 1000);
    assert_eq!(std::fs::read(&dest).unwrap(), d, "an existing file is replaced, as /fetch-file does");
    assert!(!part_path(&dest).exists());
    assert!(!state_path(&dest).exists());
}

#[test]
fn a_duplicate_part_is_acknowledged_not_rewritten() {
    let dir = tmpdir("dup");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dir.join("f.bin"));
    assert_eq!(put(&id, &d, 300, 0).0, json!({"ok": true, "have_count": 1}));
    assert_eq!(put(&id, &d, 300, 0).0, json!({"ok": true, "dup": true}));
    assert_eq!(status(&id)["have_count"], 1);
}

#[test]
fn a_part_with_the_wrong_sha256_is_rejected_and_not_written() {
    let dir = tmpdir("badsha");
    let dest = dir.join("f.bin");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dest.clone());
    let p = part(&d, 300, 1);
    let (v, code) = put_part(&id, Some(1), &sha(b"not this"), "identity", Some(p.len()), p);
    assert_eq!(code, 400, "{v}");
    assert_eq!(v["error"], "part sha256 mismatch");
    assert_eq!(status(&id)["have_count"], 0);
    let on_disk = std::fs::read(part_path(&dest)).unwrap();
    assert!(on_disk[300..600].iter().all(|b| *b == 0), "a rejected part must not reach the file");
}

#[test]
fn a_part_of_the_wrong_decoded_length_is_rejected() {
    let dir = tmpdir("badlen");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dir.join("f.bin"));
    let short = &d[..299];
    let (v, code) = put_part(&id, Some(0), &sha(short), "identity", Some(299), short);
    assert_eq!(code, 400);
    assert_eq!(v["error"], "part decodes to 299 bytes, expected 300");
    // The last part is shorter than part_size; a full-size one is too long.
    let long = &d[..300];
    let (v, code) = put_part(&id, Some(3), &sha(long), "identity", Some(300), long);
    assert_eq!(code, 400);
    assert_eq!(v["error"], "part decodes to more than 100 bytes", "{v}");
    assert_eq!(status(&id)["have_count"], 0);
}

#[test]
fn a_zstd_part_is_decoded_before_it_is_checked_and_written() {
    let dir = tmpdir("zstd");
    let dest = dir.join("f.bin");
    let d: Vec<u8> = b"compress me ".iter().cycle().take(5000).copied().collect();
    let id = new_id();
    start(req(&id, &d, 4096), dest.clone());
    for i in 0..2 {
        let p = part(&d, 4096, i);
        let z = ruzstd::encoding::compress_to_vec(p, ruzstd::encoding::CompressionLevel::Fastest);
        assert!(z.len() < p.len());
        let (v, code) = put_part(&id, Some(i as u64), &sha(p), "zstd", Some(z.len()), &z[..]);
        assert_eq!(code, 200, "{v}");
    }
    assert_eq!(wait_done(&id)["success"], true);
    assert_eq!(std::fs::read(&dest).unwrap(), d);
}

#[test]
fn a_zstd_part_that_expands_past_its_length_is_rejected() {
    let dir = tmpdir("zbomb");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dir.join("f.bin"));
    let big = vec![0u8; 1 << 20];
    let z = ruzstd::encoding::compress_to_vec(&big[..], ruzstd::encoding::CompressionLevel::Fastest);
    let (v, code) = put_part(&id, Some(0), &sha(&big[..300]), "zstd", Some(z.len()), &z[..]);
    assert_eq!(code, 400);
    assert_eq!(v["error"], "part decodes to more than 300 bytes");
}

#[test]
fn a_body_over_the_limit_is_refused_before_reading() {
    let dir = tmpdir("limit");
    let d = data(1000);
    let id = new_id();
    start(req(&id, &d, 300), dir.join("f.bin"));
    let (_, code) = put_part(&id, Some(0), &sha(&d[..300]), "identity", Some(300 + (1 << 20) + 1), &d[..300]);
    assert_eq!(code, 413);
}

#[test]
fn a_whole_file_sha256_mismatch_deletes_both_files() {
    let dir = tmpdir("mismatch");
    let dest = dir.join("f.bin");
    let d = data(1000);
    let id = new_id();
    let mut r = req(&id, &d, 300);
    r.sha256 = sha(b"a different file");
    start(r, dest.clone());
    for i in 0..4 {
        put(&id, &d, 300, i);
    }
    let s = wait_done(&id);
    assert_eq!(s["success"], false);
    assert_eq!(s["error"], "sha256 mismatch");
    assert!(!dest.exists() && !part_path(&dest).exists() && !state_path(&dest).exists());
}

#[test]
fn an_empty_file_completes_at_start() {
    let dir = tmpdir("empty");
    let dest = dir.join("f.bin");
    let id = new_id();
    let (v, code) = start(req(&id, b"", 300), dest.clone());
    assert_eq!(code, 200, "{v}");
    let s = status(&id);
    assert_eq!((s["done"].clone(), s["success"].clone()), (json!(true), json!(true)));
    assert_eq!(std::fs::read(&dest).unwrap(), b"");
}

#[test]
fn status_lists_the_first_64_missing_parts() {
    let dir = tmpdir("missing");
    let d = data(100);
    let id = new_id();
    start(req(&id, &d, 1), dir.join("f.bin"));
    for i in [0, 2, 5] {
        put(&id, &d, 1, i);
    }
    let s = status(&id);
    let missing: Vec<u64> = serde_json::from_value(s["missing"].clone()).unwrap();
    assert_eq!(missing.len(), 64);
    assert_eq!(&missing[..4], &[1, 3, 4, 6]);
    assert_eq!(s["bytes"], 3);
    assert_eq!(s["have_count"], 3);
    assert_eq!(status("xf_00000000000000000000000000000000"), json!({"ok": false, "error": "unknown transfer"}));
    assert_eq!(put_part("xf_00000000000000000000000000000000", Some(0), &sha(b"x"), "", None, &b"x"[..]).1, 404);
}

#[test]
fn concurrent_puts_on_one_transfer_do_not_corrupt_it() {
    let dir = tmpdir("concurrent");
    let dest = dir.join("f.bin");
    let ps = 4096;
    let d = data(ps * 32 + 17);
    let id = new_id();
    start(req(&id, &d, ps as u64), dest.clone());
    let d = Arc::new(d);
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let (d, id) = (d.clone(), id.clone());
            // Every thread sends every part, from a different starting point.
            std::thread::spawn(move || {
                for k in 0..33 {
                    let (_, code) = put(&id, &d, ps, (k + t * 4) % 33);
                    assert_eq!(code, 200);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    let s = wait_done(&id);
    assert_eq!(s["success"], true, "{s}");
    assert_eq!(s["have_count"], 33);
    assert_eq!(std::fs::read(&dest).unwrap(), *d);
}

#[test]
fn a_name_is_reduced_to_its_basename_and_a_dir_outside_the_sandbox_is_refused() {
    let root = tmpdir("sandbox");
    std::fs::create_dir_all(root.join("share/in")).unwrap();
    let cfg = crate::http::Config {
        password: String::new(),
        port: 0,
        quality: 60,
        max_width: 1600,
        exec_enabled: false,
        tls: false,
        share: root.join("share").to_string_lossy().to_string(),
        grabber: crate::capture::Grabber { index: 0 },
        cert: None,
        cert_mldsa: None,
        direct_token: String::new(),
    };
    let push_dest = crate::http::push_dest;
    let share = std::fs::canonicalize(root.join("share")).unwrap();
    let got = push_dest(&cfg, "in".into(), "../x").unwrap();
    assert_eq!(std::fs::canonicalize(got.parent().unwrap()).unwrap(), share.join("in"));
    assert_eq!(got.file_name().unwrap(), "x");
    assert_eq!(push_dest(&cfg, "in".into(), ".."), Err("bad filename".into()));
    assert_eq!(push_dest(&cfg, "../".into(), "x"), Err("bad destination".into()));
    assert_eq!(push_dest(&cfg, root.to_string_lossy().to_string(), "x"), Err("bad destination".into()));
    assert_eq!(push_dest(&cfg, "/etc".into(), "x"), Err("bad destination".into()));
}

#[test]
fn bad_start_requests_are_refused() {
    let ok = json!({"xfer": new_id(), "name": "a", "dir": "", "size": 10, "part_size": 4, "parts": 3, "sha256": sha(b"")});
    assert!(parse_start(&ok.to_string()).is_ok());
    let with = |k: &str, v: Value| {
        let mut o = ok.clone();
        o[k] = v;
        parse_start(&o.to_string()).unwrap_err()
    };
    assert!(with("parts", json!(2)).contains("ceil"));
    assert!(with("part_size", json!(MAX_PART + 1)).contains("part_size"));
    assert!(with("xfer", json!("xf_ABC")).contains("xfer"));
    assert!(with("sha256", json!("12")).contains("sha256"));
    assert!(with("pull", json!({"base": "ftp://h", "key": "ab"})).contains("base"));
    let p = parse_start(&{
        let mut o = ok.clone();
        o["pull"] = json!({"base": "https://hub/files/xfer/x/", "key": "ab12", "parallel": 99});
        o
    }
    .to_string())
    .unwrap()
    .pull
    .unwrap();
    assert_eq!((p.base.as_str(), p.parallel), ("https://hub/files/xfer/x", MAX_PARALLEL));
}

// ── The puller, against a scripted stand-in for the hub ──────────────────────

#[derive(Default)]
struct Hub {
    gets: HashMap<u64, usize>,
    acks: Vec<u64>,
}

/// A loopback hub serving `/files/xfer/<id>/<i>?k=KEY` and its ack. `answer(i, n)`
/// picks the status for the n-th (0-based) GET of part `i`: 200 serves the part.
fn hub(d: Arc<Vec<u8>>, ps: usize, answer: fn(u64, usize) -> u16) -> (String, Arc<Mutex<Hub>>) {
    let s = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}/files/xfer/x", s.server_addr().to_ip().unwrap());
    let state = Arc::new(Mutex::new(Hub::default()));
    let st = state.clone();
    std::thread::spawn(move || {
        for rq in s.incoming_requests() {
            let url = rq.url().to_string();
            assert!(url.ends_with("?k=KEY"), "{url}");
            let path = url.split('?').next().unwrap().trim_start_matches("/files/xfer/x/");
            let i: u64 = path.split('/').next().unwrap().parse().unwrap();
            if path.ends_with("/ack") {
                st.lock().unwrap().acks.push(i);
                let _ = rq.respond(tiny_http::Response::empty(200));
                continue;
            }
            let n = {
                let mut g = st.lock().unwrap();
                let c = g.gets.entry(i).or_default();
                *c += 1;
                *c - 1
            };
            let code = answer(i, n);
            if code == 200 {
                let p = part(&d, ps, i as usize).to_vec();
                let h = |k: &str, v: &str| tiny_http::Header::from_bytes(k, v).unwrap();
                let _ = rq.respond(
                    tiny_http::Response::from_data(p.clone())
                        .with_header(h("X-Part-Sha256", &sha(&p)))
                        .with_header(h("X-Part-Encoding", "identity")),
                );
            } else {
                let _ = rq.respond(tiny_http::Response::empty(code));
            }
        }
    });
    (base, state)
}

fn pulled(id: &str, d: &[u8], ps: u64, base: String) -> Start {
    let mut r = req(id, d, ps);
    r.pull = Some(Pull { base, key: "KEY".into(), parallel: 2 });
    r
}

#[test]
fn the_puller_retries_204_then_writes_and_acks_every_part() {
    let dir = tmpdir("pull");
    let dest = dir.join("f.bin");
    let d = Arc::new(data(1000));
    let (base, hubst) = hub(d.clone(), 300, |_, n| if n == 0 { 204 } else { 200 });
    let id = new_id();
    start(pulled(&id, &d, 300, base), dest.clone());
    let s = wait_done(&id);
    assert_eq!(s["success"], true, "{s}");
    assert_eq!(std::fs::read(&dest).unwrap(), *d);
    let g = hubst.lock().unwrap();
    for i in 0..4 {
        assert_eq!(g.gets[&i], 2, "part {i}: one 204, then the part");
    }
    let mut acks = g.acks.clone();
    acks.sort();
    assert_eq!(acks, vec![0, 1, 2, 3]);
}

#[test]
fn the_puller_stops_on_410() {
    let dir = tmpdir("pull410");
    let d = Arc::new(data(1000));
    let (base, hubst) = hub(d.clone(), 300, |_, _| 410);
    let id = new_id();
    start(pulled(&id, &d, 300, base), dir.join("f.bin"));
    let s = wait_done(&id);
    assert_eq!(s["success"], false);
    assert_eq!(s["error"], "transfer cancelled or expired on the hub (HTTP 410)");
    std::thread::sleep(Duration::from_millis(300));
    let total: usize = hubst.lock().unwrap().gets.values().sum();
    assert!(total <= 2, "each of the 2 pullers asks once, then stops; got {total}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(hubst.lock().unwrap().gets.values().sum::<usize>(), total, "no puller kept asking");
}

#[test]
fn the_puller_gives_up_without_progress() {
    let dir = tmpdir("pullstall");
    let d = Arc::new(data(1000));
    let (base, _) = hub(d.clone(), 300, |_, _| 204);
    let id = new_id();
    start_with(pulled(&id, &d, 300, base), dir.join("f.bin"), Duration::from_millis(300));
    let s = wait_done(&id);
    assert_eq!(s["success"], false);
    assert_eq!(s["error"], "no part arrived for 0 s");
}

#[test]
fn a_part_pushed_over_the_lan_is_not_pulled_again() {
    let dir = tmpdir("mixed");
    let dest = dir.join("f.bin");
    let d = Arc::new(data(1000));
    let id = new_id();
    start(req(&id, &d, 300), dest.clone());
    put(&id, &d, 300, 0);
    put(&id, &d, 300, 2);
    let (base, hubst) = hub(d.clone(), 300, |_, _| 200);
    let (v, _) = start(pulled(&id, &d, 300, base), dest.clone());
    assert_eq!(v["have"], json!([0, 2]));
    assert_eq!(wait_done(&id)["success"], true);
    let g = hubst.lock().unwrap();
    let mut asked: Vec<u64> = g.gets.keys().copied().collect();
    asked.sort();
    assert_eq!(asked, vec![1, 3]);
}

#[test]
fn too_many_parts_are_refused_before_anything_is_allocated() {
    let body = json!({"xfer": new_id(), "name": "a", "dir": "", "size": MAX_PARTS + 1, "part_size": 1, "parts": MAX_PARTS + 1, "sha256": sha(b"")});
    let e = parse_start(&body.to_string()).err().expect("refused");
    assert!(e.contains("parts"), "{e}");
    let ok = json!({"xfer": new_id(), "name": "a", "dir": "", "size": MAX_PARTS, "part_size": 1, "parts": MAX_PARTS, "sha256": sha(b"")});
    assert!(parse_start(&ok.to_string()).is_ok());
}

#[cfg(unix)]
#[test]
fn a_link_planted_as_the_part_file_is_replaced_not_written_through() {
    let dir = tmpdir("link-part");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let dest = dir.join("f.bin");
    std::os::unix::fs::symlink(&victim, part_path(&dest)).unwrap();
    let d = data(1000);
    let id = new_id();
    let (v, code) = start(req(&id, &d, 300), dest.clone());
    assert_eq!(code, 200, "{v}");
    for i in 0..4 {
        assert_eq!(put(&id, &d, 300, i).1, 200);
    }
    assert_eq!(wait_done(&id)["success"], true);
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious", "the link target was not touched");
    assert_eq!(std::fs::read(&dest).unwrap(), d);
}

#[cfg(unix)]
#[test]
fn a_link_planted_as_the_state_temp_file_is_not_written_through() {
    let dir = tmpdir("link-state");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let dest = dir.join("f.bin");
    std::os::unix::fs::symlink(&victim, suffixed(&dest, ".itai-xfer.tmp")).unwrap();
    let d = data(600);
    let id = new_id();
    let (v, code) = start(req(&id, &d, 300), dest.clone());
    assert_eq!(code, 200, "{v}");
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
}

#[cfg(unix)]
#[test]
fn a_part_file_swapped_for_a_link_mid_transfer_is_never_written_through() {
    let dir = tmpdir("link-swap");
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, b"precious").unwrap();
    let dest = dir.join("f.bin");
    let d = data(600);
    let id = new_id();
    assert_eq!(start(req(&id, &d, 300), dest.clone()).1, 200);
    std::fs::remove_file(part_path(&dest)).unwrap();
    std::os::unix::fs::symlink(&victim, part_path(&dest)).unwrap();
    let (v, code) = put(&id, &d, 300, 0);
    assert_ne!(code, 200, "{v}");
    assert_eq!(std::fs::read(&victim).unwrap(), b"precious");
}
