use super::*;
use std::sync::Arc;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("it-ai-hubmove-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn dev(hub: &str, s: &str) -> CredFile {
    CredFile { hub: hub.into(), enroll: None, device: Some(s.into()) }
}

const A: &str = "https://a.example";
const B: &str = "https://b.example";

#[test]
fn a_start_uses_the_new_hub_and_its_credential_and_a_hand_install_wins() {
    let d = dir("start");
    let (p, c) = (d.join("hub-move.json"), d.join("relay.cred"));
    assert_eq!(start_at(&p, &c, A, false), None);
    commit(&p, &c, "https://a.example/", dev(B, "hdev_b"), dev(A, "hdev_a")).unwrap();
    // The old process's last hello wrote its own credential back.
    relaycred::save(&c, &dev(A, "hdev_a")).unwrap();
    assert_eq!(start_at(&p, &c, A, false), Some((B.into(), true)));
    assert_eq!(relaycred::load(&c), Some(dev(B, "hdev_b")));
    // An entry for some third hub is not redirected.
    assert_eq!(start_at(&p, &c, "https://c.example", false), None);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(start_at(&p, &c, A, true), None);
    assert!(!p.exists());
}

#[test]
fn a_trial_that_keeps_restarting_goes_back_with_the_old_credential() {
    let d = dir("loop");
    let (p, c) = (d.join("hub-move.json"), d.join("relay.cred"));
    commit(&p, &c, A, dev(B, "hdev_b"), dev(A, "hdev_a")).unwrap();
    for _ in 0..MAX_STARTS {
        assert_eq!(start_at(&p, &c, A, false), Some((B.into(), true)));
    }
    assert_eq!(start_at(&p, &c, A, false), Some((A.into(), false)));
    assert_eq!(relaycred::load(&c), Some(dev(A, "hdev_a")));
    let m = load(&p).unwrap();
    assert!(!m.trial && m.back.is_none());
    assert_eq!(m.failed.unwrap().to, B);
}

#[test]
fn a_second_move_goes_back_to_the_hub_it_left_not_to_the_first_one() {
    let d = dir("second");
    let (p, c) = (d.join("hub-move.json"), d.join("relay.cred"));
    commit(&p, &c, A, dev("https://c.example", "hdev_c"), dev(B, "hdev_b")).unwrap();
    let r = reverted(&load(&p).unwrap(), "x").unwrap();
    assert_eq!((r.argv.as_str(), r.to.as_str()), (A, B));
    save(&p, &r).unwrap();
    assert_eq!(start_at(&p, &c, A, false), Some((B.into(), false)));
    assert_eq!(relaycred::load(&c), Some(dev(B, "hdev_b")));
}

#[test]
fn the_address_must_be_another_hub_over_https() {
    assert_eq!(check_hub(" https://b.example/ ", A).unwrap(), B);
    assert_eq!(check_hub("https://b.example/hub/", A).unwrap(), "https://b.example/hub");
    assert_eq!(check_hub("http://10.0.0.2:8770", "http://10.0.0.1:8770").unwrap(), "http://10.0.0.2:8770");
    for bad in ["b.example", "http://b.example", "ftp://b.example", "https://a.example/", "https://u:p@b.example", "https://b.example/?tok=1", ""] {
        assert!(check_hub(bad, A).is_err(), "{bad}");
    }
    assert!(served_ok("3.44.0") && served_ok("4.0.0") && !served_ok("3.43.9") && !served_ok("0.1.0"));
}

type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A hub: `key` is its capability key, `agent` the release it serves. It takes `htok_good`.
fn hub(key: &'static str, agent: &'static str) -> (String, Seen) {
    let s = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", s.server_addr().to_ip().unwrap().port());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut rq in s.incoming_requests() {
            let mut b = String::new();
            let _ = std::io::Read::read_to_string(rq.as_reader(), &mut b);
            let u = rq.url().to_string();
            let path = u.split('?').next().unwrap_or("").to_string();
            log.lock().unwrap().push((path.clone(), b));
            let r = |s: &str, c: u16| tiny_http::Response::from_string(s).with_status_code(c);
            let ok = u.contains("tok=htok_good") || u.contains("tok=hdev_new");
            let _ = rq.respond(match path.as_str() {
                "/bin/versions.json" if agent.is_empty() => r("<html>", 200),
                "/bin/versions.json" => r(&format!("{{\"agent\":\"{agent}\"}}"), 200),
                p if !p.starts_with("/relay/") || p == "/relay/pq" => r("", 404),
                _ if !ok => r("unauthorized", 401),
                "/relay/cap-key" => r(key, 200),
                "/relay/hello" => r("{\"device_secret\":\"hdev_new\"}", 200),
                _ => r("{}", 200),
            });
        }
    });
    (url, seen)
}

const KEY_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const KEY_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn live(tag: &str) -> Live {
    let r = Resolved { token: "hdev_old".into(), is_device: true, supplied_enroll: None };
    Live {
        cred: Arc::new(RelayCred::new(A, "hc-1", dir(tag).join("relay.cred"), r)),
        name: "box".into(),
        sysinfo: json!({"hostname": "box", "direct": {"token": "old-direct"}, "owner": "o"}),
        cap_key: Some(KEY_A.into()),
    }
}

#[test]
fn enrolling_checks_the_hub_first_and_sends_it_nothing_of_the_old_one() {
    let l = live("enroll");
    let (u, seen) = hub(KEY_B, "3.44.0");
    assert_eq!(enroll(&l, &u, "htok_good").unwrap(), dev(&u, "hdev_new"));
    let hello = seen.lock().unwrap().iter().find(|(p, _)| p == "/relay/hello").unwrap().1.clone();
    assert!(hello.contains("\"relay_id\":\"hc-1\"") && !hello.contains("old-direct") && !hello.contains("hdev_old"), "{hello}");

    let hellos = |s: &Seen| s.lock().unwrap().iter().filter(|(p, _)| p == "/relay/hello").count();
    let e = enroll(&l, &u, "htok_bad").unwrap_err();
    assert!(e.contains("refused the enrollment token") && !e.contains("htok_bad"), "{e}");
    assert_eq!(hellos(&seen), 1);
    // The same hub under another name: refused before the hello that would replace its credential.
    let (same, seen) = hub(KEY_A, "3.44.0");
    assert!(enroll(&l, &same, "htok_good").unwrap_err().contains("already on"));
    assert_eq!(hellos(&seen), 0);
    let (old, seen) = hub(KEY_B, "3.43.0");
    assert!(enroll(&l, &old, "htok_good").unwrap_err().contains("serves agent 3.43.0"));
    assert_eq!(hellos(&seen), 0);
    let (web, _) = hub(KEY_B, "");
    assert!(enroll(&l, &web, "htok_good").unwrap_err().contains("does not answer like an IT-AI hub"));
    let e = enroll(&l, "http://127.0.0.1:9", "htok_good").unwrap_err();
    assert!(e.contains("cannot reach") && !e.contains("htok_"), "{e}");
}
