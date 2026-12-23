use super::*;
use std::net::TcpListener;

fn tunnel() -> Arc<Tunnel> {
    let mut t = Tunnel::new(Duration::from_secs(60));
    Arc::get_mut(&mut t).unwrap().allow_loopback = true;
    t
}

fn f(kind: u8, id: u32, d: &[u8]) -> Vec<u8> {
    let mut v = vec![kind];
    v.extend(id.to_be_bytes());
    v.extend((d.len() as u32).to_be_bytes());
    v.extend(d);
    v
}

/// Everything until `done`, asking for each chunk twice (as after a lost answer).
fn drain(t: &Tunnel, at: &mut (u64, Vec<u8>), done: impl Fn(&[(u8, u32, Vec<u8>)]) -> bool) -> Vec<(u8, u32, Vec<u8>)> {
    let (seq, raw) = at;
    let mut out = Vec::new();
    let t0 = Instant::now();
    while !done(&out) {
        assert!(t0.elapsed() < Duration::from_secs(20), "stuck after {} frames", out.len());
        let Some(c) = t.down(*seq, *seq, Duration::from_millis(500)).unwrap() else { continue };
        assert_eq!(t.down(*seq, *seq, Duration::ZERO).unwrap().unwrap(), c);
        *seq += 1;
        raw.extend(c);
        while raw.len() >= 9 {
            let n = u32::from_be_bytes(raw[5..9].try_into().unwrap()) as usize;
            if raw.len() < 9 + n {
                break;
            }
            let rest = raw.split_off(9 + n);
            let fr = std::mem::replace(raw, rest);
            out.push((fr[0], u32::from_be_bytes(fr[1..5].try_into().unwrap()), fr[9..].to_vec()));
        }
    }
    out
}

#[test]
fn a_connection_echoes_whatever_order_the_chunks_arrive_in() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut b = Vec::new();
        s.read_to_end(&mut b).unwrap();
        s.write_all(&b).unwrap();
    });
    let t = tunnel();
    // Split inside a frame, delivered last part first, one part twice.
    let all = [f(OPEN, 7, dest.as_bytes()), f(DATA, 7, b"hello "), f(DATA, 7, b"world"), f(EOF, 7, b"")].concat();
    let (a, b) = all.split_at(all.len() - 20);
    t.up(1, b.to_vec()).unwrap();
    t.up(0, a.to_vec()).unwrap();
    t.up(0, a.to_vec()).unwrap();
    assert!(t.up(99, vec![]).is_err());
    let mut seq = (0, Vec::new());
    let got = drain(&t, &mut seq, |o| o.iter().any(|x| x.0 == EOF));
    assert_eq!(got[0], (OPEN, 7, vec![]));
    let data: Vec<u8> = got.iter().filter(|x| x.0 == DATA).flat_map(|x| x.2.clone()).collect();
    assert_eq!(data, b"hello world");
    std::thread::sleep(Duration::from_millis(100));
    assert!(t.streams.lock().unwrap().is_empty(), "both halves ended");
    assert!(t.down(0, 1, Duration::ZERO).is_err(), "an acknowledged chunk is gone");
}

#[test]
fn a_download_stops_at_the_window_until_the_controller_takes_it() {
    const SIZE: usize = 3 << 20;
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.write_all(&vec![9u8; SIZE]);
    });
    let t = tunnel();
    t.up(0, f(OPEN, 1, dest.as_bytes())).unwrap();
    std::thread::sleep(Duration::from_millis(600));
    let q = t.out.lock().unwrap().queued();
    assert!((WINDOW_BYTES..WINDOW_BYTES + 64 * 1024).contains(&q), "{q}");
    let (mut seq, mut up, mut n) = ((0, Vec::new()), 1, 0);
    loop {
        let got = drain(&t, &mut seq, |o| !o.is_empty());
        let k: usize = got.iter().filter(|x| x.0 == DATA).map(|x| x.2.len()).sum();
        n += k;
        if got.iter().any(|x| x.0 == EOF) {
            break;
        }
        t.up(up, f(WINDOW, 1, &(k as u32).to_be_bytes())).unwrap();
        up += 1;
    }
    assert_eq!(n, SIZE);
}

#[test]
fn a_refused_or_forbidden_address_says_which() {
    let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    assert_eq!(dial(&free, true).unwrap_err(), REFUSED);
    assert_eq!(dial(&free, false).unwrap_err(), NOT_ALLOWED);
    assert_eq!(dial("localhost:22", false).unwrap_err(), NOT_ALLOWED);
    for bad in ["127.9.9.9", "169.254.169.254", "0.0.0.0", "0.1.2.3", "224.0.0.1", "::1", "::", "fe80::1", "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1"] {
        assert!(!allowed(bad.parse().unwrap()), "{bad}");
    }
    for good in ["192.168.1.1", "10.0.0.5", "8.8.8.8", "2606:4700::1111", "fd00::1", "64:ff9b::808:808"] {
        assert!(allowed(good.parse().unwrap()), "{good}");
    }
    let t = Tunnel::new(Duration::from_secs(60));
    t.up(0, f(OPEN, 3, b"127.0.0.1:1")).unwrap();
    assert_eq!(drain(&t, &mut (0, Vec::new()), |o| !o.is_empty()), [(RESET, 3, vec![NOT_ALLOWED])]);
}

#[test]
fn only_the_secret_reaches_a_tunnel_and_a_closed_one_is_gone() {
    let secret = "s3cret";
    let key = it_ai_crypto::sha256_hex(secret.as_bytes());
    assert_eq!(open("abc", 5).unwrap_err().0, 400);
    assert_eq!(call("/socks/up", secret, 0, 0, "", Vec::new).0, 410);
    open(&key, 5).unwrap();
    open(&key, 5).unwrap();
    assert_eq!(call("/socks/up", &key, 0, 0, "", Vec::new).0, 410, "the hash the hub saw is not the secret");
    assert_eq!(call("/socks/up", secret, 0, 0, "", Vec::new).0, 204);
    let t = find(secret).unwrap();
    *t.last.lock().unwrap() = Instant::now().checked_sub(IDLE).unwrap();
    assert_eq!(call("/socks/up", secret, 1, 0, "", Vec::new).0, 410, "idle");
    open(&key, 5).unwrap();
    assert_eq!(call("/socks/close", secret, 0, 0, "", Vec::new).0, 204);
    assert_eq!(call("/socks/down", secret, 0, 0, "", Vec::new).0, 410);
}

#[test]
fn a_direct_link_carries_the_tunnel_but_only_the_hub_keeps_it_alive() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all(b"direct").unwrap();
    });
    let t = tunnel();
    let link = || {
        let o = it_ai_p2p::offer(None).unwrap();
        let a = t.link(&o.sdp, "").unwrap();
        let l = o.accept(&a).unwrap();
        while !l.is_up() {
            assert!(!l.is_over());
            std::thread::sleep(Duration::from_millis(10));
        }
        l
    };
    let ask = |l: &it_ai_p2p::Link, op, seq, body: Vec<u8>| {
        let (tx, rx) = mpsc::channel();
        l.call(it_ai_p2p::Request { op, seq, ack: seq, body }, Box::new(move |a| tx.send(a).unwrap()));
        rx.recv_timeout(Duration::from_secs(25)).unwrap()
    };
    let old = Instant::now().checked_sub(IDLE / 2).unwrap();
    *t.last.lock().unwrap() = old;
    let a = link();
    assert_eq!(ask(&a, UP, 0, f(OPEN, 1, dest.as_bytes())).unwrap().0, 204);
    let mut raw = Vec::new();
    let mut seq = 0;
    while !raw.windows(6).any(|w| w == b"direct") {
        let (st, b) = ask(&a, DOWN, seq, vec![]).unwrap();
        assert_eq!(st, 200);
        raw.extend(b);
        seq += 1;
    }
    assert_eq!(*t.last.lock().unwrap(), old, "direct traffic must not stand in for the hub");
    // A newer link replaces it; the end of the tunnel ends that one.
    let b = link();
    let t0 = Instant::now();
    while !a.is_over() {
        assert!(t0.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(b.is_up());
    t.close();
    assert!(matches!(ask(&b, UP, 1, vec![]), None | Some((410, _))));
}
