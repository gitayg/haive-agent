use super::*;

/// A STUN server that says every packet came from `as_seen` (None: from where it did).
fn stun(as_seen: Option<SocketAddr>) -> String {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    let port = s.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut b = [0u8; 100];
        while let Ok((n, from)) = s.recv_from(&mut b) {
            assert_eq!((n, &b[..8]), (20, &[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42][..]));
            let SocketAddr::V4(a) = as_seen.unwrap_or(from) else { panic!() };
            let mut r = vec![1, 1, 0, 12];
            r.extend_from_slice(&b[4..20]);
            r.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
            r.extend(a.port().to_be_bytes().iter().zip(COOKIE).map(|(x, c)| x ^ c));
            r.extend(a.ip().octets().iter().zip(COOKIE).map(|(x, c)| x ^ c));
            s.send_to(&r, from).unwrap();
        }
    });
    let ip = if_addrs::get_if_addrs().unwrap().into_iter().map(|i| i.ip()).find(|i| i.is_ipv4() && usable(i)).unwrap();
    format!("{ip}:{port}")
}

fn ask(l: &Link, r: Request) -> Answer {
    let (tx, rx) = mpsc::channel();
    l.call(r, Box::new(move |a| tx.send(a).unwrap()));
    rx.recv_timeout(Duration::from_secs(20)).expect("no answer")
}

fn until(f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(20), "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn linked(handler: Handler, keep: impl Fn() -> bool + Send + 'static) -> Link {
    let o = offer(None).unwrap();
    let a = answer(&o.sdp, None, handler, keep).unwrap();
    let l = o.accept(&a).unwrap();
    until(|| l.is_up());
    l
}

#[test]
fn requests_of_every_size_are_answered_while_a_slow_one_waits() {
    let (go, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    let l = linked(
        Arc::new(move |r: Request| {
            if r.op == 9 {
                gate.lock().unwrap().recv().unwrap();
            }
            (200 + r.op as u16, [&r.seq.to_be_bytes()[..], &r.ack.to_be_bytes(), &r.body].concat())
        }),
        || true,
    );
    let (tx, slow) = mpsc::channel();
    l.call(Request { op: 9, seq: 0, ack: 0, body: vec![] }, Box::new(move |a| tx.send(a).unwrap()));
    for n in [0, 1, PIECE - 22, PIECE - 21, PIECE, 1 << 20] {
        let body: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let (st, b) = ask(&l, Request { op: 1, seq: 7, ack: u64::MAX, body: body.clone() }).unwrap();
        assert_eq!((st, &b[..8], &b[16..]), (201, &7u64.to_be_bytes()[..], &body[..]), "{n}");
    }
    assert!(slow.try_recv().is_err(), "the slow one held up the others");
    go.send(()).unwrap();
    assert_eq!(slow.recv_timeout(Duration::from_secs(9)).unwrap().unwrap().0, 209);
    assert!(l.peer().is_some());
    assert!(is_lan(&"192.168.1.5:1".parse().unwrap()) && !is_lan(&"100.64.0.1:1".parse().unwrap()));
}

#[test]
fn a_link_that_ends_answers_what_is_waiting() {
    let keep = Arc::new(AtomicBool::new(true));
    let k = keep.clone();
    let l = linked(Arc::new(|_| { std::thread::sleep(Duration::from_secs(8)); (200, vec![]) }), move || k.load(Ordering::Relaxed));
    let (tx, rx) = mpsc::channel();
    l.call(Request { op: 1, seq: 0, ack: 0, body: vec![] }, Box::new(move |a| tx.send(a).unwrap()));
    l.close();
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), None);
    assert_eq!(ask(&l, Request { op: 1, seq: 0, ack: 0, body: vec![] }), None);
    assert!(l.is_over() && !l.is_up());
    keep.store(false, Ordering::Relaxed);
}

#[test]
fn the_offer_carries_the_address_the_server_saw() {
    let o = offer(Some(&stun(Some("203.0.113.9:4242".parse().unwrap())))).unwrap();
    assert!(o.sdp.contains("203.0.113.9 4242 typ srflx"), "{}", o.sdp);
    // The same address as the socket's own adds nothing. (A machine with Docker is seen under
    // another address from its bridge network, which does count.)
    let sdp = offer(Some(&stun(None))).unwrap().sdp;
    let of = |kind: &str| -> Vec<String> { sdp.lines().filter(|l| l.contains(kind)).map(|l| l.split(' ').skip(4).take(2).collect::<Vec<_>>().join(":")).collect() };
    let hosts = of("typ host");
    assert!(!hosts.is_empty() && of("typ srflx").iter().all(|a| !hosts.contains(a)), "{sdp}");
    // A server that is not there costs a second, not the link.
    let t = Instant::now();
    offer(Some("192.0.2.1:9")).unwrap();
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_strange_stun_answer_is_ignored() {
    let id = [7u8; 12];
    assert_eq!(stun_answer(&[], &id), None);
    let mut p = vec![1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42];
    p.extend([8u8; 12]);
    p.extend([0, 0x20, 0, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(stun_answer(&p, &id), None, "another transaction");
    p[8..20].copy_from_slice(&id);
    assert!(stun_answer(&p, &id).is_some());
    for n in 0..p.len() {
        assert_eq!(stun_answer(&p[..n], &id), None, "cut at {n}");
    }
}

#[test]
fn an_idle_link_stays_and_the_other_end_hears_a_goodbye() {
    let keep = Arc::new(AtomicBool::new(true));
    let k = keep.clone();
    let l = linked(Arc::new(|_| (204, vec![])), move || k.load(Ordering::Relaxed));
    std::thread::sleep(SILENT + Duration::from_secs(3));
    assert!(l.is_up(), "an idle link was dropped");
    keep.store(false, Ordering::Relaxed);
    let t = Instant::now();
    until(|| l.is_over());
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
}
