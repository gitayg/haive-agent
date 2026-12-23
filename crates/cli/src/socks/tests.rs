use super::*;

fn f(kind: u8, id: u32, d: &[u8]) -> Vec<u8> {
    let m = Mux::default();
    m.send(kind, id, d);
    m.out.take()
}

/// Runs `connection` for a program that sends `hello`, and hands back both ends.
async fn dial(m: &Rc<Mux>, hello: &[u8]) -> TcpStream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (s, _) = l.accept().await.unwrap();
    tokio::task::spawn_local({
        let m = m.clone();
        async move {
            let _ = connection(m, s).await;
        }
    });
    c.write_all(hello).await.unwrap();
    c
}

async fn sent(m: &Mux) -> Vec<u8> {
    for _ in 0..200 {
        if !m.out.borrow().is_empty() {
            return m.out.take();
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("nothing sent");
}

const HELLO: &[u8] = b"\x05\x01\x00\x05\x01\x00\x03\x0bexample.com\x01\xbb";

#[tokio::test(flavor = "current_thread")]
async fn a_program_connects_by_name_and_talks_both_ways() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let m = Rc::new(Mux::default());
            let mut c = dial(&m, HELLO).await;
            assert_eq!(sent(&m).await, f(OPEN, 1, b"example.com:443"));
            // Chunks out of order, cut inside a frame.
            let all = [f(OPEN, 1, b""), f(DATA, 1, b"welcome"), f(EOF, 1, b"")].concat();
            m.arrived(1, all[12..].to_vec());
            assert_eq!(m.down_next.get(), 0);
            m.arrived(0, all[..12].to_vec());
            assert_eq!(m.down_next.get(), 2);
            let mut b = [0u8; 12];
            c.read_exact(&mut b).await.unwrap();
            assert_eq!(b, [5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            let mut t = Vec::new();
            c.read_to_end(&mut t).await.unwrap();
            assert_eq!(t, b"welcome");
            c.write_all(b"bye").await.unwrap();
            assert_eq!(sent(&m).await, f(DATA, 1, b"bye"));
            drop(c);
            assert_eq!(sent(&m).await, f(EOF, 1, b""));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(m.conns.borrow().is_empty() && m.out.borrow().is_empty(), "a finished connection sends no reset");
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_refusal_reaches_the_program_and_a_dropped_one_the_device() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let m = Rc::new(Mux::default());
            let mut c = dial(&m, HELLO).await;
            sent(&m).await;
            m.arrived(0, f(RESET, 1, &[5]));
            let mut b = Vec::new();
            c.read_to_end(&mut b).await.unwrap();
            assert_eq!(b[..4], [5, 0, 5, 5]);
            // UDP ASSOCIATE is not carried; an IPv6 literal is bracketed.
            let mut c = dial(&m, b"\x05\x01\x00\x05\x03\x00\x01\x01\x02\x03\x04\x00\x35").await;
            b.clear();
            c.read_to_end(&mut b).await.unwrap();
            assert_eq!(b[..4], [5, 0, 5, 7]);
            let mut v6 = b"\x05\x01\x00\x05\x01\x00\x04".to_vec();
            v6.extend([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80]);
            let _c = dial(&m, &v6).await;
            assert_eq!(sent(&m).await, f(OPEN, 2, b"[fd00::1]:80"));
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn an_upload_waits_for_the_device_to_take_it() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let m = Rc::new(Mux::default());
            let mut c = dial(&m, HELLO).await;
            sent(&m).await;
            m.arrived(0, f(OPEN, 1, b""));
            let big = vec![7u8; 3 << 20];
            let w = async {
                let _ = c.write_all(&big).await;
            };
            let _ = tokio::time::timeout(Duration::from_millis(500), w).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let q = m.out.borrow().len();
            assert!((WINDOW_BYTES - 64 * 1024..WINDOW_BYTES + 64 * 1024).contains(&q), "{q}");
            // Cut into numbered chunks of at most 1 MiB.
            let (a, b) = (m.cut().unwrap(), m.cut());
            assert!(a.0 == 0 && a.1.len() <= CHUNK && b.is_none_or(|b| b.0 == 1));
        })
        .await;
}
