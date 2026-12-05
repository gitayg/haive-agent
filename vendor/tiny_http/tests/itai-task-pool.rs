// IT-AI patch test: a new connection is served promptly while others sit idle on keep-alive.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn serve() -> u16 {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for rq in server.incoming_requests() {
            let _ = rq.respond(tiny_http::Response::from_string("ok"));
        }
    });
    port
}

// Sends one keep-alive request and waits for the status line; the stream stays open, so the
// server's worker for it stays blocked reading the next request.
fn request(port: u16) -> (TcpStream, Result<Duration, String>) {
    let t = Instant::now();
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    (&s).write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut line = String::new();
    let r = match BufReader::new(&s).read_line(&mut line) {
        Ok(_) if line.starts_with("HTTP/1.1 200") => Ok(t.elapsed()),
        Ok(_) => Err(format!("unexpected {line:?}")),
        Err(e) => Err(format!("no answer after {:?}: {e}", t.elapsed())),
    };
    (s, r)
}

fn burst(port: u16, n: usize) -> Vec<(TcpStream, Result<Duration, String>)> {
    let (tx, rx) = mpsc::channel();
    for _ in 0..n {
        let tx = tx.clone();
        std::thread::spawn(move || tx.send(request(port)).unwrap());
    }
    drop(tx);
    rx.iter().collect()
}

#[test]
fn connections_arriving_together_are_all_served_promptly() {
    for round in 0..20 {
        let port = serve();
        let mut held = Vec::new();
        for (s, r) in burst(port, 16) {
            if let Err(e) = r {
                panic!("round {}: a connection was not served: {}", round, e);
            }
            held.push(s);
        }
    }
}

#[test]
fn a_new_connection_is_served_while_others_idle_on_keep_alive() {
    for round in 0..20 {
        let port = serve();
        let mut held = Vec::new();
        for _ in 0..8 {
            let (s, r) = request(port);
            r.unwrap();
            held.push(s);
        }
        // One closes: its worker goes idle, the other seven stay blocked in read_next_line.
        drop(held.pop());
        std::thread::sleep(Duration::from_millis(200));
        for (s, r) in burst(port, 2) {
            if let Err(e) = r {
                panic!("round {}: with 7 idle keep-alive connections: {}", round, e);
            }
            held.push(s);
        }
    }
}
