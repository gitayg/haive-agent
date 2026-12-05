// IT-AI patch tests: a request answered without reading its body.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

fn serve() -> (u16, std::sync::mpsc::Receiver<String>) {
    serve_reading(0)
}

/// Answers 401 after reading `first` bytes of each body.
fn serve_reading(first: usize) -> (u16, std::sync::mpsc::Receiver<String>) {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            tx.send(rq.url().to_string()).ok();
            let mut buf = vec![0u8; first];
            let _ = rq.as_reader().read_exact(&mut buf);
            let _ = rq.respond(tiny_http::Response::from_string("no").with_status_code(401));
        }
    });
    (port, rx)
}

fn talk(port: u16, req: &[u8]) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let _ = s.write_all(req); // the server may close mid-body: that is the point
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn a_huge_content_length_does_not_abort_the_server() {
    let (port, rx) = serve();
    let r = talk(port, b"POST /a HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 1000000000000000\r\n\r\nabc");
    assert!(r.starts_with("HTTP/1.1 401"), "{r}");
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "/a");
    let r = talk(port, b"GET /alive HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert!(r.starts_with("HTTP/1.1 401"), "the server still answers: {}", r);
}

#[test]
fn a_body_past_the_drain_limit_is_not_parsed_as_a_request() {
    let (port, rx) = serve();
    // The drain stops after exactly 1 MiB: a request placed there is what an
    // unpoisoned connection would parse next.
    let mut body = vec![b'x'; 1024 * 1024];
    body.extend_from_slice(b"GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n");
    let pad = vec![b'y'; 1024 * 1024];
    body.extend_from_slice(&pad);
    let mut req = format!("POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len() + 4096).into_bytes();
    req.extend_from_slice(&body);
    let _ = talk(port, &req);
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "/first");
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err(), "nothing after the unread body was taken as a request");
}

#[test]
fn an_unread_chunked_body_is_not_parsed_as_a_request() {
    // The handler reads 4 bytes and answers: the rest of the chunk is a request.
    let (port, rx) = serve_reading(4);
    let req = b"POST /first HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n27\r\nabcdGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n\r\n0\r\n\r\n";
    let _ = talk(port, req);
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "/first");
    assert!(rx.recv_timeout(Duration::from_millis(500)).is_err(), "the chunk was not taken as a request");
}

#[test]
fn a_small_unread_body_keeps_the_connection_alive() {
    let (port, rx) = serve();
    let body = vec![b'x'; 5000];
    let mut req = format!("POST /one HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    req.extend_from_slice(&body);
    req.extend_from_slice(b"GET /two HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let r = talk(port, &req);
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "/one");
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "/two");
    assert_eq!(r.matches("HTTP/1.1 401").count(), 2, "{r}");
}
