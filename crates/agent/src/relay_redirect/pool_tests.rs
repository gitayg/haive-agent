// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{get, post, Body};
use crate::relaycred::{RelayCred, Resolved};

type Seen = Arc<Mutex<Vec<(String, u16)>>>;

/// Holds every `/relay/poll` for `hold`, then answers 204; reads every other
/// request's body and answers 204. Records the client port of every request.
fn hub(hold: Duration) -> (String, Seen) {
    let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let port = server.server_addr().to_ip().unwrap().port();
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    std::thread::spawn(move || {
        for mut rq in server.incoming_requests() {
            let log = Arc::clone(&log);
            std::thread::spawn(move || {
                let path = rq.url().split('?').next().unwrap_or("").to_string();
                log.lock().unwrap().push((path.clone(), rq.remote_addr().map(|a| a.port()).unwrap_or(0)));
                if path == "/relay/poll" {
                    std::thread::sleep(hold);
                }
                let _ = std::io::copy(rq.as_reader(), &mut std::io::sink());
                let _ = rq.respond(tiny_http::Response::empty(204));
            });
        }
    });
    (format!("http://127.0.0.1:{port}"), seen)
}

#[test]
fn replies_reuse_one_connection_while_a_poll_is_in_flight() {
    let (base, seen) = hub(Duration::from_millis(150));
    let file = std::env::temp_dir().join(format!("it-ai-pool-{}", std::process::id())).join("relay.cred");
    let c = Arc::new(RelayCred::new(&base, "hc-1", file, Resolved { token: "hdev_x".into(), is_device: true, supplied_enroll: None }));
    for i in 0..6 {
        let pc = Arc::clone(&c);
        let url = format!("{base}/relay/poll?id=hc-1");
        let poll = std::thread::spawn(move || get(&pc, &url, None).map(|r| r.status()));
        std::thread::sleep(Duration::from_millis(40));
        let reply = format!("{base}/relay/reply?id=hc-1&req={i}&st=200");
        assert_eq!(post(&c, &reply, Body::Stream(None, Box::new(&b"out"[..])), None).unwrap().status(), 204);
        assert_eq!(poll.join().unwrap().unwrap(), 204);
    }
    let seen = seen.lock().unwrap();
    let ports = |p: &str| seen.iter().filter(|(x, _)| x == p).map(|(_, port)| *port).collect::<HashSet<u16>>();
    assert_eq!(ports("/relay/reply").len(), 1, "six replies, one connection: {seen:?}");
    assert_eq!(ports("/relay/poll").len(), 1, "{seen:?}");
}
