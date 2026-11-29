// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use super::requests;

#[test]
fn an_array_is_every_request_in_order() {
    let body = r#" [{"id":1,"m":"GET","p":"/a"},{"id":2,"m":"POST","p":"/b","b":"aGk="},{"id":3,"p":"/c"}]"#;
    let got: Vec<serde_json::Value> = requests(body).iter().map(|r| serde_json::from_str(r).unwrap()).collect();
    assert_eq!(got.len(), 3);
    assert_eq!(got.iter().map(|v| v["id"].as_u64().unwrap()).collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(got[1], serde_json::json!({"id":2,"m":"POST","p":"/b","b":"aGk="}));
}

#[test]
fn an_object_is_one_request_unchanged() {
    for body in [r#"{"id":7,"m":"GET","p":"/frame"}"#, "  {\"id\":8}", "not json"] {
        assert_eq!(requests(body), vec![body.to_string()], "{body}");
    }
}

#[test]
fn each_batched_request_gets_its_own_reply() {
    use crate::relay_redirect::testhub;
    use crate::relaycred::{RelayCred, Resolved};
    let (hub, seen) = testhub::start(204, "", "");
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let lp = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for rq in server.incoming_requests() {
            let p = rq.url().split('?').next().unwrap_or("").to_string();
            let _ = rq.respond(tiny_http::Response::from_string(format!("ran {p}")));
        }
    });
    let dir = std::env::temp_dir().join(format!("it-ai-batch-{}", std::process::id()));
    let c = RelayCred::new(&hub, "hc-1", dir.join("relay.cred"), Resolved { token: "hdev_x".into(), is_device: true, supplied_enroll: None });
    let body = r#"[{"id":11,"m":"GET","p":"/one"},{"id":12,"m":"GET","p":"/two"},{"id":13,"m":"GET","p":"/three"}]"#;
    for r in requests(body) {
        crate::relay::serve_req(&c, &r, lp);
    }
    let seen = seen.lock().unwrap();
    let replies: Vec<(String, String)> = seen
        .iter()
        .filter(|(p, _, _)| p == "/relay/reply")
        .map(|(_, q, b)| (q.split('&').find(|kv| kv.starts_with("req=")).unwrap_or("").to_string(), String::from_utf8_lossy(b).into_owned()))
        .collect();
    assert_eq!(
        replies,
        [("req=11", "ran /one"), ("req=12", "ran /two"), ("req=13", "ran /three")].map(|(a, b)| (a.to_string(), b.to_string()))
    );
    let _ = std::fs::remove_dir_all(&dir);
}
