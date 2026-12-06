// HC1 client against a reference hub: the hub side of docs/PQ-CHANNEL.md section 3 in a few
// dozen lines, which the real hub (HaiveControl crates/hub/src/hc1.rs) must match.
use super::*;
use it_ai_crypto::pq::{respond, SigningKey};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

struct FakeHub {
    url: String,
    hellos: Arc<AtomicUsize>,
    forget: Arc<std::sync::atomic::AtomicBool>,
}

/// `handler(method, path, headers, body) -> (status, headers, body)`; `bad_sig` makes the hello's
/// signature not verify.
fn fake_hub(key: SigningKey, bad_sig: bool, handler: impl Fn(&str, &str, &[(String, String)], &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync + 'static) -> FakeHub {
    let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    let sessions: Arc<Mutex<HashMap<String, Session>>> = Arc::default();
    let hellos = Arc::new(AtomicUsize::new(0));
    let forget = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let key = Arc::new(key);
    let handler = Arc::new(handler);
    for _ in 0..4 {
        let (server, sessions, hellos, forget, key, handler) = (server.clone(), sessions.clone(), hellos.clone(), forget.clone(), key.clone(), handler.clone());
        std::thread::spawn(move || {
            while let Ok(mut req) = server.recv() {
                let mut body = Vec::new();
                std::io::Read::read_to_end(req.as_reader(), &mut body).unwrap();
                let url = req.url().to_string();
                if url == wire::HELLO_PATH {
                    hellos.fetch_add(1, Ordering::SeqCst);
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let f = |k: &str| wire::unhex(v[k].as_str().unwrap()).unwrap();
                    let suite_id = v["suite"].as_str().unwrap();
                    let suite = Suite::from_id("hc1", suite_id).unwrap();
                    let (kem_pk, ecdh_c, nonce_c) = (f("kem_pk"), f("ecdh_pk"), f("nonce"));
                    let r = respond(suite, &kem_pk, &ecdh_c).unwrap();
                    let sid = it_ai_crypto::random_bytes::<16>().unwrap().to_vec();
                    let nonce_h = it_ai_crypto::random_bytes::<32>().unwrap().to_vec();
                    let hub_key = key.public();
                    let t = wire::transcript(&[
                        wire::PROTOCOL.as_bytes(), suite_id.as_bytes(), &kem_pk, &ecdh_c, &nonce_c, v["kind"].as_str().unwrap().as_bytes(),
                        &sid, &r.kem_ct, &r.ecdh_pk, &nonce_h, &hub_key,
                    ]);
                    let th = pq::transcript_hash(&t);
                    let mut sig = key.sign(&wire::signed_message(&th)).unwrap();
                    if bad_sig {
                        sig[0] ^= 1;
                    }
                    let s = Session::derive("hc1", &sid, &th, &r.ikm, Role::Responder).unwrap();
                    sessions.lock().unwrap().insert(it_ai_crypto::hex(&sid), s);
                    let out = serde_json::json!({"sid": it_ai_crypto::hex(&sid), "kem_ct": it_ai_crypto::hex(&r.kem_ct), "ecdh_pk": it_ai_crypto::hex(&r.ecdh_pk), "nonce": it_ai_crypto::hex(&nonce_h), "hub_key": it_ai_crypto::hex(&hub_key), "sig": it_ai_crypto::hex(&sig)});
                    let _ = req.respond(tiny_http::Response::from_string(out.to_string()));
                } else if url == wire::CALL_PATH {
                    if forget.swap(false, Ordering::SeqCst) {
                        sessions.lock().unwrap().clear();
                    }
                    let sid = req.headers().iter().find(|h| h.field.equiv(wire::SESSION_HEADER)).map(|h| h.value.as_str().to_string()).unwrap_or_default();
                    let Some(mut s) = sessions.lock().unwrap().remove(&sid) else {
                        let _ = req.respond(tiny_http::Response::from_string(wire::UNKNOWN_SESSION).with_status_code(401));
                        continue;
                    };
                    let (n, ct) = wire::unframe(&body).unwrap();
                    let pt = s.open(wire::AAD_REQ, n, ct).unwrap();
                    let (meta, b) = wire::unpack(&pt).unwrap();
                    let (st, h, rb) = handler(meta["m"].as_str().unwrap(), meta["p"].as_str().unwrap(), &wire::headers_from(&meta["h"]), b);
                    let (rn, sealed) = s.seal(wire::AAD_RESP, &wire::pack(&serde_json::json!({"s": st, "h": wire::headers_json(&h)}), &rb)).unwrap();
                    sessions.lock().unwrap().insert(sid, s);
                    let _ = req.respond(tiny_http::Response::from_data(wire::frame(rn, &sealed)));
                } else {
                    let _ = req.respond(tiny_http::Response::from_string("not found").with_status_code(404));
                }
            }
        });
    }
    FakeHub { url, hellos, forget }
}

fn echo(m: &str, p: &str, h: &[(String, String)], b: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let ct = h.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).map(|(_, v)| v.clone()).unwrap_or_default();
    (201, vec![("X-Echo".into(), format!("{m} {p} {ct}"))], b.iter().rev().cloned().collect())
}

fn tmp() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("hc1-test-{}", it_ai_crypto::hex(&it_ai_crypto::random_bytes::<8>().unwrap())));
    std::fs::create_dir_all(&d).unwrap();
    d.join("hub-keys.json")
}

#[test]
fn a_call_round_trips_and_sessions_are_reused() {
    let hub = fake_hub(SigningKey::generate().unwrap(), false, echo);
    let c = Client::new(&hub.url, "agent", Pins::new(None, Some(tmp())), None);
    for i in 0..5u8 {
        let r = c.call(&Request { method: "POST".into(), path: format!("/relay/reply?id={i}"), headers: vec![("Content-Type".into(), "text/plain".into())], body: vec![i, 1, 2] }).unwrap();
        assert_eq!((r.status, r.body), (201, vec![2, 1, i]));
        assert_eq!(r.headers[0].1, format!("POST /relay/reply?id={i} text/plain"));
    }
    assert_eq!(hub.hellos.load(Ordering::SeqCst), 1, "one session, reused");
}

#[test]
fn concurrent_calls_each_get_a_session() {
    let hub = fake_hub(SigningKey::generate().unwrap(), false, |_, p, _, _| {
        std::thread::sleep(Duration::from_millis(100));
        (200, vec![], p.as_bytes().to_vec())
    });
    let c = Client::new(&hub.url, "mcp", Pins::new(None, Some(tmp())), None);
    let hs: Vec<_> = (0..4)
        .map(|i| {
            let c = c.clone();
            std::thread::spawn(move || c.call(&Request { method: "GET".into(), path: format!("/m/x{i}"), headers: vec![], body: vec![] }).unwrap().body)
        })
        .collect();
    let mut got: Vec<_> = hs.into_iter().map(|h| String::from_utf8(h.join().unwrap()).unwrap()).collect();
    got.sort();
    assert_eq!(got, ["/m/x0", "/m/x1", "/m/x2", "/m/x3"]);
}

#[test]
fn the_first_key_is_pinned_and_a_different_one_refused() {
    let pins = tmp();
    let a = fake_hub(SigningKey::generate().unwrap(), false, echo);
    let c = Client::new(&a.url, "agent", Pins::new(None, Some(pins.clone())), None);
    let fp = c.connect().unwrap();
    assert_eq!(fp, Pins::new(None, Some(pins.clone())).get(&a.url).unwrap());
    // Same URL, new key (a re-keyed or impostor hub): refused, and nothing is sent.
    let b = fake_hub(SigningKey::generate().unwrap(), false, |_, _, _, _| panic!("must not be reached"));
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&pins).unwrap()).unwrap();
    std::fs::write(&pins, serde_json::json!({ b.url.clone(): saved[&a.url] }).to_string()).unwrap();
    let c2 = Client::new(&b.url, "agent", Pins::new(None, Some(pins)), None);
    assert!(matches!(c2.call(&Request { method: "GET".into(), path: "/m/agents".into(), headers: vec![], body: vec![] }), Err(Error::PinMismatch { .. })));
}

#[test]
fn a_fixed_fingerprint_wins() {
    let key = SigningKey::generate().unwrap();
    let fp = pq::fingerprint(&key.public());
    let hub = fake_hub(key, false, echo);
    assert!(Client::new(&hub.url, "itai", Pins::new(Some(fp.to_uppercase()), None), None).connect().is_ok(), "case and separators do not matter");
    let other = pq::fingerprint(&SigningKey::generate().unwrap().public());
    assert!(matches!(Client::new(&hub.url, "itai", Pins::new(Some(other), None), None).connect(), Err(Error::PinMismatch { .. })));
}

#[test]
fn a_bad_signature_is_refused() {
    let hub = fake_hub(SigningKey::generate().unwrap(), true, echo);
    let c = Client::new(&hub.url, "agent", Pins::new(None, Some(tmp())), None);
    assert!(matches!(c.connect(), Err(Error::BadHello(_))));
}

fn answering(status: u16, body: &'static str) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.server_addr().to_ip().unwrap());
    std::thread::spawn(move || {
        while let Ok(r) = server.recv() {
            let _ = r.respond(tiny_http::Response::from_string(body).with_status_code(status));
        }
    });
    url
}

#[test]
fn an_older_hub_is_reported_as_not_supported() {
    // An old hub (404), a proxy that wants its own credential first (401, AppCrane's JSON), a
    // redirect, a page that is not JSON: none of them is a hub speaking HC1.
    for (status, body) in [(404, "not found"), (401, r#"{"error":{"code":"INVALID_TOKEN"}}"#), (403, "no"), (308, ""), (200, "<html>login</html>")] {
        let url = answering(status, body);
        assert_eq!(Client::new(&url, "agent", Pins::new(None, Some(tmp())), None).connect(), Err(Error::NotSupported), "{status}");
    }
    // Transient answers are not taken for "no HC1": the client retries instead of downgrading.
    for status in [429, 500, 502, 503] {
        let url = answering(status, "later");
        assert!(matches!(Client::new(&url, "agent", Pins::new(None, Some(tmp())), None).connect(), Err(Error::Transport(_))), "{status}");
    }
    // JSON that claims to be a hello and is not one is refused, not downgraded.
    let url = answering(200, r#"{"sid":"zz"}"#);
    assert!(matches!(Client::new(&url, "agent", Pins::new(None, Some(tmp())), None).connect(), Err(Error::BadHello(_))));
}

#[test]
fn a_hub_that_lost_the_session_gets_a_new_one_once() {
    let hub = fake_hub(SigningKey::generate().unwrap(), false, echo);
    let c = Client::new(&hub.url, "agent", Pins::new(None, Some(tmp())), None);
    c.connect().unwrap();
    hub.forget.store(true, Ordering::SeqCst);
    let r = c.call(&Request { method: "GET".into(), path: "/m/agents".into(), headers: vec![], body: b"ab".to_vec() }).unwrap();
    assert_eq!(r.body, b"ba");
    assert_eq!(hub.hellos.load(Ordering::SeqCst), 2);
}

#[test]
fn the_forwarder_carries_plain_http_through_the_channel() {
    let hub = fake_hub(SigningKey::generate().unwrap(), false, |m, p, _, b| match p {
        "/moved" => (302, vec![("Location".into(), "PLACEHOLDER/elsewhere".into())], vec![]),
        _ => (200, vec![("Content-Type".into(), "application/json".into())], format!("{{\"m\":\"{m}\",\"p\":\"{p}\",\"n\":{}}}", b.len()).into_bytes()),
    });
    let c = Client::new(&hub.url, "agent", Pins::new(None, Some(tmp())), None);
    let f = Forwarder::start(c).unwrap();
    let r = ureq::post(&format!("{}/relay/reply?id=1", f.url())).send_bytes(&[7; 1000]).unwrap();
    assert_eq!(r.header("Content-Type"), Some("application/json"));
    assert_eq!(r.into_string().unwrap(), r#"{"m":"POST","p":"/relay/reply?id=1","n":1000}"#);
    // The random prefix is required.
    let port = f.url().split(':').nth(2).unwrap().split('/').next().unwrap();
    assert!(matches!(ureq::get(&format!("http://127.0.0.1:{port}/relay/poll")).call(), Err(ureq::Error::Status(404, _))));
    assert_eq!(f.rewrite(&format!("{}/xfer/9/parts", hub.url)), format!("{}/xfer/9/parts", f.url()));
}
