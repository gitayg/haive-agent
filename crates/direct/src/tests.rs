use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::reply::{Pending, Reply, Settled, Wait};
use super::testhub::{self, FakeHub};
use super::*;

const FAST: Wait = Wait { max: Duration::from_millis(400), every: Duration::from_millis(20) };

fn ctl(hub: &FakeHub) -> Controller {
    install_crypto_provider();
    Controller::new(hub.url.clone(), "TOK".into(), "me@x.io".into(), reqwest::Client::new())
}

fn pending_body(id: &str) -> serde_json::Value {
    json!({
        "ok": false, "pending_approval": true, "status": "pending", "approval_id": id,
        "action": "exec", "tier": "privileged", "reason": "needs approval: 'rm' is not on the safe list",
        "device": "pc1", "expires": 1790003600, "poll": format!("/m/approval?id={id}"),
        "error": "approval required",
    })
}

#[test]
fn parse_classifies_the_hub_answers() {
    let p = Reply::parse(202, pending_body("apr_1").to_string().as_bytes());
    assert_eq!(
        p,
        Reply::Pending(Pending {
            id: "apr_1".into(),
            action: "exec".into(),
            device: "pc1".into(),
            reason: "needs approval: 'rm' is not on the safe list".into(),
            expires: 1790003600
        })
    );
    let b = json!({"ok": false, "error": "command blocked by hub policy (matched 'rm -rf')", "tier": "blocked", "action": "exec"});
    assert_eq!(
        Reply::parse(403, b.to_string().as_bytes()),
        Reply::Refused { error: "command blocked by hub policy (matched 'rm -rf')".into(), blocked: true }
    );
    assert_eq!(
        Reply::parse(403, b"this MCP token is read-only"),
        Reply::Refused { error: "this MCP token is read-only".into(), blocked: false }
    );
    let d = json!({"ok": true, "dry_run": true, "action": "exec", "tier": "change"});
    assert_eq!(Reply::parse(200, d.to_string().as_bytes()), Reply::DryRun(d));
    assert_eq!(Reply::parse(200, b"already running this build (5 bytes); nothing to do"), Reply::Done(json!("already running this build (5 bytes); nothing to do")));
    assert_eq!(Reply::parse(200, br#"{"ok":true,"stdout":"hi"}"#), Reply::Done(json!({"ok":true,"stdout":"hi"})));
}

/// A hub whose `/m/approval` answers `pending` for the first `pending_polls`
/// polls, then `then`.
fn approval_hub(pending_polls: usize, then: serde_json::Value) -> (FakeHub, Arc<AtomicUsize>) {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let hub = FakeHub::start(move |r| match r.path.as_str() {
        "/m/approval" => {
            let k = c.fetch_add(1, Ordering::SeqCst);
            if k < pending_polls {
                testhub::json(200, json!({"ok": true, "id": r.param("id"), "status": "pending", "action": "exec"}))
            } else {
                testhub::json(200, then.clone())
            }
        }
        _ => testhub::text(404, "no"),
    });
    (hub, n)
}

fn pending(id: &str) -> Reply {
    Reply::parse(202, pending_body(id).to_string().as_bytes())
}

#[tokio::test]
async fn approved_within_the_wait_returns_the_result() {
    let (hub, polls) = approval_hub(
        2,
        json!({"ok": true, "id": "apr_1", "status": "executed", "approver": "boss@x.io", "result_status": 200,
               "result": {"ok": true, "stdout": "done\n", "stderr": "", "code": 0}}),
    );
    let s = ctl(&hub).settle(pending("apr_1"), FAST).await;
    assert_eq!(
        s,
        Settled::Approved { id: "apr_1".into(), approver: "boss@x.io".into(), status: 200, result: json!({"ok": true, "stdout": "done\n", "stderr": "", "code": 0}) }
    );
    assert_eq!(polls.load(Ordering::SeqCst), 3);
    let q = &hub.hits("/m/approval")[0];
    assert_eq!(q.param("id").as_deref(), Some("apr_1"));
    assert_eq!(q.param("mtok").as_deref(), Some("TOK"));
}

#[tokio::test]
async fn denied_and_expired_are_decisions() {
    let (hub, _) = approval_hub(0, json!({"ok": true, "id": "apr_2", "status": "denied", "approver": "boss@x.io"}));
    assert_eq!(ctl(&hub).settle(pending("apr_2"), FAST).await, Settled::Denied { id: "apr_2".into(), approver: "boss@x.io".into() });
    let (hub, _) = approval_hub(1, json!({"ok": true, "id": "apr_3", "status": "expired"}));
    assert_eq!(ctl(&hub).settle(pending("apr_3"), FAST).await, Settled::Expired { id: "apr_3".into() });
}

#[tokio::test]
async fn still_pending_after_the_wait_keeps_the_id() {
    let (hub, polls) = approval_hub(usize::MAX, json!({}));
    let s = ctl(&hub).settle(pending("apr_4"), FAST).await;
    match s {
        Settled::Pending(p) => assert_eq!(p.id, "apr_4"),
        other => panic!("{other:?}"),
    }
    let n = polls.load(Ordering::SeqCst);
    assert!((5..=25).contains(&n), "polled {n} times in 400 ms at 20 ms");
    // A zero wait does not poll at all.
    let (hub, polls) = approval_hub(usize::MAX, json!({}));
    assert!(matches!(ctl(&hub).settle(pending("apr_5"), Wait { max: Duration::ZERO, every: Duration::from_millis(20) }).await, Settled::Pending(_)));
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn running_is_not_a_decision() {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let hub = FakeHub::start(move |_| {
        if c.fetch_add(1, Ordering::SeqCst) == 0 {
            testhub::json(200, json!({"ok": true, "id": "apr_6", "status": "running"}))
        } else {
            testhub::json(200, json!({"ok": true, "id": "apr_6", "status": "executed", "approver": "a", "result_status": 200, "result": "updated"}))
        }
    });
    assert!(matches!(ctl(&hub).settle(pending("apr_6"), FAST).await, Settled::Approved { .. }));
}

#[tokio::test]
async fn privileged_capability_falls_back_to_the_relay() {
    let hub = FakeHub::start(|r| match r.path.as_str() {
        "/m/capability" => testhub::json(200, json!({"ok": true, "cap": null, "route": "relay", "tier": "privileged", "reason": "needs approval"})),
        _ => testhub::text(404, "no"),
    });
    assert_eq!(ctl(&hub).mint_capability("relay://r1", "exec", "rm x").await, Ok(None));
}

#[tokio::test]
async fn blocked_capability_is_a_refusal_not_a_relay() {
    let hub = FakeHub::start(|_| testhub::json(403, json!({"ok": false, "error": "command blocked by hub policy (matched 'rm -rf')", "tier": "blocked", "action": "exec"})));
    let e = ctl(&hub).mint_capability("relay://r1", "exec", "rm -rf /").await.unwrap_err();
    assert!(e.starts_with("Blocked by the hub's policy: command blocked"), "{e}");
}

#[tokio::test]
async fn dry_run_goes_to_the_relay_with_the_flag() {
    let hub = FakeHub::start(|_| testhub::json(200, json!({"ok": true, "dry_run": true, "action": "exec", "tier": "privileged"})));
    let op = Op::post_json("exec", json!({"cmd": "reboot"})).target_in_body();
    let r = ctl(&hub).dry_run("relay://r1", op).await.unwrap();
    assert!(matches!(reply::read(r).await.unwrap(), Reply::DryRun(_)));
    let reqs = hub.requests();
    assert_eq!(reqs.len(), 1, "a dry run never probes or mints: {reqs:?}");
    assert_eq!(reqs[0].path, "/m/exec");
    assert_eq!(reqs[0].param("dry_run").as_deref(), Some("1"));
    assert_eq!(reqs[0].json(), json!({"cmd": "reboot", "target": "relay://r1"}));
}

#[test]
fn fleet_text_surfaces_stop_skip_and_refusal() {
    let stopped = json!({"ok": false, "count": 1, "stopped": true, "error": "canary a failed — the remaining devices were not touched",
        "skipped": ["b", "c"], "results": [{"device": "a", "output": "boom", "ok": false}]});
    let t = reply::fmt_fleet(&stopped);
    assert!(t.starts_with("STOPPED: canary a failed"), "{t}");
    assert!(t.contains("Not run on 2 device(s): b, c."), "{t}");
    assert!(t.contains("### a (failed)\nboom"), "{t}");
    assert!(!t.contains("no devices"), "{t}");
    let capped = json!({"ok": false, "error": "blast-radius cap: this fleet run would touch 12 devices, over the cap of 10", "devices": 12, "max_devices": 10});
    assert_eq!(reply::fmt_fleet(&capped), "[error] blast-radius cap: this fleet run would touch 12 devices, over the cap of 10");
    let ok = json!({"ok": true, "count": 2, "results": [{"device": "a", "output": "1", "ok": true}, {"device": "b", "output": "2", "ok": true}]});
    assert_eq!(reply::fmt_fleet(&ok), "### a\n1\n\n### b\n2");
    assert_eq!(reply::fmt_fleet(&json!({"ok": true, "count": 0, "results": []})), "no devices");
}

#[tokio::test]
async fn resolve_reuses_the_device_list_and_refetches_on_a_miss() {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let hub = FakeHub::start(move |r| {
        assert_eq!(r.path, "/m/agents");
        let mut agents = vec![json!({"name": "mac", "ip": "hc-1", "scheme": "relay"})];
        if c.fetch_add(1, Ordering::SeqCst) > 0 {
            agents.push(json!({"name": "atom", "ip": "hc-2", "scheme": "relay"}));
        }
        testhub::json(200, json!({"agents": agents}))
    });
    let ctl = ctl(&hub);
    for _ in 0..3 {
        assert_eq!(ctl.resolve("mac").await.unwrap(), "relay://hc-1");
    }
    assert_eq!(hub.hits("/m/agents").len(), 1, "three resolves, one device list");
    assert_eq!(ctl.resolve("atom").await.unwrap(), "relay://hc-2", "a name the cached list lacks is looked up afresh");
    assert_eq!(hub.hits("/m/agents").len(), 2);
    assert_eq!(ctl.resolve("atom").await.unwrap(), "relay://hc-2");
    assert_eq!(ctl.resolve("relay://hc-2").await.unwrap(), "relay://hc-2", "the address the dashboard shows");
    assert!(ctl.resolve("nope").await.unwrap_err().starts_with("no device matching 'nope'"));
    assert_eq!(hub.hits("/m/agents").len(), 3);
}

#[tokio::test]
async fn direct_only_refuses_a_relay_device_and_never_relays() {
    let hub = FakeHub::start(|_| testhub::text(404, "no"));
    let e = ctl(&hub).call_direct_only("relay://r1", Op::put_bytes("xfer-part", vec![1, 2, 3])).await.unwrap_err();
    assert_eq!(e, "no LAN-direct route to this device");
    let paths: Vec<String> = hub.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(paths, vec!["/m/direct".to_string()], "only the route lookup, nothing relayed");
}

#[tokio::test]
async fn direct_only_sends_the_raw_part_with_a_fresh_capability_each_call() {
    let n = Arc::new(AtomicUsize::new(0));
    let c = n.clone();
    let hub = FakeHub::start(move |r| match r.path.as_str() {
        "/m/capability" => testhub::json(200, json!({"ok": true, "cap": format!("CAP{}", c.fetch_add(1, Ordering::SeqCst))})),
        "/xfer-part" => testhub::json(200, json!({"ok": true, "have_count": 1})),
        _ => testhub::text(404, "no"),
    });
    let ctl = ctl(&hub);
    ctl.pin_direct("relay://r1", &hub.url, "DT");
    for _ in 0..2 {
        let op = Op::put_bytes("xfer-part", vec![7; 5]).query("xfer", "xf_1").query("i", "0");
        assert_eq!(ctl.call_direct_only("relay://r1", op).await.unwrap().status(), 200);
    }
    let caps = hub.hits("/m/capability");
    assert_eq!(caps.len(), 2, "capabilities are single-use");
    assert_eq!(caps[0].json(), json!({"target": "relay://r1", "op": "upload", "arg": ""}));
    let parts = hub.hits("/xfer-part");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].method, "PUT");
    assert_eq!(parts[0].body, vec![7; 5]);
    assert_eq!(parts[0].header("content-type"), Some("application/octet-stream"));
    assert_eq!((parts[0].param("xfer").as_deref(), parts[0].param("dtok").as_deref()), (Some("xf_1"), Some("DT")));
    assert_eq!((parts[0].header(it_ai_cap::HEADER), parts[1].header(it_ai_cap::HEADER)), (Some("CAP0"), Some("CAP1")));
}

#[tokio::test]
async fn a_failed_direct_only_call_demotes_the_route() {
    let hub = FakeHub::start(|r| match r.path.as_str() {
        "/m/capability" => testhub::json(200, json!({"ok": true, "cap": "CAP"})),
        "/xfer-part" => testhub::hang_up(),
        _ => testhub::text(404, "no"),
    });
    let ctl = ctl(&hub);
    ctl.pin_direct("relay://r1", &hub.url, "DT");
    let e = ctl.call_direct_only("relay://r1", Op::put_bytes("xfer-part", vec![1])).await.unwrap_err();
    assert!(!e.contains("DT"), "no dtok in the error: {e}");
    let e = ctl.call_direct_only("relay://r1", Op::put_bytes("xfer-part", vec![1])).await.unwrap_err();
    assert_eq!(e, "no LAN-direct route to this device");
    assert_eq!(hub.hits("/xfer-part").len(), 1);
    assert!(hub.hits("/m/xfer-part").is_empty(), "never relayed");
}

#[tokio::test]
async fn a_put_relays_its_raw_body() {
    let hub = FakeHub::start(|_| testhub::json(200, json!({"ok": true})));
    ctl(&hub).call_relay("relay://r1", Op::put_bytes("thing", vec![9, 9])).await.unwrap();
    let r = &hub.hits("/m/thing")[0];
    assert_eq!((r.method.as_str(), r.body.clone(), r.param("target")), ("PUT", vec![9, 9], Some("relay://r1".to_string())));
}

/// An ML-DSA-65 capability (docs/PQ-SIGNATURES.md) is ~4.7 KB of base64url. The controller
/// carries the hub's token unchanged in `X-IT-AI-Capability` to the agent's own HTTP server
/// (tiny_http, as the agent runs it), which reads it byte for byte, and it verifies there.
#[tokio::test]
async fn a_4_7_kb_ml_dsa_capability_reaches_the_agent_intact() {
    const TOKEN: &str = include_str!("../../cap/src/testdata/golden-mldsa65.token");
    const PUB: &str = include_str!("../../cap/src/testdata/golden-mldsa65.pub.hex");
    let hub = FakeHub::start(|r| match r.path.as_str() {
        "/m/capability" => testhub::json(200, json!({"ok": true, "cap": TOKEN})),
        _ => testhub::text(404, "no"),
    });
    let agent = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = agent.server_addr().to_ip().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rq = agent.recv().unwrap();
        let got = rq.headers().iter().find(|h| h.field.equiv(it_ai_cap::HEADER)).map(|h| h.value.as_str().to_string());
        let _ = tx.send(got);
        let _ = rq.respond(tiny_http::Response::from_string("{\"ok\":true}"));
    });
    let ctl = ctl(&hub);
    ctl.pin_direct("relay://r1", &format!("http://127.0.0.1:{port}"), "DT");
    let r = ctl.call_direct_only("relay://r1", Op::post_json("exec", json!({"cmd": "id"}))).await.unwrap();
    assert_eq!(r.status(), 200);
    let got = rx.recv_timeout(Duration::from_secs(10)).unwrap().expect("the header arrived");
    assert_eq!((got.len(), got == TOKEN), (4687, true));
    let pk = it_ai_cap::mldsa65_pubkey_from_hex(PUB).unwrap();
    let p = it_ai_cap::parse_and_verify_keys(&got, &[(it_ai_cap::ML_DSA_65, &pk)], "hc-golden", "exec", "id", 1_700_000_010).unwrap();
    assert_eq!(p.alg, it_ai_cap::ML_DSA_65);
}

const LEAF_ECDSA: (&str, &str) = (include_str!("../../crypto/src/testdata/lan/leaf-ecdsa.pem"), include_str!("../../crypto/src/testdata/lan/leaf-ecdsa.key"));
const LEAF_MLDSA: (&str, &str) = (include_str!("../../crypto/src/testdata/lan/leaf-mldsa65.pem"), include_str!("../../crypto/src/testdata/lan/leaf-mldsa65.key"));
const CA_ECDSA: &str = include_str!("../../crypto/src/testdata/lan/ca-ecdsa.pem");
const CA_MLDSA: &str = include_str!("../../crypto/src/testdata/lan/ca-mldsa65.pem");

/// A LAN agent as 3.24+ runs it: tiny_http `Server::https_pq`, answering 200 to everything.
fn tls_agent(pq: bool) -> u16 {
    let ssl = |p: (&str, &str)| tiny_http::SslConfig { certificate: p.0.as_bytes().to_vec(), private_key: p.1.as_bytes().to_vec() };
    let server = tiny_http::Server::https_pq("127.0.0.1:0", ssl(LEAF_ECDSA), pq.then(|| ssl(LEAF_MLDSA))).unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    std::thread::spawn(move || {
        for rq in server.incoming_requests() {
            let _ = rq.respond(tiny_http::Response::from_string("{\"ok\":true}"));
        }
    });
    port
}

fn direct_hub(port: u16, ca: String, ca_mldsa: Option<&'static str>) -> FakeHub {
    FakeHub::start(move |r| match r.path.as_str() {
        "/m/direct" => testhub::json(200, json!({"ips": ["127.0.0.1"], "port": port, "token": "DT"})),
        "/m/capability" => testhub::json(200, json!({"ok": true, "cap": "CAP"})),
        "/m/ca" => testhub::text(200, &ca),
        "/m/ca-mldsa" => match ca_mldsa {
            Some(pem) => testhub::text(200, pem),
            None => testhub::text(404, "not found"),
        },
        _ => testhub::text(404, "no"),
    })
}

/// The controller's own route probe, end to end. Its `/m/ca` is an ECDSA CA that did NOT sign
/// the agent's ECDSA leaf, so the probe can pass only over the ML-DSA-65 chain: the controller
/// fetched `/m/ca-mldsa`, asked for that chain, and verified it.
#[tokio::test]
async fn the_controller_reaches_a_pq_agent_over_the_ml_dsa_chain() {
    let unrelated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap().cert.pem();
    let hub = direct_hub(tls_agent(true), unrelated.clone(), Some(CA_MLDSA));
    assert!(ctl(&hub).is_direct("relay://r1").await, "the ML-DSA-65 chain was not used");
    assert_eq!(hub.hits("/m/ca-mldsa").len(), 1);
    // Control: the same agent without its ML-DSA chain is not trusted by this controller.
    let hub = direct_hub(tls_agent(false), unrelated, Some(CA_MLDSA));
    assert!(!ctl(&hub).is_direct("relay://r1").await);
}

/// A hub older than 3.43.0 (404 on `/m/ca-mldsa`): the controller trusts the ECDSA CA only and
/// still reaches the agent, which serves it ECDSA.
#[tokio::test]
async fn the_controller_and_an_older_hub_use_ecdsa() {
    for pq_agent in [true, false] {
        let hub = direct_hub(tls_agent(pq_agent), CA_ECDSA.to_string(), None);
        assert!(ctl(&hub).is_direct("relay://r1").await, "pq agent: {pq_agent}");
        assert_eq!(hub.hits("/m/ca-mldsa").len(), 1);
    }
}

#[test]
fn hub_url_leaves_out_an_empty_token_so_a_bearer_header_is_used() {
    install_crypto_provider();
    let c = |t: &str| Controller::new("https://hub".into(), t.into(), "o".into(), reqwest::Client::new());
    assert_eq!(c("").hub_url("agents", ""), "https://hub/m/agents?owner=o");
    assert_eq!(c("mtk_1").hub_url("agents", "x=1"), "https://hub/m/agents?mtok=mtk_1&owner=o&x=1");
}
