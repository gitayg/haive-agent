// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use super::*;
use crate::wire;

struct World {
    hub: SigningKey,
    dev: SigningKey,
    ctl: SigningKey,
}

fn world() -> World {
    World { hub: SigningKey::generate().unwrap(), dev: SigningKey::generate().unwrap(), ctl: SigningKey::generate().unwrap() }
}

const NOW: u64 = 1_800_000_000;

/// The controller's open as the device receives it: with the hub's capability attached.
fn with_cap(w: &World, mut body: Value, relay_id: &str, now: u64) -> Value {
    let kem = unhex(body["kem_pk"].as_str().unwrap()).unwrap();
    let c = cap(relay_id, &w.ctl.public(), &kem, "hub-readable", "", now);
    let sig = w.hub.sign(&cap_message(&c)).unwrap();
    body["cap"] = json!(it_ai_crypto::hex(&c));
    body["cap_sig"] = json!(it_ai_crypto::hex(&sig));
    body
}

#[test]
fn a_controller_and_a_device_agree_and_talk_through_an_opaque_relay() {
    let w = world();
    let (opening, body) = Opening::new("hc-1", &w.ctl).unwrap();
    let req = with_cap(&w, body, "hc-1", NOW);
    let (sid_d, mut dev_s, answer, granted) = accept(&req, "hc-1", &[w.hub.public()], &w.dev, NOW).unwrap();
    assert_eq!(granted.mode, "hub-readable");
    assert_eq!(granted.ctl_fp, pq::fingerprint(&w.ctl.public()));
    let (sid_c, mut ctl_s) = opening.finish(&answer, &w.dev.public()).unwrap();
    assert_eq!(sid_c, sid_d);
    for i in 0..3 {
        let meta = json!({"m": "POST", "p": "/exec", "h": []});
        let (n, sealed) = ctl_s.seal(wire::AAD_REQ, &wire::pack(&meta, format!("cmd {i}").as_bytes())).unwrap();
        let framed = wire::frame(n, &sealed);
        // What the hub carries: no command in it.
        assert!(!framed.windows(5).any(|w| w == b"/exec"));
        let (rn, ct) = wire::unframe(&framed).unwrap();
        let pt = dev_s.open(wire::AAD_REQ, rn, ct).unwrap();
        let (m, b) = wire::unpack(&pt).unwrap();
        assert_eq!((m["p"].as_str().unwrap(), b), ("/exec", format!("cmd {i}").as_bytes()));
        let (n, sealed) = dev_s.seal(wire::AAD_RESP, &wire::pack(&json!({"s": 200, "h": []}), b"done")).unwrap();
        let pt = ctl_s.open(wire::AAD_RESP, n, &sealed).unwrap();
        assert_eq!(wire::unpack(&pt).unwrap().1, b"done");
    }
}

#[test]
fn the_device_refuses_an_open_the_hub_did_not_grant_exactly() {
    let w = world();
    let other_hub = SigningKey::generate().unwrap();
    let (_, body) = Opening::new("hc-1", &w.ctl).unwrap();
    let good = with_cap(&w, body.clone(), "hc-1", NOW);
    let refused = |req: &Value, now: u64| matches!(accept(req, "hc-1", &[w.hub.public()], &w.dev, now), Err(E2eError::Refused(_)));
    // Signed by a hub key the device does not trust.
    assert!(matches!(accept(&good, "hc-1", &[other_hub.public()], &w.dev, NOW), Err(E2eError::Refused(_))));
    // Expired.
    assert!(refused(&good, NOW + CAP_TTL_SECS));
    // For another device.
    assert!(refused(&with_cap(&w, body.clone(), "hc-2", NOW), NOW));
    let mut other = good.clone();
    other["relay_id"] = json!("hc-2");
    assert!(matches!(accept(&other, "hc-2", &[w.hub.public()], &w.dev, NOW), Err(E2eError::Refused(_))));
    // The ephemeral key swapped after the hub granted it (a hub-in-the-middle's own key).
    let (_, mitm) = Opening::new("hc-1", &w.ctl).unwrap();
    let mut swapped = good.clone();
    swapped["kem_pk"] = mitm["kem_pk"].clone();
    assert!(refused(&swapped, NOW));
    // Another controller key than the one granted.
    let mut ctl = good.clone();
    ctl["ctl_key"] = json!(it_ai_crypto::hex(&SigningKey::generate().unwrap().public()));
    assert!(refused(&ctl, NOW));
    // The controller's signature over another nonce.
    let mut nonce = good.clone();
    nonce["nonce"] = json!(it_ai_crypto::hex(&[7u8; 32]));
    assert!(refused(&nonce, NOW));
    assert!(accept(&good, "hc-1", &[w.hub.public()], &w.dev, NOW).is_ok());
}

#[test]
fn the_controller_refuses_an_answer_from_any_key_but_the_pinned_device_key() {
    let w = world();
    let (opening, body) = Opening::new("hc-1", &w.ctl).unwrap();
    let req = with_cap(&w, body, "hc-1", NOW);
    let (_, _, answer, _) = accept(&req, "hc-1", &[w.hub.public()], &w.dev, NOW).unwrap();
    let impostor = SigningKey::generate().unwrap();
    assert!(matches!(opening.finish(&answer, &impostor.public()), Err(E2eError::Refused(_))));
}

#[test]
fn a_binding_names_one_key_for_one_device() {
    let w = world();
    let b = w.hub.sign(&binding_message("hc-1", &w.dev.public())).unwrap();
    assert!(binding_ok(&w.hub.public(), "hc-1", &w.dev.public(), &b));
    assert!(!binding_ok(&w.hub.public(), "hc-2", &w.dev.public(), &b));
    assert!(!binding_ok(&w.hub.public(), "hc-1", &w.ctl.public(), &b));
}
