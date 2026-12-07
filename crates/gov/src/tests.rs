// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

use super::*;
use crate::approval::{Decision, Exact};
use crate::audit::{Chain, Entry};
use crate::classify::{classify, op_of, Tier};
use crate::policy::{
    accept, cosign_message, policy_message, Approver, GovError, Policy, Signed, Update,
};
use it_ai_crypto::pq::{KemKey, SigningKey};
use serde_json::{json, Value};

#[test]
fn conformance_vectors_hold() {
    let v: Value = serde_json::from_str(CONFORMANCE).unwrap();
    for (action, tier) in v["defaults"].as_object().unwrap() {
        assert_eq!(
            classify::default_tier(action).as_str(),
            tier.as_str().unwrap(),
            "{action}"
        );
    }
    let free: Vec<&str> = v["free_form"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    for (a, _, f) in classify::DEFAULTS {
        assert_eq!(*f, free.contains(a), "{a}");
    }
    let safe: Vec<String> = cmdsafety::DEFAULT_SAFE
        .iter()
        .map(|s| s.to_string())
        .collect();
    for c in v["commands"].as_array().unwrap() {
        let line = c["line"].as_str().unwrap();
        let r = cmdsafety::check(line, &safe, c["platform"].as_str().unwrap());
        assert_eq!(
            r.is_ok(),
            c["safe"].as_bool().unwrap(),
            "{line:?} on {}: {r:?}",
            c["platform"]
        );
    }
    for d in v["deny"].as_array().unwrap() {
        let pats: Vec<String> = d["patterns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        let m = classify::deny_match(
            &pats,
            d["kind"].as_str().unwrap(),
            d["detail"].as_str().unwrap(),
        );
        assert_eq!(m.map(|s| s.as_str()), d["match"].as_str(), "{d}");
    }
}

fn approver(name: &str) -> (Approver, SigningKey, KemKey) {
    let s = SigningKey::generate().unwrap();
    let k = KemKey::generate().unwrap();
    (
        Approver {
            name: name.into(),
            sig_key: s.public(),
            kem_key: k.public().unwrap(),
        },
        s,
        k,
    )
}

fn sign(hub: &SigningKey, p: &Policy) -> Signed {
    let body = p.to_body();
    Signed {
        sig: hub.sign(&policy_message(body.as_bytes())).unwrap(),
        body,
        cosigs: vec![],
    }
}

#[test]
fn classification_follows_the_hubs_order() {
    let mut p = Policy {
        version: 1,
        e2e: "strict".into(),
        ..Default::default()
    };
    let exec = |cmd: &str| op_of("POST", "/exec", json!({"cmd": cmd}).to_string().as_bytes());
    assert_eq!(classify(&p, &exec("uname -a"), "linux").tier, Tier::Change);
    assert_eq!(
        classify(&p, &exec("reboot"), "linux").tier,
        Tier::Privileged
    );
    assert_eq!(
        op_of("POST", "/exec", br#"{"cmd":"x","detach":true}"#).action,
        "launch"
    );
    assert_eq!(
        classify(
            &p,
            &op_of("GET", "/download?path=%2Fetc%2Fhosts", b""),
            "linux"
        )
        .tier,
        Tier::Read
    );
    assert_eq!(
        op_of("GET", "/download?path=%2Fetc%2Fhosts", b"").detail,
        "/etc/hosts"
    );
    assert_eq!(
        classify(&p, &op_of("POST", "/upload?dir=x", b""), "linux").tier,
        Tier::Change
    );
    assert_eq!(
        classify(&p, &op_of("POST", "/update", b""), "linux").tier,
        Tier::Privileged
    );
    assert_eq!(
        classify(&p, &op_of("GET", "/somewhere-new", b""), "linux").tier,
        Tier::Privileged
    );
    // An override, then the deny-list over it.
    p.tiers.insert("exec".into(), "read".into());
    assert_eq!(classify(&p, &exec("reboot"), "linux").tier, Tier::Read);
    p.deny_patterns = vec!["reboot".into()];
    assert_eq!(
        classify(&p, &exec("/sbin/reboot"), "linux").tier,
        Tier::Blocked
    );
    p.deny_actions = vec!["upload".into()];
    assert_eq!(
        classify(&p, &op_of("POST", "/upload", b""), "linux").tier,
        Tier::Blocked
    );
    // A replaced allowlist.
    let mut q = Policy {
        version: 1,
        safe_commands: Some(vec!["uname".into()]),
        ..Default::default()
    };
    assert_eq!(classify(&q, &exec("uname"), "linux").tier, Tier::Change);
    assert_eq!(
        classify(&q, &exec("uptime"), "linux").tier,
        Tier::Privileged
    );
    q.safe_commands = None;
    assert_eq!(classify(&q, &exec("uptime"), "linux").tier, Tier::Change);
}

#[test]
fn a_held_strict_policy_changes_only_with_an_approvers_countersignature() {
    let hub = SigningKey::generate().unwrap();
    let keys = vec![hub.public()];
    let (a, a_sig, _) = approver("alice");
    let audit = KemKey::generate().unwrap();
    let p1 = Policy {
        org: "h".into(),
        version: 1,
        e2e: "strict".into(),
        approvers: vec![a.clone()],
        audit_key: Some(audit.public().unwrap()),
        issued: 5,
        ..Default::default()
    };
    let s1 = sign(&hub, &p1);
    // The body survives a round trip, and the wire form too.
    assert_eq!(Policy::from_body(&s1.body).unwrap(), p1);
    assert_eq!(Signed::from_json(&s1.to_json()).unwrap(), s1);
    // First sight: the hub's signature is enough. Another hub's is not.
    assert_eq!(
        accept(None, &s1, &keys).unwrap(),
        Update::Newer(Box::new(p1.clone()))
    );
    assert_eq!(
        accept(None, &s1, &[SigningKey::generate().unwrap().public()]),
        Err(GovError::BadSignature)
    );
    assert_eq!(
        accept(Some((&p1, &s1.body)), &s1, &keys).unwrap(),
        Update::Same
    );
    // The hub alone cannot leave strict mode, or lower a tier.
    let mut p2 = p1.clone();
    p2.version = 2;
    p2.e2e = "hub-readable".into();
    let mut s2 = sign(&hub, &p2);
    assert_eq!(
        accept(Some((&p1, &s1.body)), &s2, &keys),
        Err(GovError::NeedsCosign)
    );
    // A countersignature by someone the held policy does not name does not count.
    let (_, mallory, _) = approver("alice");
    s2.cosigs.push((
        "alice".into(),
        mallory.sign(&cosign_message(s2.body.as_bytes())).unwrap(),
    ));
    assert_eq!(
        accept(Some((&p1, &s1.body)), &s2, &keys),
        Err(GovError::NeedsCosign)
    );
    s2.cosigs.push((
        "alice".into(),
        a_sig.sign(&cosign_message(s2.body.as_bytes())).unwrap(),
    ));
    assert_eq!(
        accept(Some((&p1, &s1.body)), &s2, &keys).unwrap(),
        Update::Newer(Box::new(p2.clone()))
    );
    // Never back to an older version, nor a different body under the held version.
    assert_eq!(
        accept(Some((&p2, &s2.body)), &s1, &keys),
        Err(GovError::Rollback {
            held: 2,
            offered: 1
        })
    );
    let mut p2b = p2.clone();
    p2b.issued = 9;
    assert!(matches!(
        accept(Some((&p2, &s2.body)), &sign(&hub, &p2b), &keys),
        Err(GovError::Malformed(_))
    ));
    // Out of strict, the hub's signature is enough again.
    let mut p3 = p2.clone();
    p3.version = 3;
    p3.tiers.insert("exec".into(), "read".into());
    assert!(matches!(
        accept(Some((&p2, &s2.body)), &sign(&hub, &p3), &keys),
        Ok(Update::Newer(_))
    ));
    // A strict policy with no approver is refused.
    let none = Policy {
        version: 1,
        e2e: "strict".into(),
        ..Default::default()
    };
    assert!(matches!(
        Policy::from_body(&none.to_body()),
        Err(GovError::Malformed(_))
    ));
}

#[test]
fn an_approval_is_good_for_exactly_one_request() {
    let dev = SigningKey::generate().unwrap();
    let (a, a_sig, a_kem) = approver("alice");
    let (b, _, b_kem) = approver("bob");
    let p = Policy {
        version: 4,
        e2e: "strict".into(),
        approvers: vec![a.clone(), b],
        ..Default::default()
    };
    let body = br#"{"cmd":"reboot"}"#;
    let exact = Exact {
        method: "POST",
        path: "/exec",
        body,
    };
    let (meta, req) = approval::make(
        &dev,
        &p,
        "hc-1",
        "claude",
        "ctl-fp",
        "exec",
        &exact,
        "reboot",
        "needs approval",
        100,
    )
    .unwrap();
    assert_eq!(meta.policy_version, 4);
    assert!(req.signed_by(&dev.public()));
    assert_eq!(approval::Request::from_json(&req.to_json()).unwrap(), req);
    // Each approver opens their own sealed copy; the meta says nothing of the command.
    assert!(!req.meta.contains("reboot"));
    let d = approval::open(&req, &a_kem, &req.sealed[0].1).unwrap();
    assert_eq!(
        (d.method.as_str(), d.path.as_str(), d.detail.as_str()),
        ("POST", "/exec", "reboot")
    );
    assert!(approval::open(&req, &b_kem, &req.sealed[1].1).is_ok());
    assert!(approval::open(&req, &a_kem, &req.sealed[1].1).is_err());

    let yes = Decision::sign(&a_sig, "alice", &meta, true, 110).unwrap();
    assert_eq!(Decision::from_json(&yes.to_json()).unwrap(), yes);
    let h = approval::grant_header(&req, &yes);
    let check = |h: &str, ctl: &str, ex: &Exact, now: u64| {
        approval::check(h, &p, &dev.public(), "hc-1", ctl, "exec", ex, now)
    };
    assert_eq!(check(&h, "ctl-fp", &exact, 120).unwrap().id, meta.id);
    // Another command, another controller, another device, too late: no.
    let other = Exact {
        method: "POST",
        path: "/exec",
        body: br#"{"cmd":"reboot -f"}"#,
    };
    assert!(check(&h, "ctl-fp", &other, 120)
        .unwrap_err()
        .contains("different request"));
    assert!(check(&h, "other-fp", &exact, 120)
        .unwrap_err()
        .contains("another controller"));
    assert!(
        approval::check(&h, &p, &dev.public(), "hc-2", "ctl-fp", "exec", &exact, 120)
            .unwrap_err()
            .contains("another device")
    );
    assert!(check(&h, "ctl-fp", &exact, 100 + approval::TTL_SECS + 1)
        .unwrap_err()
        .contains("expired"));
    // A request the device did not make.
    let other_dev = SigningKey::generate().unwrap();
    assert!(approval::check(
        &h,
        &p,
        &other_dev.public(),
        "hc-1",
        "ctl-fp",
        "exec",
        &exact,
        120
    )
    .is_err());
    // A decision by someone who is not an approver, or a denial.
    let (_, eve, _) = approver("eve");
    let by_eve = Decision::sign(&eve, "eve", &meta, true, 110).unwrap();
    assert!(check(
        &approval::grant_header(&req, &by_eve),
        "ctl-fp",
        &exact,
        120
    )
    .unwrap_err()
    .contains("not an approver"));
    let forged = Decision::sign(&eve, "alice", &meta, true, 110).unwrap();
    assert!(check(
        &approval::grant_header(&req, &forged),
        "ctl-fp",
        &exact,
        120
    )
    .unwrap_err()
    .contains("not signed"));
    let no = Decision::sign(&a_sig, "alice", &meta, false, 110).unwrap();
    assert!(
        check(&approval::grant_header(&req, &no), "ctl-fp", &exact, 120)
            .unwrap_err()
            .contains("denied")
    );
}

#[test]
fn the_audit_chain_shows_a_removed_or_changed_record() {
    let dev = SigningKey::generate().unwrap();
    let audit_key = KemKey::generate().unwrap();
    let mut c = Chain::default();
    let mut recs = Vec::new();
    for i in 0..4u64 {
        let e = Entry {
            ts: 10 + i,
            device: "hc-1",
            actor: "claude",
            ctl_fp: "fp",
            op: "exec",
            tier: "change",
            outcome: "ran",
            approval_id: "",
            policy_version: 1,
        };
        recs.push(
            c.append(
                &dev,
                Some(&audit_key.public().unwrap()),
                &e,
                &json!({"detail": format!("cmd {i}"), "exit_code": 0}),
            )
            .unwrap(),
        );
    }
    let key = dev.public();
    let end = audit::verify(&recs, &key, "hc-1", &Chain::default()).unwrap();
    assert_eq!(end, c);
    // In two batches, the second continuing the first.
    let mid = audit::verify(&recs[..2], &key, "hc-1", &Chain::default()).unwrap();
    assert_eq!(audit::verify(&recs[2..], &key, "hc-1", &mid).unwrap(), c);
    assert_eq!(Chain::after(recs.last()), c);
    // The plain half says nothing of the command; the audit key opens the sealed half.
    assert!(!recs[1].plain.contains("cmd 1"));
    assert_eq!(recs[1].open(&audit_key).unwrap()["detail"], "cmd 1");
    assert!(recs[1].open(&KemKey::generate().unwrap()).is_err());
    // Removed, reordered, changed, swapped sealed half, another device's key.
    let mut gap = recs.clone();
    gap.remove(1);
    assert!(audit::verify(&gap, &key, "hc-1", &Chain::default())
        .unwrap_err()
        .1
        .contains("gap"));
    let mut swapped = recs.clone();
    swapped.swap(1, 2);
    assert!(audit::verify(&swapped, &key, "hc-1", &Chain::default()).is_err());
    let mut changed = recs.clone();
    changed[2].plain = changed[2].plain.replace("\"ran\"", "\"refused\"");
    assert_eq!(
        audit::verify(&changed, &key, "hc-1", &Chain::default()).unwrap_err(),
        (2, "bad signature".into())
    );
    let mut resealed = recs.clone();
    resealed[3].sealed = recs[2].sealed.clone();
    assert!(audit::verify(&resealed, &key, "hc-1", &Chain::default())
        .unwrap_err()
        .1
        .contains("sealed half"));
    assert!(audit::verify(
        &recs,
        &SigningKey::generate().unwrap().public(),
        "hc-1",
        &Chain::default()
    )
    .is_err());
    assert!(audit::verify(&recs, &key, "hc-2", &Chain::default()).is_err());
    // Without an audit key the sealed half is empty, and still chained and signed.
    let mut c2 = Chain::default();
    let e = Entry {
        ts: 1,
        device: "hc-1",
        actor: "",
        ctl_fp: "fp",
        op: "download",
        tier: "read",
        outcome: "ran",
        approval_id: "",
        policy_version: 1,
    };
    let r = c2.append(&dev, None, &e, &json!({})).unwrap();
    assert!(r.sealed.is_empty());
    assert_eq!(audit::Record::from_json(&r.to_json()).unwrap(), r);
    assert!(audit::verify(&[r], &key, "hc-1", &Chain::default()).is_ok());
}

#[test]
fn a_tokens_own_tier_comes_before_the_global_one() {
    let mut p = Policy {
        version: 1,
        ..Default::default()
    };
    p.tiers.insert("download".into(), "change".into());
    p.token_tiers
        .entry("mtk_tight".into())
        .or_default()
        .insert("download".into(), "privileged".into());
    let p = Policy::from_body(&p.to_body()).unwrap();
    let op = crate::classify::op_of("GET", "/list?path=/tmp", b"");
    let as_ = |t: &str| crate::classify::classify_as(&p, t, &op, "linux").tier;
    assert_eq!(as_("mtk_tight"), crate::classify::Tier::Privileged);
    assert_eq!(as_("mtk_other"), crate::classify::Tier::Change);
    assert_eq!(as_(""), crate::classify::Tier::Change);
    // Without per-token tiers the body is what it was (an older device verifies the same bytes).
    assert!(!Policy {
        version: 1,
        ..Default::default()
    }
    .to_body()
    .contains("token_tiers"));
}
