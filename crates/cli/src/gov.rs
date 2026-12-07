// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Strict governance from the command line (docs/PQ-CHANNEL.md section 6; docs/SOC2-CONTROLS.md).
//
//   itai approvals keygen --name <you>   make an approver's keys; prints what the admin registers
//   itai approvals list [--all]          requests waiting for an approver (metadata only)
//   itai approvals show <id>             open the sealed request with your key
//   itai approvals approve|deny <id>     sign a decision; the device checks it
//   itai audit keygen                    make the org's audit key; prints what the admin registers
//   itai audit export <device> [--decrypt] [--key FILE]
//                                        the device's records, chain and signatures checked
//   itai policy show                     the signed policy, checked against the hub's key
//   itai policy sign                     countersign it (needed to change a strict policy)
//
// The private keys stay in ~/.it-ai (0600): approver-mldsa.key, approver-mlkem.key, audit-mlkem.key.
// The hub never holds them, so it cannot read a sealed request or an audit record, and cannot make
// a decision a device will take.

use std::path::{Path, PathBuf};

use clap::Subcommand;
use it_ai_crypto::pq::{KemKey, SigningKey};
use it_ai_direct::Controller;
use it_ai_gov::approval::{self, Decision, Meta, Request};
use it_ai_gov::audit::{self, Chain, Record};
use it_ai_gov::policy::{self, Signed};

type R = Result<(), Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum ApprovalsCmd {
    /// make this approver's ML-DSA-65 and ML-KEM-768 keys
    Keygen {
        #[arg(long)]
        name: String,
    },
    /// approval requests waiting for a decision
    List {
        /// decided ones too
        #[arg(long)]
        all: bool,
    },
    /// open a sealed request with your key
    Show { id: String },
    /// approve a request (signed with your key)
    Approve { id: String },
    /// deny a request (signed with your key)
    Deny { id: String },
}

#[derive(Subcommand)]
pub enum AuditCmd {
    /// make the org's ML-KEM-768 audit key
    Keygen,
    /// a device's audit records, with the chain and signatures checked
    Export {
        device: String,
        /// open the sealed halves with the audit key
        #[arg(long)]
        decrypt: bool,
        /// the audit key (default ~/.it-ai/audit-mlkem.key)
        #[arg(long)]
        key: Option<String>,
        /// write JSON lines here instead of stdout
        #[arg(long)]
        out: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum PolicyCmd {
    /// the hub's signed policy, checked against the hub's key
    Show,
    /// countersign the current policy as an approver
    Sign,
}

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default()
        .join(".it-ai")
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct ApproverKeys {
    name: String,
    sig: SigningKey,
    kem: KemKey,
}

fn approver_keys() -> Result<ApproverKeys, String> {
    let d = home();
    let hint = "no approver keys here: run `itai approvals keygen --name <you>` and have an admin register the printed keys";
    let name = std::fs::read_to_string(d.join("approver-name"))
        .map_err(|_| hint)?
        .trim()
        .to_string();
    let sig =
        SigningKey::from_pkcs8(&std::fs::read(d.join("approver-mldsa.key")).map_err(|_| hint)?)
            .map_err(|e| e.to_string())?;
    let kem = KemKey::from_bytes(&std::fs::read(d.join("approver-mlkem.key")).map_err(|_| hint)?)
        .map_err(|e| e.to_string())?;
    Ok(ApproverKeys { name, sig, kem })
}

async fn get(ctl: &Controller, action: &str, query: &str) -> Result<serde_json::Value, String> {
    let v: serde_json::Value = ctl
        .client()
        .get(ctl.hub_url(action, query))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        return Err(v
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("the hub refused")
            .to_string());
    }
    Ok(v)
}

async fn post(
    ctl: &Controller,
    action: &str,
    body: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let v: serde_json::Value = ctl
        .client()
        .post(ctl.hub_url(action, ""))
        .json(&body)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if v.get("ok").and_then(|x| x.as_bool()) != Some(true) {
        return Err(v
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("the hub refused")
            .to_string());
    }
    Ok(v)
}

fn when(t: u64) -> String {
    let n = now();
    if t > n {
        format!("in {}m", (t - n) / 60)
    } else {
        format!("{}m ago", (n - t) / 60)
    }
}

pub async fn approvals(ctl: &Controller, cmd: &ApprovalsCmd) -> R {
    match cmd {
        ApprovalsCmd::Keygen { name } => {
            let d = home();
            if name.trim().is_empty() || name.chars().any(|c| c.is_control()) {
                return Err("give a plain --name".into());
            }
            let sig = SigningKey::generate().map_err(|e| e.to_string())?;
            let kem = KemKey::generate().map_err(|e| e.to_string())?;
            write_private(
                &d.join("approver-mldsa.key"),
                &sig.to_pkcs8().map_err(|e| e.to_string())?,
            )
            .map_err(|e| {
                format!(
                    "{}: {e} (keys exist already?)",
                    d.join("approver-mldsa.key").display()
                )
            })?;
            write_private(
                &d.join("approver-mlkem.key"),
                &kem.to_bytes().map_err(|e| e.to_string())?,
            )?;
            write_private(&d.join("approver-name"), name.trim().as_bytes())?;
            eprintln!("Approver keys for '{}' are in {} (0600). Have an admin add this to the policy's approvers:", name.trim(), d.display());
            println!(
                "{}",
                serde_json::json!({"name": name.trim(), "sig_key": it_ai_crypto::hex(&sig.public()), "kem_key": it_ai_crypto::hex(&kem.public().map_err(|e| e.to_string())?)})
            );
            Ok(())
        }
        ApprovalsCmd::List { all } => {
            let v = get(
                ctl,
                "gov/approvals",
                if *all { "status=all" } else { "status=pending" },
            )
            .await?;
            let list = v["approvals"].as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("no approval requests{}", if *all { "" } else { " waiting" });
            }
            for a in list {
                let s = |k: &str| a.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                println!(
                    "{}  {:10} {:20} {:10} by {:16} filed {}  expires {}",
                    s("id"),
                    s("status"),
                    s("device_name"),
                    s("op"),
                    s("actor"),
                    when(a["created"].as_u64().unwrap_or(0)),
                    when(a["expires"].as_u64().unwrap_or(0))
                );
            }
            Ok(())
        }
        ApprovalsCmd::Show { id } => {
            let (req, meta, detail, _) = open(ctl, id).await?;
            print_request(&req, &meta, &detail);
            Ok(())
        }
        ApprovalsCmd::Approve { id } | ApprovalsCmd::Deny { id } => {
            let approve = matches!(cmd, ApprovalsCmd::Approve { .. });
            let (req, meta, detail, keys) = open(ctl, id).await?;
            print_request(&req, &meta, &detail);
            if now() > meta.expires {
                return Err(format!("approval {id} has expired").into());
            }
            let d = Decision::sign(&keys.sig, &keys.name, &meta, approve, now())?;
            post(
                ctl,
                "gov/approvals/decide",
                serde_json::json!({"id": id, "decision": d.to_json()}),
            )
            .await?;
            println!(
                "{} {id} as {}",
                if approve { "approved" } else { "denied" },
                keys.name
            );
            Ok(())
        }
    }
}

fn print_request(req: &Request, meta: &Meta, d: &approval::Detail) {
    let _ = req;
    println!("approval   {}", meta.id);
    println!("device     {}", meta.device);
    println!(
        "requested  by {} (controller key {}), {}",
        if meta.actor.is_empty() {
            "?"
        } else {
            &meta.actor
        },
        meta.ctl_fp,
        when(meta.created)
    );
    println!("expires    {}", when(meta.expires));
    println!(
        "action     {}  (policy version {})",
        meta.op, meta.policy_version
    );
    println!("request    {} {}", d.method, d.path);
    if !d.detail.is_empty() {
        println!("detail     {}", d.detail);
    }
    println!("body       sha256 {}", d.body_sha256);
    println!("why held   {}", d.reason);
}

/// Fetch approval `id`, check the device signed it, and open this approver's sealed copy.
async fn open(
    ctl: &Controller,
    id: &str,
) -> Result<(Request, Meta, approval::Detail, ApproverKeys), String> {
    let keys = approver_keys()?;
    let v = ctl.gov_approval(id).await?;
    let req = Request::from_json(&v["request"]).ok_or("the hub returned a malformed request")?;
    let meta = Meta::from_body(&req.meta).ok_or("malformed request")?;
    if meta.id != id {
        return Err("the hub returned another request".into());
    }
    let target = format!("relay://{}", meta.device);
    match ctl.device_key(&target).await? {
        Some(k) if req.signed_by(&k) => {}
        Some(_) => {
            return Err(format!(
                "approval {id} is not signed by {}'s key; refusing",
                meta.device
            ))
        }
        None => return Err(format!(
            "{} has no end-to-end key this controller trusts; cannot check who made the request",
            meta.device
        )),
    }
    let blob = req
        .sealed
        .iter()
        .find(|(n, _)| *n == keys.name)
        .map(|(_, b)| b.clone())
        .ok_or_else(|| format!("approval {id} is not sealed to '{}'", keys.name))?;
    let detail = approval::open(&req, &keys.kem, &blob)?;
    Ok((req, meta, detail, keys))
}

pub async fn audit_cmd(ctl: &Controller, cmd: &AuditCmd) -> R {
    match cmd {
        AuditCmd::Keygen => {
            let p = home().join("audit-mlkem.key");
            let k = KemKey::generate().map_err(|e| e.to_string())?;
            write_private(&p, &k.to_bytes().map_err(|e| e.to_string())?)
                .map_err(|e| format!("{}: {e} (a key exists already?)", p.display()))?;
            eprintln!("The org audit key is in {} (0600). Keep a copy offline. Have an admin set this as the policy's audit_key:", p.display());
            println!(
                "{}",
                it_ai_crypto::hex(&k.public().map_err(|e| e.to_string())?)
            );
            Ok(())
        }
        AuditCmd::Export {
            device,
            decrypt,
            key,
            out,
        } => {
            let target = ctl.resolve(device).await?;
            let dev_key = ctl
                .device_key(&target)
                .await?
                .ok_or_else(|| format!("{device} has no end-to-end key this controller trusts"))?;
            let rid = target
                .strip_prefix("relay://")
                .unwrap_or(&target)
                .to_string();
            let akey = if *decrypt {
                let p = key
                    .clone()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| home().join("audit-mlkem.key"));
                Some(
                    KemKey::from_bytes(
                        &std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?,
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let mut records = Vec::new();
            let mut after = 0u64;
            loop {
                let v = get(
                    ctl,
                    "gov/audit",
                    &format!("device={}&after={after}", it_ai_direct::op::urlencode(&rid)),
                )
                .await?;
                let batch: Vec<Record> = v["records"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter_map(Record::from_json)
                    .collect();
                if batch.is_empty() {
                    break;
                }
                after = batch.last().map(|r| r.seq()).unwrap_or(after);
                records.extend(batch);
                if !v.get("more").and_then(|x| x.as_bool()).unwrap_or(false) {
                    break;
                }
            }
            let checked = audit::verify(&records, &dev_key, &rid, &Chain::default());
            let mut w: Box<dyn std::io::Write> = match out {
                Some(p) => Box::new(std::fs::File::create(p)?),
                None => Box::new(std::io::stdout()),
            };
            for r in &records {
                let mut line = serde_json::json!({"record": r.fields(), "sig": it_ai_crypto::hex(&r.sig), "sealed": it_ai_crypto::hex(&r.sealed)});
                if let Some(k) = &akey {
                    line["detail"] = r
                        .open(k)
                        .unwrap_or_else(|e| serde_json::json!({"error": e}));
                }
                writeln!(w, "{line}")?;
            }
            match checked {
                Ok(c) => {
                    eprintln!("{} records from {device}: every signature verifies and the chain is unbroken (last record {}).", records.len(), c.seq);
                    Ok(())
                }
                Err((i, why)) => Err(format!(
                    "{device}'s audit chain is broken at record {} of {}: {why}",
                    i + 1,
                    records.len()
                )
                .into()),
            }
        }
    }
}

pub async fn policy_cmd(ctl: &Controller, cmd: &PolicyCmd) -> R {
    let v = get(ctl, "gov/policy", "").await?;
    let Some(sv) = v.get("signed").filter(|s| !s.is_null()) else {
        println!("the hub publishes no signed policy (strict governance is off)");
        return Ok(());
    };
    let signed = Signed::from_json(sv)?;
    let hub_key = ctl
        .hub_mldsa_key()
        .await
        .ok_or("the hub has no ML-DSA-65 key (hub 3.45.0+)")?;
    let p = signed.open(&[hub_key])?;
    match cmd {
        PolicyCmd::Show => {
            let body: serde_json::Value = serde_json::from_str(&signed.body)?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            eprintln!(
                "policy version {} ({}): the hub's signature verifies; countersigned by {}",
                p.version,
                p.e2e,
                if signed.cosigs.is_empty() {
                    "no approver".to_string()
                } else {
                    signed
                        .cosigs
                        .iter()
                        .map(|(n, _)| n.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            Ok(())
        }
        PolicyCmd::Sign => {
            let keys = approver_keys()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::from_str::<serde_json::Value>(
                    &signed.body
                )?)?
            );
            let sig = keys
                .sig
                .sign(&policy::cosign_message(signed.body.as_bytes()))
                .map_err(|e| e.to_string())?;
            post(ctl, "gov/policy/cosign", serde_json::json!({"version": p.version, "approver": keys.name, "sig": it_ai_crypto::hex(&sig)})).await?;
            println!(
                "countersigned policy version {} as {}",
                p.version, keys.name
            );
            Ok(())
        }
    }
}
