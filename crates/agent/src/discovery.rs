// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Resolve the Mac hub by its Bonjour id and (re)register this agent every 15s.
use std::net::UdpSocket;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};

const HUB_SERVICE: &str = "_rmtscrn._tcp.local.";

pub fn local_ip() -> String {
    UdpSocket::bind("0.0.0.0:0")
        .ok()
        .and_then(|s| {
            s.connect("8.8.8.8:80").ok()?;
            Some(s.local_addr().ok()?.ip().to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

// `primary` is the hub target: a direct IP / host:port, OR a Bonjour Mac ID.
// `fallback_id` is an optional Mac ID used for mDNS when `primary` is an IP that
// can't be reached — so the agent supports IP, ID, or both (IP first, ID fallback).
// `tok` is sent as `/register?tok=`: hub 3.24.0+ refuses a registration without an
// enrollment token (the device is that owner's) or the hub's relay token.
pub fn register_loop(primary: String, fallback_id: Option<String>, name: String, port: u16, scheme: &'static str, info: serde_json::Value, tok: Option<String>) {
    let mut enrolled = false;
    loop {
        // Merge freshly-sampled CPU load + free RAM into the static sysinfo each cycle.
        let mut payload = info.clone();
        if let (Some(obj), Some(metrics)) = (payload.as_object_mut(), crate::live_metrics().as_object()) {
            for (k, v) in metrics {
                obj.insert(k.clone(), v.clone());
            }
        }
        let mut ok = false;
        if let Some((ip, hport)) = direct_addr(&primary) {
            ok = post_register(&ip, hport, &name, port, scheme, &payload, tok.as_deref());
        }
        if !ok {
            let id = if direct_addr(&primary).is_some() {
                fallback_id.as_deref()
            } else {
                Some(primary.as_str())
            };
            if let Some(id) = id {
                if let Some((ip, hport)) = mdns_resolve(id) {
                    ok = post_register(&ip, hport, &name, port, scheme, &payload, tok.as_deref());
                }
            }
        }
        if ok && !enrolled {
            enrolled = true;
            println!("ready");
        }
        std::thread::sleep(Duration::from_secs(15));
    }
}

fn post_register(hub_ip: &str, hub_port: u16, name: &str, port: u16, scheme: &'static str, info: &serde_json::Value, tok: Option<&str>) -> bool {
    let url = format!("http://{hub_ip}:{hub_port}/register");
    let mut body = serde_json::json!({
        "name": name, "ip": local_ip(), "port": port, "scheme": scheme
    });
    if let (Some(obj), Some(extra)) = (body.as_object_mut(), info.as_object()) {
        for (k, v) in extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    let mut req = ureq::post(&url);
    if let Some(t) = tok {
        req = req.query("tok", t);
    }
    match req.send_json(body) {
        Ok(_) => {
            crate::monitor::hub_contact();
            true
        }
        Err(ureq::Error::Status(st @ (401 | 403), _)) => {
            static TOLD: std::sync::Once = std::sync::Once::new();
            TOLD.call_once(|| {
                eprintln!("hub refused /register ({st}): pass --relay-token htok_… (or set HIVE_RELAY_TOKEN) — mint one from the hub dashboard's \"Register a device\" panel");
            });
            false
        }
        Err(_) => false,
    }
}

fn direct_addr(target: &str) -> Option<(String, u16)> {
    if let Some((host, port)) = target.rsplit_once(':') {
        if let Ok(p) = port.parse::<u16>() {
            return Some((host.to_string(), p));
        }
    }
    if target.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
        return Some((target.to_string(), 8770));
    }
    None
}

fn mdns_resolve(mac_id: &str) -> Option<(String, u16)> {
    let mdns = ServiceDaemon::new().ok()?;
    let rx = mdns.browse(HUB_SERVICE).ok()?;
    let prefix = format!("{mac_id}.");
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut found = None;
    while Instant::now() < deadline {
        if let Ok(ServiceEvent::ServiceResolved(info)) = rx.recv_timeout(Duration::from_secs(1)) {
            if info.get_fullname().starts_with(&prefix) {
                if let Some(ip) = info.get_addresses().iter().next() {
                    found = Some((ip.to_string(), info.get_port()));
                    break;
                }
            }
        }
    }
    let _ = mdns.shutdown();
    found
}

fn resolve_hub(primary: &str, fallback_id: &Option<String>) -> Option<(String, u16)> {
    if let Some(addr) = direct_addr(primary) {
        return Some(addr);
    }
    let id = fallback_id.as_deref().or(Some(primary));
    id.and_then(mdns_resolve)
}

/// Every 2 minutes, fetch the agent binary the hub is hosting for this platform;
/// if it differs from the running executable, self-update and restart.
pub fn auto_update_loop(primary: String, fallback_id: Option<String>, asset: String) {
    // IT-AI.app compares nothing here: its signed binary never matches the published
    // one, and writing that one over it would break the app's signature. The hub's
    // version-based /update installs the signed app instead (see `appbundle`).
    if crate::appbundle::running_bundle().is_some() {
        eprintln!("auto-update: running as {}; updates come through the hub's /update", crate::appbundle::APP_NAME);
        return;
    }
    let self_bytes = match std::env::current_exe().ok().and_then(|p| std::fs::read(p).ok()) {
        Some(b) => b,
        None => return,
    };
    let own_hash = crate::updatecheck::sha256_hex(&self_bytes);
    loop {
        std::thread::sleep(Duration::from_secs(120));
        if let Some((ip, port)) = resolve_hub(&primary, &fallback_id) {
            if unchanged_upstream(&format!("http://{ip}:{port}/bin"), &asset, &own_hash) {
                continue;
            }
            // One update at a time: if a hub-pushed /update is running, skip this cycle.
            let Some(slot) = crate::updatelock::try_begin() else { continue };
            let url = format!("http://{ip}:{port}/bin/{asset}");
            // A bare-binary Mac agent moves into the signed app first (see `appbundle::migrate`).
            // Not a FIPS one: IT-AI.app is the default build.
            if cfg!(target_os = "macos") && !it_ai_crypto::FIPS {
                match crate::appbundle::migrate(&url) {
                    Ok(crate::appbundle::Outcome::Installed(_)) => {
                        slot.hold_until_exit();
                        std::thread::sleep(Duration::from_millis(500));
                        std::process::exit(0);
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("auto-update: {e}"),
                }
            }
            if let Some(newb) = download_agent(&url) {
                // Verify a pinned-key signature before self-replacing — the LAN
                // `/bin/` fetch is plaintext HTTP and mDNS-resolved, so the bytes are
                // otherwise trivially MITM/spoofable into a trojan.
                if !newb.is_empty()
                    && newb != self_bytes
                    && crate::updatesig::verify_update(&newb, |sfx| download_agent(&format!("{url}{sfx}"))).is_ok()
                    && crate::http::apply_update(slot, &newb)
                {
                    std::thread::sleep(Duration::from_millis(500));
                    std::process::exit(0);
                }
            }
        }
    }
}

/// Same as `auto_update_loop`, but for relay agents (no LAN mac-id to resolve):
/// pull the binary straight from the relay URL's `/bin/`. `apply_update` self-
/// replaces AND re-execs, so this self-restarts without needing a supervisor.
pub fn auto_update_relay(base: String, asset: String) {
    // IT-AI.app compares nothing here: its signed binary never matches the published
    // one, and writing that one over it would break the app's signature. The hub's
    // version-based /update installs the signed app instead (see `appbundle`).
    if crate::appbundle::running_bundle().is_some() {
        eprintln!("auto-update: running as {}; updates come through the hub's /update", crate::appbundle::APP_NAME);
        return;
    }
    let self_bytes = match std::env::current_exe().ok().and_then(|p| std::fs::read(p).ok()) {
        Some(b) => b,
        None => return,
    };
    let own_hash = crate::updatecheck::sha256_hex(&self_bytes);
    let b = base.trim_end_matches('/').to_string();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(120));
        if unchanged_upstream(&format!("{b}/bin"), &asset, &own_hash) {
            continue;
        }
        // One update at a time: if a hub-pushed /update is running, skip this cycle.
        let Some(slot) = crate::updatelock::try_begin() else { continue };
        let url = format!("{b}/bin/{asset}");
        // A bare-binary Mac agent moves into the signed app first (see `appbundle::migrate`).
        // Not a FIPS one: IT-AI.app is the default build.
        if cfg!(target_os = "macos") && !it_ai_crypto::FIPS {
            match crate::appbundle::migrate(&url) {
                Ok(crate::appbundle::Outcome::Installed(_)) => {
                    slot.hold_until_exit();
                    std::thread::sleep(Duration::from_millis(500));
                    std::process::exit(0);
                }
                Ok(_) => {}
                Err(e) => eprintln!("auto-update: {e}"),
            }
        }
        if let Some(newb) = download_agent(&url) {
            // Require a valid pinned-key signature so a compromised/rogue hub can't
            // trojan the fleet via the auto-update channel.
            if !newb.is_empty()
                && newb != self_bytes
                && crate::updatesig::verify_update(&newb, |sfx| download_agent(&format!("{url}{sfx}"))).is_ok()
                && crate::http::apply_update(slot, &newb)
            {
                std::thread::sleep(Duration::from_millis(500));
                std::process::exit(0);
            }
        }
    });
}

/// True when the hub's published checksum says `asset` is the binary we already
/// run, so the ~10 MB download can be skipped. False when it differs OR the hub
/// publishes nothing usable — the caller then downloads and compares bytes as
/// before, so older hubs keep working.
fn unchanged_upstream(bin_base: &str, asset: &str, own_hash: &str) -> bool {
    let sums = download_agent(&format!("{bin_base}/SHA256SUMS")).map(|b| String::from_utf8_lossy(&b).into_owned());
    crate::updatecheck::is_current(own_hash, sums.as_deref(), asset) == Some(true)
}

fn download_agent(url: &str) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut r = ureq::get(url).call().ok()?.into_reader();
    let mut buf = Vec::new();
    r.read_to_end(&mut buf).ok()?;
    Some(buf)
}
