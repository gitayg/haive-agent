// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! What the KVM appliance (kvm-appliance/) tells the hub about itself.
//!
//! The appliance runs this same agent for enrolment, updates and network discovery; its console
//! (kvmgw) is a separate service on the same board. An agent that finds the appliance's settings
//! file reports `kvm`: where the console is, whether the target's screen reaches it and whether
//! the target sees the USB keyboard. Nothing secret: the console's access token stays on the board.

use std::path::Path;
use std::time::Duration;

use serde_json::{json, Value};

const ENV_FILE: &str = "/etc/kvm/gateway.env";
const UDC_DIR: &str = "/sys/class/udc";

/// `None` on anything that is not the appliance.
pub fn report() -> Option<Value> {
    report_from(Path::new(ENV_FILE), Path::new(UDC_DIR), &crate::discovery::local_ip())
}

fn report_from(env: &Path, udc: &Path, ip: &str) -> Option<Value> {
    let port = port_of(&std::fs::read_to_string(env).ok()?);
    let mut v = json!({"port": port, "ip": ip, "usb": usb_attached(udc)});
    let health = ureq::get(&format!("http://127.0.0.1:{port}/api/health"))
        .timeout(Duration::from_secs(2))
        .call()
        .ok()
        .and_then(|r| r.into_json::<Value>().ok());
    v["console"] = json!(health.is_some());
    if let Some(s) = health.as_ref().and_then(|h| h.pointer("/video/signal")).and_then(Value::as_bool) {
        v["signal"] = json!(s);
    }
    Some(v)
}

fn port_of(env: &str) -> u16 {
    env.lines()
        .filter_map(|l| l.trim().strip_prefix("KVM_HTTP_PORT="))
        .filter_map(|v| v.trim().trim_matches('"').parse().ok())
        .next_back()
        .unwrap_or(8080)
}

/// The kernel says `configured` once the computer at the other end of the cable has set the device up.
fn usb_attached(udc: &Path) -> bool {
    std::fs::read_dir(udc)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| std::fs::read_to_string(e.path().join("state")).is_ok_and(|s| s.trim() == "configured"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_from_the_settings_file() {
        assert_eq!(port_of("KVM_VIDEO_FPS=30\nKVM_HTTP_PORT=9000\n"), 9000);
        assert_eq!(port_of("#KVM_HTTP_PORT=1\nKVM_HTTP_PORT=x\n"), 8080);
    }

    #[test]
    fn reports_only_on_the_appliance_and_reads_console_and_usb() {
        let d = std::env::temp_dir().join(format!("itai-kvm-{}", std::process::id()));
        let udc = d.join("udc/fcc00000.usb");
        std::fs::create_dir_all(&udc).unwrap();
        assert!(report_from(&d.join("none"), &d.join("udc"), "10.0.0.2").is_none());

        let srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = srv.server_addr().to_ip().unwrap().port();
        let t = std::thread::spawn(move || {
            let r = srv.recv().unwrap();
            assert_eq!(r.url(), "/api/health");
            r.respond(tiny_http::Response::from_string(r#"{"ok":true,"video":{"signal":true}}"#)).unwrap();
        });
        let env = d.join("gateway.env");
        std::fs::write(&env, format!("KVM_HTTP_PORT={port}\nKVM_AUTH_TOKEN=secret\n")).unwrap();
        std::fs::write(udc.join("state"), "configured\n").unwrap();
        let v = report_from(&env, &d.join("udc"), "10.0.0.2").unwrap();
        t.join().unwrap();
        assert_eq!(v, json!({"port": port, "ip": "10.0.0.2", "usb": true, "console": true, "signal": true}));
        assert!(!v.to_string().contains("secret"));

        std::fs::write(udc.join("state"), "not attached\n").unwrap();
        let v = report_from(&env, &d.join("udc"), "10.0.0.2").unwrap();
        assert_eq!((v["console"].as_bool(), v["usb"].as_bool()), (Some(false), Some(false)));
        let _ = std::fs::remove_dir_all(&d);
    }
}
