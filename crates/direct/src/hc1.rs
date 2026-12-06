// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The hub URL a controller (the MCP, `itai`) should use: the hub itself, or a loopback HC1
// forwarder in front of it (docs/PQ-CHANNEL.md section 3), per `HIVE_PQ`.

use it_ai_hc1::{front, Client, Front, Mode, Pins};

/// Decide once, at startup (rules: `it_ai_hc1::front`). `kind` is `mcp` or `cli`; `cafile` is
/// `HAIVE_CAFILE`. Notices go to stderr only for the MCP (its log); `itai` prints only
/// refusals, its stderr being the user's.
pub fn hub_url(hub: &str, kind: &str, cafile: Option<&str>) -> Result<String, String> {
    hub_url_with(hub, kind, cafile, Mode::from_env(), Pins::from_env(None))
}

pub fn hub_url_with(hub: &str, kind: &str, cafile: Option<&str>, mode: Mode, pins: Pins) -> Result<String, String> {
    let hub = hub.trim_end_matches('/').to_string();
    let pinned = pins.get(&hub).is_some();
    let ca = cafile.and_then(|f| std::fs::read(f).ok());
    let client = Client::new(&hub, kind, pins, ca.as_deref());
    let note = |m: String| {
        if kind != "cli" {
            eprintln!("{m}");
        }
    };
    match front(client, mode, pinned, &note)? {
        Front::Plain => Ok(hub),
        Front::Channel(f) => {
            let url = f.url().to_string();
            // Lives as long as the process.
            std::mem::forget(f);
            Ok(url)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old_hub() -> String {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let url = format!("http://{}", server.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            while let Ok(r) = server.recv() {
                let _ = r.respond(tiny_http::Response::from_string("not found").with_status_code(404));
            }
        });
        url
    }

    fn pins_file(entries: serde_json::Value) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("hc1-direct-{}", it_ai_crypto::hex(&it_ai_crypto::random_bytes::<8>().unwrap())));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("hub-keys.json");
        std::fs::write(&f, entries.to_string()).unwrap();
        f
    }

    #[test]
    fn an_older_hub_falls_back_only_while_nothing_is_pinned() {
        let hub = old_hub();
        let fresh = Pins::new(None, Some(pins_file(serde_json::json!({}))));
        assert_eq!(hub_url_with(&hub, "cli", None, Mode::Prefer, fresh).unwrap(), hub);
        let pinned = Pins::new(None, Some(pins_file(serde_json::json!({ hub.clone(): "aaaa:bbbb" }))));
        assert!(hub_url_with(&hub, "cli", None, Mode::Prefer, pinned).unwrap_err().contains("downgrade"));
        let fresh = Pins::new(None, Some(pins_file(serde_json::json!({}))));
        assert!(hub_url_with(&hub, "cli", None, Mode::Require, fresh).is_err());
        assert_eq!(hub_url_with(&hub, "cli", None, Mode::Off, Pins::new(None, None)).unwrap(), hub);
    }
}
