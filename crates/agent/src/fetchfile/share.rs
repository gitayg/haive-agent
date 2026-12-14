// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Pulling a file shared from another IT-AI instance (agent 3.40.0, `fetch_share`).
//!
//! The share bundle names up to a few LAN addresses of the source device, each with a
//! capability its hub signed for that one file (`/share`), the source hub's CA, and an
//! internet link on the source hub with its secret. The LAN is tried first, trusting only
//! that CA (no system roots), so only the source device can answer; then the link, under
//! the public-only policy, with the secret in a header rather than the URL. Either way the
//! file is kept only if its sha256 is the one the bundle names.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

pub const KEY_HEADER: &str = "X-IT-AI-Share-Key";
const LAN_CONNECT: Duration = Duration::from_secs(3);

#[derive(Clone, Default, Debug)]
pub struct Share {
    /// (`https://<private IPv4>:<port>/share?path=…`, capability)
    pub lan: Vec<(String, String)>,
    /// The source hub's CA (PEM): the only root the LAN leg trusts.
    pub ca: String,
    /// The secret of the internet link, sent as `X-IT-AI-Share-Key`.
    pub key: String,
}

/// From a `/fetch-file` body's `"share"` object.
pub fn parse(v: &serde_json::Value) -> Share {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let lan = v
        .get("lan")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .take(4)
                .filter_map(|e| Some((e.get("url")?.as_str()?.to_string(), e.get("cap")?.as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    Share { lan, ca: s("ca"), key: s("key") }
}

fn private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 10 || (a == 172 && (16..32).contains(&b)) || (a == 192 && b == 168)
}

/// A LAN leg may only be `https://<private IPv4>:<port>/share?path=…`: the agent's share
/// endpoint on a local address, nothing else on the network.
pub fn lan_url_ok(u: &str) -> Result<Url, String> {
    let url = Url::parse(u).map_err(|e| format!("bad LAN url: {e}"))?;
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) if private_v4(ip) => ip,
        _ => return Err("a LAN leg must name a private IPv4 address".into()),
    };
    let _ = ip;
    let only_path = url.query_pairs().count() == 1 && url.query_pairs().all(|(k, _)| k == "path");
    if url.scheme() != "https" || url.path() != "/share" || !only_path || !url.username().is_empty() || url.fragment().is_some() {
        return Err("a LAN leg must be https://<address>:<port>/share?path=…".into());
    }
    Ok(url)
}

/// GET the LAN leg, trusting only `ca`.
pub fn open_lan(u: &str, cap: &str, ca: &str) -> Result<ureq::Response, String> {
    let url = lan_url_ok(u)?;
    let cfg = it_ai_crypto::tls::lan_client_config(ca.as_bytes(), None).ok_or("the source hub's CA does not parse")?;
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(LAN_CONNECT)
        .timeout(super::TIMEOUT)
        .tls_config(Arc::new(cfg))
        .try_proxy_from_env(false)
        .build();
    match agent.get(url.as_str()).set(it_ai_cap::HEADER, cap).call() {
        Ok(r) => Ok(r),
        Err(ureq::Error::Status(code, r)) => Err(format!("{}: HTTP {code} {}", shown(&url), r.into_string().unwrap_or_default().chars().take(120).collect::<String>())),
        Err(ureq::Error::Transport(t)) => Err(format!("{}: {}", shown(&url), t.message().map(str::to_string).unwrap_or_else(|| t.kind().to_string()))),
    }
}

fn shown(u: &Url) -> String {
    format!("{}:{}", u.host_str().unwrap_or(""), u.port().unwrap_or(443))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lan_leg_reaches_only_the_share_endpoint_on_a_private_address() {
        assert!(lan_url_ok("https://192.168.1.20:8765/share?path=%2Ftmp%2Fa").is_ok());
        assert!(lan_url_ok("https://10.0.0.5:8765/share?path=x").is_ok());
        for bad in [
            "http://192.168.1.20:8765/share?path=x",
            "https://8.8.8.8:8765/share?path=x",
            "https://127.0.0.1:8765/share?path=x",
            "https://169.254.1.1:8765/share?path=x",
            "https://router.local:8765/share?path=x",
            "https://192.168.1.20:8765/exec?path=x",
            "https://192.168.1.20:8765/share?path=x&dtok=y",
            "https://u:p@192.168.1.20:8765/share?path=x",
        ] {
            assert!(lan_url_ok(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bundle_keeps_at_most_four_lan_legs() {
        let legs: Vec<_> = (0..9).map(|i| serde_json::json!({"url": format!("https://10.0.0.{i}:8765/share?path=x"), "cap": "c"})).collect();
        let s = parse(&serde_json::json!({"lan": legs, "ca": "pem", "key": "k"}));
        assert_eq!(s.lan.len(), 4);
        assert_eq!((s.ca.as_str(), s.key.as_str()), ("pem", "k"));
    }
}
