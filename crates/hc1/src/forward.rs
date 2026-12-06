// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// A loopback-only HTTP listener that sends every request it gets through HC1 to the hub. Code
// that already talks to the hub keeps building the same URLs, only from `Forwarder::url()`.
// It adds no credential of its own (each request still carries its token), and its path starts
// with a random prefix, so another local process gains nothing by finding the port.

use std::sync::Arc;

use crate::{Client, Request};

pub struct Forwarder {
    base: String,
    hub: String,
}

/// Request headers not forwarded: hop-by-hop, or set again by the hub-side replay.
const DROP: &[&str] = &["host", "content-length", "connection", "transfer-encoding", "keep-alive", "te", "upgrade", "proxy-connection", "accept-encoding"];

impl Forwarder {
    pub fn start(client: Arc<Client>) -> std::io::Result<Forwarder> {
        let server = tiny_http::Server::http("127.0.0.1:0").map_err(|e| std::io::Error::other(e.to_string()))?;
        let port = server.server_addr().to_ip().map(|a| a.port()).unwrap_or(0);
        let secret = it_ai_crypto::random_bytes::<12>().map_err(std::io::Error::other)?;
        let prefix = format!("/hc1-{}", it_ai_crypto::hex(&secret));
        let base = format!("http://127.0.0.1:{port}{prefix}");
        let hub = client.hub().to_string();
        let server = Arc::new(server);
        // Generous: an agent holds one long-poll, plus replies, bodies and part pulls at once.
        for _ in 0..32 {
            let (server, client, prefix, base, hub) = (server.clone(), client.clone(), prefix.clone(), base.clone(), hub.clone());
            std::thread::spawn(move || {
                while let Ok(req) = server.recv() {
                    serve(req, &client, &prefix, &base, &hub);
                }
            });
        }
        Ok(Forwarder { base, hub })
    }

    /// The URL to use in place of the hub's.
    pub fn url(&self) -> &str {
        &self.base
    }

    /// A URL the hub handed out (a part-pull base, a redirect) moved onto the forwarder, so it
    /// goes through the channel too. Anything not on the hub is returned unchanged.
    pub fn rewrite(&self, url: &str) -> String {
        rewrite(url, &self.hub, &self.base)
    }
}

fn rewrite(url: &str, hub: &str, base: &str) -> String {
    match url.strip_prefix(hub) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') => format!("{base}{rest}"),
        _ => url.to_string(),
    }
}

fn serve(mut req: tiny_http::Request, client: &Client, prefix: &str, base: &str, hub: &str) {
    let local = req.remote_addr().map(|a| a.ip().is_loopback()).unwrap_or(false);
    let Some(path) = req.url().strip_prefix(prefix).map(String::from).filter(|p| local && (p.starts_with('/') || p.starts_with('?'))) else {
        let _ = req.respond(tiny_http::Response::from_string("not found").with_status_code(404));
        return;
    };
    let path = if path.starts_with('?') { format!("/{path}") } else { path };
    let mut body = Vec::new();
    let _ = std::io::Read::read_to_end(req.as_reader(), &mut body);
    let headers = req
        .headers()
        .iter()
        .filter(|h| !DROP.iter().any(|d| h.field.equiv(d)))
        .map(|h| (h.field.as_str().to_string(), h.value.as_str().to_string()))
        .collect();
    let call = Request { method: req.method().as_str().to_string(), path, headers, body };
    let resp = match client.call(&call) {
        Ok(r) => r,
        Err(e) => {
            let _ = req.respond(tiny_http::Response::from_string(format!("hc1: {e}")).with_status_code(502));
            return;
        }
    };
    let mut out = tiny_http::Response::from_data(resp.body).with_status_code(resp.status);
    for (k, v) in resp.headers {
        if DROP.iter().any(|d| k.eq_ignore_ascii_case(d)) {
            continue;
        }
        let v = if k.eq_ignore_ascii_case("location") { rewrite(&v, hub, base) } else { v };
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            out.add_header(h);
        }
    }
    let _ = req.respond(out);
}

#[cfg(test)]
mod tests {
    #[test]
    fn rewrites_only_urls_on_the_hub() {
        let (hub, base) = ("https://hub.example/app", "http://127.0.0.1:9/hc1-ab");
        assert_eq!(super::rewrite("https://hub.example/app/xfer/1/parts", hub, base), "http://127.0.0.1:9/hc1-ab/xfer/1/parts");
        assert_eq!(super::rewrite("https://hub.example/app?x=1", hub, base), "http://127.0.0.1:9/hc1-ab?x=1");
        assert_eq!(super::rewrite("https://hub.example/apple/x", hub, base), "https://hub.example/apple/x", "prefix of a longer path segment");
        assert_eq!(super::rewrite("https://github.com/x", hub, base), "https://github.com/x");
    }
}
