// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The agent's relay traffic through HC1, the post-quantum channel to the hub
// (docs/PQ-CHANNEL.md section 3). Every `/relay/*` call is built from `RelayCred::base()`, so
// moving that base onto a loopback forwarder puts all of them, the long-poll included, inside
// the channel, with no change to any caller. Part pulls (`xfer.rs`) get a hub URL in the
// request and go through `rewrite`. Update downloads stay on the `--relay` address: they are
// public, and the binary is checked against its ML-DSA signatures before it is installed.
//
// The hub's key is pinned on first use in `<agent home>/.it-ai/hub-keys.json` (or fixed with
// HIVE_HUB_KEY). A hub whose key no longer matches, or a pinned hub that stops offering HC1,
// is refused: the agent keeps running but cannot reach the hub until that is resolved, and
// says why in its log on every attempt.

use std::sync::OnceLock;

use it_ai_hc1::{front, Client, Forwarder, Front, Mode, Pins};

use crate::relaycred::RelayCred;

static FWD: OnceLock<Forwarder> = OnceLock::new();

pub fn start(cred: &RelayCred) {
    start_with(cred, Mode::from_env(), Pins::from_env(cred.file().parent().map(|d| d.to_path_buf())))
}

/// The channel for a hub other than the one this agent runs on (`hubmove`). Keep the
/// forwarder for as long as `cred` is used. Err: the hub's key is not the pinned one.
pub(crate) fn open(cred: &RelayCred) -> Result<Option<Forwarder>, String> {
    let pins = Pins::from_env(cred.file().parent().map(|d| d.to_path_buf()));
    let hub = cred.base();
    let pinned = pins.get(&hub).is_some();
    match front(Client::new(&hub, "agent", pins, None), Mode::from_env(), pinned, &|m: String| println!("   {m}"))? {
        Front::Plain => Ok(None),
        Front::Channel(f) => {
            cred.moved_to(f.url().to_string());
            Ok(Some(f))
        }
    }
}

pub(crate) fn start_with(cred: &RelayCred, mode: Mode, pins: Pins) {
    let hub = cred.base();
    let pinned = pins.get(&hub).is_some();
    let client = Client::new(&hub, "agent", pins, None);
    let note = |m: String| println!("   {m}");
    let fwd = match front(client.clone(), mode, pinned, &note) {
        Ok(Front::Plain) => return,
        Ok(Front::Channel(f)) => f,
        Err(e) => {
            // Fail closed, but stay up: every call through the forwarder is refused the same
            // way (and logged), and the operator fixes the pin or the hub.
            eprintln!("error: hc1: {e}\n       the hub will not be contacted until this is resolved");
            match Forwarder::start(client) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("error: hc1 forwarder: {e}");
                    std::process::exit(1);
                }
            }
        }
    };
    cred.moved_to(fwd.url().to_string());
    let _ = FWD.set(fwd);
}

/// A URL the hub handed out, through the channel when there is one.
pub fn rewrite(url: &str) -> String {
    match FWD.get() {
        Some(f) => rewrite_with(f.url(), &f.rewrite(url), url),
        None => url.to_string(),
    }
}

/// A part-pull base names the hub by its public URL (`HUB_PUBLIC_URL`), which need not be the
/// `--relay` address this agent was given. The pull is for a transfer this hub started over
/// this agent's relay, so it is this hub's `/relay/xfer/…` either way: move its path onto the
/// forwarder rather than let it leave the channel.
fn rewrite_with(fwd: &str, rewritten: &str, url: &str) -> String {
    if rewritten != url {
        return rewritten.to_string();
    }
    match url.find("/relay/xfer/") {
        Some(i) if url.starts_with("https://") || url.starts_with("http://") => format!("{fwd}{}", &url[i..]),
        _ => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::rewrite_with;

    #[test]
    fn a_part_pull_on_another_hub_name_still_goes_through_the_channel() {
        let fwd = "http://127.0.0.1:5/hc1-ab";
        assert_eq!(rewrite_with(fwd, "http://127.0.0.1:5/hc1-ab/relay/xfer/x1", "https://hub/relay/xfer/x1"), "http://127.0.0.1:5/hc1-ab/relay/xfer/x1");
        assert_eq!(rewrite_with(fwd, "https://pub.example/relay/xfer/x1", "https://pub.example/relay/xfer/x1"), "http://127.0.0.1:5/hc1-ab/relay/xfer/x1");
        assert_eq!(rewrite_with(fwd, "https://elsewhere/files/a", "https://elsewhere/files/a"), "https://elsewhere/files/a");
    }
}
