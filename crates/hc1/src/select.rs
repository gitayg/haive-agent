// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// Whether a client talks to its hub through HC1, decided once at startup, with the same rules
// for every client (the MCP, `itai`, the agent): docs/PQ-CHANNEL.md section 3.

use std::sync::Arc;

use crate::{Client, Error, Forwarder, Mode};

/// The outcome: a forwarder to use in place of the hub, or the hub itself (plain HTTPS).
pub enum Front {
    Channel(Forwarder),
    Plain,
}

/// - `off`: plain.
/// - `prefer` (default): HC1 when the hub has it. Plain only for a hub that answers the hello
///   with 404 *and* has no pinned key: a hub this client pinned before that now "has no HC1" is
///   treated as an attack (a downgrade), not as an older hub.
/// - `require`: HC1 or an error.
///
/// A hub that cannot be reached right now still gets the forwarder (the handshake is retried on
/// each call), so a network blip never becomes a silent downgrade. `note` receives the notices.
pub fn front(client: Arc<Client>, mode: Mode, pinned: bool, note: &dyn Fn(String)) -> Result<Front, String> {
    if mode == Mode::Off {
        return Ok(Front::Plain);
    }
    let hub = client.hub().to_string();
    // Off any async runtime: the handshake is blocking I/O.
    let c = client.clone();
    let probe = std::thread::spawn(move || c.connect()).join().unwrap_or_else(|_| Err(Error::Protocol("handshake panicked".into())));
    match probe {
        Ok(fp) => note(format!("hc1: post-quantum channel to {hub} (hub key {fp})")),
        Err(Error::NotSupported) if mode == Mode::Prefer && !pinned => {
            note(format!("hc1: {hub} has no post-quantum channel (an older hub); using plain HTTPS"));
            return Ok(Front::Plain);
        }
        Err(Error::NotSupported) => {
            return Err(if pinned {
                format!("{hub} no longer offers the post-quantum channel, but its key is pinned: refusing (possible downgrade). Remove its line from hub-keys.json if the hub was really downgraded.")
            } else {
                format!("{hub} has no post-quantum channel and HIVE_PQ=require")
            })
        }
        Err(e @ (Error::PinMismatch { .. } | Error::BadHello(_))) => return Err(e.to_string()),
        Err(e) => note(format!("hc1: {hub} not reachable yet ({e}); calls will go through the channel once it is")),
    }
    Forwarder::start(client).map(Front::Channel).map_err(|e| format!("hc1 forwarder: {e}"))
}
