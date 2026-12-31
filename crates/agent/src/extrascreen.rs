// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Extra screen (agent 3.65.0): a Mac uses this computer's monitor as one more screen. The Mac
//! makes the picture and sends it here over the local network; this agent only shows it. The whole
//! exchange is described in docs/EXTRA-SCREEN.md.
//!
//! - The hub asks (`POST /extra-screen`, through the relay only): status, open, rate, close, and
//!   for the device's owner enable and disable. Every field is fixed: no command, path or package.
//! - `open` gives a ticket for this picture and the fingerprint of this agent's certificate. The
//!   Mac connects with TLS to a port of its own (not the agent's), sends the ticket, then H.264.
//! - The port is open only while the owner has the feature on. It serves nothing else, and it can't
//!   show anything of this computer: what goes back is "ok", "send a keyframe" and "it ended".
//!
//! Linux with a desktop only (GNOME on Wayland, or X11).

#[cfg(all(target_os = "linux", feature = "screen"))]
mod desk;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod display;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod h264;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod listen;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod net;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod player;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod setup;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod state;

#[cfg(all(target_os = "linux", feature = "screen"))]
pub use state::{call, off, start};

/// The helper process, when `first` asks for it: its exit code.
pub fn helper(first: Option<&str>) -> Option<i32> {
    #[cfg(all(target_os = "linux", feature = "screen"))]
    if first == Some(desk::HELPER) {
        return Some(display::helper());
    }
    let _ = first;
    None
}

#[cfg(all(target_os = "linux", feature = "screen"))]
fn dir() -> std::path::PathBuf {
    crate::agenthome::get().join(".it-ai")
}

#[cfg(not(all(target_os = "linux", feature = "screen")))]
pub fn start() {}

#[cfg(not(all(target_os = "linux", feature = "screen")))]
pub fn off() {}

#[cfg(not(all(target_os = "linux", feature = "screen")))]
pub fn call(_: &serde_json::Value) -> (u16, serde_json::Value) {
    let why = if cfg!(target_os = "linux") { "not supported: this device runs the agent for machines without a display" } else { "not supported yet" };
    (501, serde_json::json!({"ok": false, "supported": false, "ready": false, "error": why, "missing": [why]}))
}
