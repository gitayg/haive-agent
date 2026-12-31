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
//! Linux with a desktop (GNOME on Wayland, or X11), where mpv shows the picture, and Windows (agent
//! 3.66.0), where a helper of the agent's own does, in the session of the person at the screen.

#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
mod common;
#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
mod h264;
#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
mod listen;
#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
mod net;
#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
mod state;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod desk;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod display;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod player;
#[cfg(all(target_os = "linux", feature = "screen"))]
mod setup;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/desk.rs"]
mod desk;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/display.rs"]
mod display;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/player.rs"]
mod player;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/setup.rs"]
mod setup;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/view.rs"]
mod view;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/decode.rs"]
mod decode;
#[cfg(all(windows, feature = "screen"))]
#[path = "extrascreen/win/draw.rs"]
mod draw;
#[cfg(all(test, windows, feature = "screen"))]
#[path = "extrascreen/win/tests.rs"]
mod wintests;

#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
pub use state::{call, off, start};

/// The helper process, when `first` asks for it: its exit code.
pub fn helper(first: Option<&str>) -> Option<i32> {
    #[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
    if first == Some(desk::HELPER) {
        return Some(display::helper());
    }
    #[cfg(all(windows, feature = "screen"))]
    if let Some(monitor) = first.and_then(|f| f.strip_prefix(player::VIEW)) {
        return Some(view::run(monitor));
    }
    let _ = first;
    None
}

#[cfg(all(any(target_os = "linux", windows), feature = "screen"))]
fn dir() -> std::path::PathBuf {
    crate::agenthome::get().join(".it-ai")
}

#[cfg(not(all(any(target_os = "linux", windows), feature = "screen")))]
pub fn start() {}

#[cfg(not(all(any(target_os = "linux", windows), feature = "screen")))]
pub fn off() {}

#[cfg(not(all(any(target_os = "linux", windows), feature = "screen")))]
pub fn call(_: &serde_json::Value) -> (u16, serde_json::Value) {
    let why = if cfg!(target_os = "linux") { "not supported: this device runs the agent for machines without a display" } else { "not supported yet" };
    (501, serde_json::json!({"ok": false, "supported": false, "ready": false, "error": why, "missing": [why]}))
}
