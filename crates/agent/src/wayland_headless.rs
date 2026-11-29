// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The headless build's stand-in for wayland.rs: same API, no portal and no
// PipeWire (so no libpipewire at load time). is_wayland stays real because the
// pointer code asks it; capture always fails with capture::HEADLESS.
#![cfg(target_os = "linux")]
#![allow(dead_code)]

pub enum CaptureErr {
    ConsentPending,
    Unavailable(String),
}

impl CaptureErr {
    pub fn message(&self) -> String {
        crate::capture::HEADLESS.to_string()
    }
}

pub fn is_wayland() -> bool {
    std::env::var("XDG_SESSION_TYPE").map(|s| s == "wayland").unwrap_or(false)
        || std::env::var("WAYLAND_DISPLAY").map(|s| !s.is_empty()).unwrap_or(false)
}

pub fn capture_rgb() -> Result<(u32, u32, Vec<u8>), CaptureErr> {
    Err(CaptureErr::Unavailable(crate::capture::HEADLESS.to_string()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn capture_reports_the_headless_build() {
        let e = super::capture_rgb().err().unwrap();
        assert_eq!(e.message(), crate::capture::HEADLESS);
    }
}
