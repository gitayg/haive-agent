// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// The headless build (`--no-default-features`, released as it-ai-linux-headless):
// no xcap and no PipeWire, so the binary loads on a server without libgbm,
// libwayland, libpipewire or libxcb. Every screen capture fails with HEADLESS.
use super::Grabber;

pub const HEADLESS: &str =
    "screen capture is not in this build: this is the headless agent (it-ai-linux-headless), for machines with no display";

impl Grabber {
    pub(super) fn grab_full(&self) -> Result<image::RgbImage, String> {
        Err(HEADLESS.to_string())
    }

    /// The same fallback the screen build reports when it cannot capture.
    pub fn geometry(&self) -> (i32, i32, u32, u32) {
        (0, 0, 1920, 1080)
    }
}

pub fn monitor_geometry(_index: usize) -> Option<(i32, i32, u32, u32, f32)> {
    None
}

/// No displays in the headless build (#47).
pub fn list() -> Vec<(usize, String, u32, u32, bool)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::{Grabber, HEADLESS};

    #[test]
    fn every_capture_says_this_is_the_headless_build() {
        let g = Grabber { index: 0 };
        assert_eq!(g.grab(60, 1600).err().as_deref(), Some(HEADLESS));
        assert_eq!(g.grab_rgb(1600).err().as_deref(), Some(HEADLESS));
        assert!(g.grab_jpeg(60, 1600).is_none());
        assert_eq!(super::monitor_geometry(0), None);
        assert_eq!(
            HEADLESS,
            "screen capture is not in this build: this is the headless agent (it-ai-linux-headless), for machines with no display"
        );
    }
}
