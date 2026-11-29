// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

/// The release asset name for this platform + arch (matches build.yml suffixes),
/// so auto-update pulls the right binary — e.g. an aarch64 Linux box (a Radxa/Pi)
/// gets it-ai-linux-arm64, not the x86_64 one, and a headless build (no `screen`
/// feature) stays on it-ai-linux[-arm64]-headless instead of pulling in the
/// screen-capture libraries it was built without.
pub(crate) fn agent_asset() -> String {
    asset_name(std::env::consts::OS, std::env::consts::ARCH, cfg!(feature = "screen"))
}

fn asset_name(os: &str, arch: &str, screen: bool) -> String {
    let base = match (os, arch) {
        ("windows", _) => "it-ai-windows.exe",
        ("macos", _) => "it-ai-macos",
        ("linux", "aarch64") => "it-ai-linux-arm64",
        _ => "it-ai-linux",
    };
    if screen || os != "linux" {
        base.to_string()
    } else {
        format!("{base}-headless")
    }
}

#[cfg(test)]
mod tests {
    use super::asset_name;

    #[test]
    fn headless_linux_builds_fetch_the_headless_asset() {
        assert_eq!(asset_name("linux", "x86_64", false), "it-ai-linux-headless");
        assert_eq!(asset_name("linux", "aarch64", false), "it-ai-linux-arm64-headless");
        assert_eq!(asset_name("linux", "x86_64", true), "it-ai-linux");
        assert_eq!(asset_name("linux", "aarch64", true), "it-ai-linux-arm64");
        assert_eq!(asset_name("macos", "aarch64", false), "it-ai-macos");
        assert_eq!(asset_name("windows", "x86_64", false), "it-ai-windows.exe");
    }

    #[test]
    fn this_build_asks_for_its_own_kind() {
        let a = super::agent_asset();
        if cfg!(target_os = "linux") {
            assert_eq!(a.ends_with("-headless"), !cfg!(feature = "screen"), "{a}");
        } else {
            assert!(!a.ends_with("-headless"), "{a}");
        }
    }
}
