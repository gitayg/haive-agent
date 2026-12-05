// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

/// The release asset name for this platform + arch (matches build.yml suffixes),
/// so auto-update pulls the right binary — e.g. an aarch64 Linux box (a Radxa/Pi)
/// gets it-ai-linux-arm64, not the x86_64 one, and a headless build (no `screen`
/// feature) stays on it-ai-linux[-arm64]-headless instead of pulling in the
/// screen-capture libraries it was built without. A FIPS build stays on the `-fips`
/// asset (`it-ai-linux-fips`, `it-ai-windows-fips.exe`), so an update never replaces it
/// with the default build.
pub(crate) fn agent_asset() -> String {
    asset_name(std::env::consts::OS, std::env::consts::ARCH, cfg!(feature = "screen"), it_ai_crypto::FIPS)
}

fn asset_name(os: &str, arch: &str, screen: bool, fips: bool) -> String {
    let base = match (os, arch) {
        ("windows", _) => "it-ai-windows",
        ("macos", _) => "it-ai-macos",
        ("linux", "aarch64") => "it-ai-linux-arm64",
        _ => "it-ai-linux",
    };
    let headless = if screen || os != "linux" { "" } else { "-headless" };
    let fips = if fips { "-fips" } else { "" };
    let exe = if os == "windows" { ".exe" } else { "" };
    format!("{base}{headless}{fips}{exe}")
}

/// Whether installing the binary at `url` keeps this agent's build: always in the default
/// build; in a FIPS build only when the URL names a `-fips` asset.
pub(crate) fn update_keeps_fips(url: &str) -> bool {
    keeps_fips(url, it_ai_crypto::FIPS)
}

fn keeps_fips(url: &str, fips: bool) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or("");
    let name = path.rsplit('/').next().unwrap_or("");
    !fips || name.ends_with("-fips") || name.ends_with("-fips.exe")
}

#[cfg(test)]
mod tests {
    use super::asset_name;

    #[test]
    fn headless_linux_builds_fetch_the_headless_asset() {
        assert_eq!(asset_name("linux", "x86_64", false, false), "it-ai-linux-headless");
        assert_eq!(asset_name("linux", "aarch64", false, false), "it-ai-linux-arm64-headless");
        assert_eq!(asset_name("linux", "x86_64", true, false), "it-ai-linux");
        assert_eq!(asset_name("linux", "aarch64", true, false), "it-ai-linux-arm64");
        assert_eq!(asset_name("macos", "aarch64", false, false), "it-ai-macos");
        assert_eq!(asset_name("windows", "x86_64", false, false), "it-ai-windows.exe");
    }

    #[test]
    fn fips_builds_fetch_the_fips_asset() {
        assert_eq!(asset_name("linux", "x86_64", true, true), "it-ai-linux-fips");
        assert_eq!(asset_name("linux", "aarch64", true, true), "it-ai-linux-arm64-fips");
        assert_eq!(asset_name("linux", "x86_64", false, true), "it-ai-linux-headless-fips");
        assert_eq!(asset_name("linux", "aarch64", false, true), "it-ai-linux-arm64-headless-fips");
        assert_eq!(asset_name("macos", "aarch64", true, true), "it-ai-macos-fips");
        assert_eq!(asset_name("windows", "x86_64", true, true), "it-ai-windows-fips.exe");
        assert_eq!(super::agent_asset().contains("-fips"), it_ai_crypto::FIPS);
    }

    #[test]
    fn a_fips_agent_updates_only_to_a_fips_asset() {
        use super::keeps_fips;
        for u in ["https://h.io/bin/it-ai-linux-fips", "https://h.io/bin/it-ai-windows-fips.exe?x=1", "https://h.io/d/v3/it-ai-linux-arm64-headless-fips#a"] {
            assert!(keeps_fips(u, true), "{u}");
        }
        for u in ["https://h.io/bin/it-ai-linux", "https://h.io/bin/it-ai-windows.exe", "https://h.io/bin/it-ai-macos?n=-fips", "https://h.io/it-ai-fips/it-ai-linux"] {
            assert!(!keeps_fips(u, true), "{u}");
            assert!(keeps_fips(u, false), "{u}");
        }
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
