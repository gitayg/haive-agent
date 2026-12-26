// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Deciding whether an update would change anything, before paying for it.
//!
//! Two places used to act without asking. The auto-update loops downloaded the
//! whole ~10 MB binary every 120 s just to compare it with the running one — about
//! 7 GB a day across four agents, all of it through the hub. And `POST /update`
//! installed whatever it downloaded, so a hub that kept pushing (Sept 2026: hub
//! auto-update compared agents to the hub's own version, never equal) made every
//! agent reinstall the identical binary and restart every five minutes.
//!
//! The checksum file consulted here is not signed. That is fine for this use: the
//! worst a lying hub can do by claiming "unchanged" is suppress an update. Anything
//! that actually gets installed still passes the pinned-key signature check.

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    it_ai_crypto::sha256_hex(bytes)
}

/// A searchable marker carrying this build's version, compiled into the binary so
/// that a downloaded (and signature-verified) agent can be asked its version by
/// scanning its bytes — the basis of the downgrade refusal in `update_from`.
/// Because the marker lives inside the signed binary, its version is authenticated:
/// a genuine older build carries its own genuinely-older version, so an attacker
/// cannot dress an old signed binary up as a new one. The NULs make the prefix
/// unambiguous against any other version-like string in the executable.
#[used]
static VERSION_MARKER: &[u8] =
    concat!("\0IT-AI-AGENT-VERSION:", env!("CARGO_PKG_VERSION"), "\0").as_bytes();

const VERSION_PREFIX: &[u8] = b"IT-AI-AGENT-VERSION:";

/// The version string embedded by `VERSION_MARKER` in `bytes`, if present. Call
/// only on bytes whose signature already verified — otherwise the value is attacker
/// controlled.
///
/// The marker's prefix also appears on its own (the `VERSION_PREFIX` literal lands in
/// rodata too), so scan every occurrence and accept the first whose following bytes
/// are a NUL-terminated version — digits and dots only — ignoring a bare prefix match
/// that is followed by unrelated bytes.
pub(crate) fn embedded_version(bytes: &[u8]) -> Option<String> {
    let w = VERSION_PREFIX.len();
    if bytes.len() < w {
        return None;
    }
    for i in 0..=bytes.len() - w {
        if &bytes[i..i + w] != VERSION_PREFIX {
            continue;
        }
        let rest = &bytes[i + w..];
        let Some(end) = rest.iter().position(|&b| b == 0) else { continue };
        if end == 0 || end > 32 {
            continue;
        }
        let cand = &rest[..end];
        if cand.iter().all(|&b| b.is_ascii_digit() || b == b'.') {
            if let Ok(s) = std::str::from_utf8(cand) {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// The hash published for `asset` in a `sha256sum`-format listing
/// (`<hex>  <name>`, or `<hex> *<name>` for binary mode).
pub(crate) fn published_hash(sums: &str, asset: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, name) = line.trim().split_once(char::is_whitespace)?;
        let name = name.trim_start().trim_start_matches('*');
        (name == asset && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

/// `Some(true)` when the hub's published checksum says `asset` is the binary we
/// already run, `Some(false)` when it says otherwise, and `None` when the hub
/// publishes nothing usable for it (an older hub, or a release without
/// SHA256SUMS) — the caller then falls back to downloading and comparing bytes.
pub(crate) fn is_current(own_hash: &str, sums: Option<&str>, asset: &str) -> Option<bool> {
    published_hash(sums?, asset).map(|h| h == own_hash)
}

/// Whether `bytes` is exactly the executable this process is running from.
pub(crate) fn is_running_binary(bytes: &[u8]) -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::read(p).ok())
        .is_some_and(|own| own == bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_version_reads_the_marker_past_a_bare_prefix() {
        // A bare prefix (as the VERSION_PREFIX literal appears in rodata) followed by
        // unrelated bytes must be skipped; the real marker is read.
        let mut b = Vec::new();
        b.extend_from_slice(b"....");
        b.extend_from_slice(VERSION_PREFIX); // bare prefix, then a non-version byte run
        b.extend_from_slice(b"not-a-version\0");
        b.extend_from_slice(b"\0IT-AI-AGENT-VERSION:3.52.1\0");
        assert_eq!(embedded_version(&b).as_deref(), Some("3.52.1"));

        // No marker at all → None (a marker-less build is refused by update_from).
        assert_eq!(embedded_version(b"just some bytes"), None);
        // Over-long / non-numeric run after the prefix → not a version.
        let mut c = VERSION_PREFIX.to_vec();
        c.extend_from_slice(b"deadbeef/path\0");
        assert_eq!(embedded_version(&c), None);
    }

    const SUMS: &str = "\
009bc25bc08f94f90bc0497cae97a6c4da947ae6bc993009ca5cd4dcd2c487c6  it-ai-linux
316fb9095b7c8115a17a620d8cdd2163acc3c2d558a1db35ef961352fcf9ff38  it-ai-linux-arm64
c1144154de7dde53409d81d31fd80374d44e8835c4c6798cc452a4cbf84a9c34 *it-ai-windows.exe
";

    const SUMS_HEADLESS: &str = "\
009bc25bc08f94f90bc0497cae97a6c4da947ae6bc993009ca5cd4dcd2c487c6  it-ai-linux
5ab0a8e4d0b9c2f3e1a7c6d5b4a3928170f6e5d4c3b2a1908f7e6d5c4b3a2910  it-ai-linux-arm64-headless
7a3f2e1d0c9b8a7f6e5d4c3b2a19087f6e5d4c3b2a1908f7e6d5c4b3a2918076  it-ai-linux-headless
316fb9095b7c8115a17a620d8cdd2163acc3c2d558a1db35ef961352fcf9ff38  it-ai-linux-arm64
";

    #[test]
    fn finds_the_exact_asset_not_a_prefix_match() {
        assert_eq!(
            published_hash(SUMS, "it-ai-linux").as_deref(),
            Some("009bc25bc08f94f90bc0497cae97a6c4da947ae6bc993009ca5cd4dcd2c487c6")
        );
        // "it-ai-linux" is a prefix of "it-ai-linux-arm64"; the arm64 line must not
        // answer for it, nor the other way round.
        assert_eq!(
            published_hash(SUMS, "it-ai-linux-arm64").as_deref(),
            Some("316fb9095b7c8115a17a620d8cdd2163acc3c2d558a1db35ef961352fcf9ff38")
        );
        assert!(published_hash(SUMS, "it-ai-windows.exe").is_some(), "binary-mode '*' marker");
        assert_eq!(published_hash(SUMS, "it-ai-macos"), None);
    }

    /// "it-ai-linux" and "it-ai-linux-arm64" are prefixes of their headless assets:
    /// a full agent must never take a headless hash (or the reverse), whichever
    /// line comes first.
    #[test]
    fn headless_assets_match_whole_names_only() {
        assert_eq!(
            published_hash(SUMS_HEADLESS, "it-ai-linux").as_deref(),
            Some("009bc25bc08f94f90bc0497cae97a6c4da947ae6bc993009ca5cd4dcd2c487c6")
        );
        assert_eq!(
            published_hash(SUMS_HEADLESS, "it-ai-linux-headless").as_deref(),
            Some("7a3f2e1d0c9b8a7f6e5d4c3b2a19087f6e5d4c3b2a1908f7e6d5c4b3a2918076")
        );
        assert_eq!(
            published_hash(SUMS_HEADLESS, "it-ai-linux-arm64").as_deref(),
            Some("316fb9095b7c8115a17a620d8cdd2163acc3c2d558a1db35ef961352fcf9ff38")
        );
        assert_eq!(
            published_hash(SUMS_HEADLESS, "it-ai-linux-arm64-headless").as_deref(),
            Some("5ab0a8e4d0b9c2f3e1a7c6d5b4a3928170f6e5d4c3b2a1908f7e6d5c4b3a2910")
        );
        assert_eq!(published_hash(SUMS, "it-ai-linux-headless"), None);
    }

    /// The whole point: an unchanged binary must be recognised without a download.
    #[test]
    fn unchanged_binary_skips_the_download() {
        let own = "009bc25bc08f94f90bc0497cae97a6c4da947ae6bc993009ca5cd4dcd2c487c6";
        assert_eq!(is_current(own, Some(SUMS), "it-ai-linux"), Some(true));
    }

    #[test]
    fn changed_binary_is_fetched() {
        let own = "6e23c13d05ce52d19234cee4612277e39778f21d28aedf7574823b108d325d02";
        assert_eq!(is_current(own, Some(SUMS), "it-ai-linux"), Some(false));
    }

    #[test]
    fn no_usable_checksum_falls_back_to_downloading() {
        let own = "009bc25bc08f94f90bc0497cae97a6c4da947ae6bc993009ca5cd4dcd2c487c6";
        assert_eq!(is_current(own, None, "it-ai-linux"), None);
        assert_eq!(is_current(own, Some("not a checksum file"), "it-ai-linux"), None);
        assert_eq!(is_current(own, Some(SUMS), "it-ai-macos"), None);
    }

    #[test]
    fn hashes_like_sha256sum() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn recognises_the_running_binary_and_nothing_else() {
        let own = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(is_running_binary(&own));
        let mut other = own.clone();
        let last = other.len() - 1;
        other[last] ^= 0xff;
        assert!(!is_running_binary(&other));
    }
}
