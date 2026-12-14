// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Sharing files between IT-AI instances (hub 3.62.0, agent 3.40.0): how a controller shows a
//! share (`share_file`, `itai share`). The bundle (`itai-share:…`) is made and checked by the
//! hubs; a controller only carries it.

use serde_json::Value;

/// What `/m/share` answered, for a person: the share, then the bundle on its own line.
pub fn created_text(v: &Value) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mins = v["expires"].as_u64().unwrap_or(0).saturating_sub(now) / 60;
    format!(
        "shared {} ({} bytes, sha256 {}) from {} as {}: good for {mins} min and {} download(s); {} LAN address(es) for a LAN-direct pull.\n\
         Give this bundle to the other IT-AI instance (fetch_share, or `itai fetch-share <device> <bundle>`). It is a secret: anyone holding it can download the file until it expires or is revoked (revoke_share / `itai unshare`).\n\n{}",
        v["name"].as_str().unwrap_or(""),
        v["size"].as_u64().unwrap_or(0),
        v["sha256"].as_str().unwrap_or(""),
        v["device"].as_str().unwrap_or(""),
        v["id"].as_str().unwrap_or(""),
        v["max_uses"].as_u64().unwrap_or(0),
        v["lan"].as_u64().unwrap_or(0),
        v["share"].as_str().unwrap_or("")
    )
}

/// `/m/shares`, one line each.
pub fn list_text(v: &Value) -> String {
    let rows = v["shares"].as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return "no shares".into();
    }
    rows.iter()
        .map(|s| {
            format!(
                "{}  {:8}  {}:{}  {} of {} downloads",
                s["id"].as_str().unwrap_or(""),
                s["state"].as_str().unwrap_or(""),
                s["device"].as_str().unwrap_or(""),
                s["path"].as_str().unwrap_or(""),
                s["uses"].as_u64().unwrap_or(0),
                s["max_uses"].as_u64().unwrap_or(0)
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The bundle a person pasted, trimmed of quotes and whitespace; Err when it is not one.
pub fn bundle_arg(s: &str) -> Result<String, String> {
    let b = s.trim().trim_matches(|c| c == '"' || c == '\'' || c == '`').trim();
    if b.starts_with("itai-share:") && b.len() > 20 {
        Ok(b.to_string())
    } else {
        Err("that is not a share bundle (it starts with itai-share:)".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pasted_bundle_loses_its_quotes() {
        assert_eq!(bundle_arg(" `itai-share:abcdefghijklmnop` ").unwrap(), "itai-share:abcdefghijklmnop");
        assert!(bundle_arg("https://example.com/f").is_err());
    }
}
