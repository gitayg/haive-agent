// Agent 3.35.2: it-ai-mcp says when the hub serves a newer it-ai-mcp than the one
// running. An old stdio it-ai-mcp keeps working, and the AI driving it never learns of
// tools added since (monitor/monitor_note went unfound that way). One GET of the
// hub's /bin/versions.json at start; the notice rides on the first tool result
// after it lands, once, and goes to stderr (the MCP client's log) too.
use std::sync::Mutex;

static NOTICE: Mutex<Option<String>> = Mutex::new(None);

/// Dotted numbers, compared numerically; anything after `-` or `+` is ignored.
fn parts(v: &str) -> Option<Vec<u64>> {
    let core = v.trim().trim_start_matches('v').split(['-', '+']).next()?;
    core.split('.').map(|p| p.parse().ok()).collect()
}

/// Whether `served` is a later version than `running`. Unparseable is never newer.
pub fn is_newer(served: &str, running: &str) -> bool {
    match (parts(served), parts(running)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

/// The it-ai-mcp download for this platform at the hub's /bin.
pub fn asset() -> &'static str {
    if cfg!(target_os = "windows") {
        "it-ai-mcp-windows.exe"
    } else if cfg!(target_os = "macos") {
        "it-ai-mcp-macos"
    } else if cfg!(target_arch = "aarch64") {
        "it-ai-mcp-linux-arm64"
    } else {
        "it-ai-mcp-linux"
    }
}

/// The notice for a hub answer `body`, when it serves a newer it-ai-mcp than `running`.
pub fn notice(hub: &str, body: &serde_json::Value, running: &str) -> Option<String> {
    let served = body.get("mcp").or_else(|| body.get("agent"))?.as_str()?;
    is_newer(served, running).then(|| {
        format!(
            "Note: this it-ai-mcp is {running}; the hub serves {served}, which may have tools this one lacks. \
             Tell the user: download {}/bin/{} over the current it-ai-mcp, then restart the MCP client.",
            hub.trim_end_matches('/'),
            asset()
        )
    })
}

/// Ask the hub once, in the background. Silent on any failure: an older hub has no
/// /bin/versions.json, and a check must never get in the way of a tool.
pub fn spawn_check(hub: String, public_hub: String, client: reqwest::Client) {
    // No runtime (a test building the server by hand): no check.
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    rt.spawn(async move {
        let url = format!("{}/bin/versions.json", hub.trim_end_matches('/'));
        let Ok(Ok(r)) = tokio::time::timeout(std::time::Duration::from_secs(10), client.get(&url).send()).await else { return };
        if !r.status().is_success() {
            return;
        }
        let Ok(v) = r.json::<serde_json::Value>().await else { return };
        if let Some(n) = notice(&public_hub, &v, env!("CARGO_PKG_VERSION")) {
            eprintln!("it-ai-mcp: {n}");
            *NOTICE.lock().unwrap_or_else(|e| e.into_inner()) = Some(n);
        }
    });
}

/// The notice, the first time it is asked for after the check found one.
pub fn take() -> Option<String> {
    NOTICE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn versions_compare_by_number_not_text() {
        assert!(is_newer("3.35.10", "3.35.9"));
        assert!(is_newer("3.36.0", "3.35.1"));
        assert!(is_newer("4.0.0", "3.99.99"));
        assert!(!is_newer("3.35.1", "3.35.1"));
        assert!(!is_newer("3.35.0", "3.35.1"), "an older hub is not news");
        assert!(!is_newer("garbage", "3.35.1"));
        assert!(!is_newer("3.35.2", ""));
        assert!(is_newer("v3.35.2-fips", "3.35.1"));
    }

    #[test]
    fn the_notice_names_the_versions_and_the_download() {
        let n = notice("https://hub.example/", &json!({"agent": "3.36.0", "mcp": "3.36.0", "hub": "3.56.0"}), "3.35.1").unwrap();
        assert!(n.contains("this it-ai-mcp is 3.35.1") && n.contains("serves 3.36.0"), "{n}");
        assert!(n.contains(&format!("https://hub.example/bin/{}", asset())), "{n}");
        assert!(notice("https://hub.example", &json!({"mcp": "3.35.1"}), "3.35.1").is_none());
        assert!(notice("https://hub.example", &json!({"agent": "3.36.0"}), "3.35.1").is_some(), "agent alone is the same version line");
        assert!(notice("https://hub.example", &json!({}), "3.35.1").is_none());
    }

    #[test]
    fn the_notice_is_given_once() {
        *NOTICE.lock().unwrap() = Some("x".into());
        assert_eq!(take().as_deref(), Some("x"));
        assert_eq!(take(), None);
    }
}
