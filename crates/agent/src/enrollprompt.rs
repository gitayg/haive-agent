//! Started with nothing to enroll with (agent 3.25.0): the agent was downloaded from the hub
//! dashboard's "Download the agent" link and double-clicked, or run with `--relay URL` and no
//! token. Instead of printing usage and exiting, ask for what is missing (the hub's address and
//! the enrollment token), then run this program again with them: the token in the child's
//! environment (`HIVE_RELAY_TOKEN`, never argv), and, when no mode was given, the dashboard's
//! recommended one (`--persist --background`). Asked in the terminal when there is one, in
//! a dialog on a Mac with none (the app opened from Finder); otherwise nothing is asked and the
//! caller fails as before.

use std::io::{BufRead, IsTerminal, Write};

use crate::relaycred;

/// What a start needs to ask for. `None` when it has enough (or is not a relay start at all).
#[derive(Debug, PartialEq)]
pub enum Need {
    HubAndToken,
    Token(String),
}

/// `relay`/`flag`/`env` as given on this start; `lan` = started for a LAN hub (`<mac-id>`), which
/// takes no token; `has_cred` = the cred file already holds a credential for `relay`.
pub fn need(relay: Option<&str>, lan: bool, flag: Option<&str>, env: Option<&str>, has_cred: bool) -> Option<Need> {
    if lan {
        return None;
    }
    let supplied = flag.or(env).is_some_and(|t| !t.is_empty());
    match relay {
        None if !supplied => Some(Need::HubAndToken),
        None => None,
        Some(r) if !supplied && !has_cred => Some(Need::Token(r.to_string())),
        Some(_) => None,
    }
}

/// `https://` in front of a bare host, no trailing slash. A pasted install command or a URL
/// with a path keeps only scheme://host[:port].
pub fn normalize_hub(input: &str) -> Option<String> {
    let s = input.trim();
    // A pasted install command: take the address after --relay.
    let s = match s.split_whitespace().skip_while(|w| *w != "--relay").nth(1) {
        Some(u) => u,
        None if s.contains(char::is_whitespace) => return None,
        None => s,
    };
    let s = s.trim_matches(|c| c == '"' || c == '\'');
    if s.is_empty() {
        return None;
    }
    let (scheme, rest) = match s.split_once("://") {
        Some((sc, r)) if sc.eq_ignore_ascii_case("https") || sc.eq_ignore_ascii_case("http") => (sc.to_ascii_lowercase(), r),
        Some(_) => return None,
        None => ("https".to_string(), s),
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b)) {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

/// The enrollment token in what was pasted: an `htok_…` anywhere in it (so the whole install
/// command can be pasted), else the input itself when it is one word.
pub fn extract_token(input: &str) -> Option<String> {
    if let Some(i) = input.find("htok_") {
        let t: String = input[i..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        return (t.len() > "htok_".len()).then_some(t);
    }
    let t = input.trim().trim_matches(|c| c == '"' || c == '\'');
    (!t.is_empty() && !t.contains(char::is_whitespace)).then(|| t.to_string())
}

/// The child's arguments: this start's, plus `--relay hub` when it had none, plus the
/// recommended mode when none was chosen. A token given on the command line was empty (or this
/// would not run), so any `--relay-token` is dropped.
pub fn child_args(original: &[String], hub: Option<&str>) -> Vec<String> {
    let mut out = relaycred::split_token(original.to_vec()).0;
    if let Some(h) = hub {
        out.push("--relay".into());
        out.push(h.to_string());
    }
    let has = |f: &str| out.iter().any(|a| a == f || a.starts_with(&format!("{f}=")));
    if !has("--persist") && !has("--install") && !has("--ttl") && !has("--background") {
        out.push("--persist".into());
        out.push("--background".into());
    }
    out
}

/// One line from the terminal after `prompt`; `None` at end of input.
fn ask_terminal(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

/// A Mac with no terminal (the app opened from Finder): an AppleScript dialog.
#[cfg(target_os = "macos")]
fn ask_dialog(prompt: &str, hidden: bool) -> Option<String> {
    let esc = prompt.replace('\\', "\\\\").replace('"', "\\\"");
    let hide = if hidden { " with hidden answer" } else { "" };
    let script = format!("text returned of (display dialog \"{esc}\" default answer \"\" with title \"IT-AI\"{hide})");
    let out = std::process::Command::new("osascript").arg("-e").arg(script).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "macos")]
fn tell_dialog(msg: &str) {
    let esc = msg.replace('\\', "\\\\").replace('"', "\\\"");
    let _ = std::process::Command::new("osascript")
        .arg("-e")
        .arg(format!("display dialog \"{esc}\" buttons {{\"OK\"}} default button 1 with title \"IT-AI\""))
        .status();
}

/// Ask for what `need` says is missing, then run the agent again with it. Returns the child's
/// exit code, or `None` when nothing could be asked (no terminal, no dialog) or the person gave
/// up, so the caller carries on and fails as before.
pub fn run(need: Need) -> Option<i32> {
    let terminal = std::io::stdin().is_terminal();
    #[cfg(target_os = "macos")]
    let dialog = !terminal;
    #[cfg(not(target_os = "macos"))]
    let dialog = false;
    if !terminal && !dialog {
        return None;
    }
    let ask = |prompt: &str, hidden: bool| -> Option<String> {
        if terminal {
            let _ = hidden;
            return ask_terminal(prompt);
        }
        #[cfg(target_os = "macos")]
        return ask_dialog(prompt, hidden);
        #[cfg(not(target_os = "macos"))]
        None
    };
    if terminal {
        println!("IT-AI: this device is not enrolled yet. Both values are on the hub dashboard's \"Register a device\" panel.");
    }
    let mut asked_hub = None;
    let hub = match &need {
        Need::Token(h) => h.clone(),
        Need::HubAndToken => loop {
            let a = ask("Hub address (e.g. https://hub.example.com): ", false)?;
            match normalize_hub(&a) {
                Some(h) => {
                    asked_hub = Some(h.clone());
                    // The whole install command pasted here carries the token too.
                    if let Some(t) = a.find("htok_").and_then(|_| extract_token(&a)) {
                        return spawn(&h, asked_hub.as_deref(), &t, terminal);
                    }
                    break h;
                }
                None if terminal => println!("That is not a hub address; paste the https://… address shown on the dashboard."),
                None => return None,
            }
        },
    };
    let token = loop {
        let a = ask(&format!("Enrollment token for {hub} (htok_…): "), true)?;
        match extract_token(&a) {
            Some(t) => break t,
            None if terminal => println!("No token there; paste the htok_… value from the dashboard."),
            None => return None,
        }
    };
    spawn(&hub, asked_hub.as_deref(), &token, terminal)
}

fn spawn(hub: &str, asked_hub: Option<&str>, token: &str, terminal: bool) -> Option<i32> {
    let exe = std::env::current_exe().ok()?;
    let original: Vec<String> = std::env::args().skip(1).collect();
    let args = child_args(&original, asked_hub);
    if terminal {
        println!("Enrolling with {hub}…");
    }
    let code = std::process::Command::new(exe)
        .args(&args)
        .env(relaycred::ENV_TOKEN, token)
        .status()
        .ok()
        .and_then(|s| s.code())
        .unwrap_or(1);
    #[cfg(target_os = "macos")]
    if !terminal {
        tell_dialog(if code == 0 {
            "IT-AI is enrolled and running. It starts again at login."
        } else {
            "IT-AI could not start. See ~/.it-ai/agent.log."
        });
    }
    // Double-clicked on Windows, the console closes with the program: keep the result on
    // screen until it has been read.
    #[cfg(windows)]
    if terminal {
        let _ = ask_terminal(if code == 0 { "Done. Press Enter to close." } else { "Enrollment failed (see above). Press Enter to close." });
    }
    Some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn asks_only_when_a_relay_start_lacks_something() {
        assert_eq!(need(None, false, None, None, false), Some(Need::HubAndToken));
        assert_eq!(need(Some("https://h"), false, None, None, false), Some(Need::Token("https://h".into())));
        assert_eq!(need(Some("https://h"), false, None, Some(""), false), Some(Need::Token("https://h".into())));
        assert_eq!(need(Some("https://h"), false, Some("htok_a"), None, false), None);
        assert_eq!(need(Some("https://h"), false, None, Some("htok_a"), false), None);
        // An enrolled device (its own secret, or a saved enroll token) restarts silently.
        assert_eq!(need(Some("https://h"), false, None, None, true), None);
        // A LAN start (`<mac-id>`) never asks.
        assert_eq!(need(None, true, None, None, false), None);
    }

    #[test]
    fn hub_addresses() {
        assert_eq!(normalize_hub("hub.example.com").as_deref(), Some("https://hub.example.com"));
        assert_eq!(normalize_hub("  https://hub.example.com/  ").as_deref(), Some("https://hub.example.com"));
        assert_eq!(normalize_hub("https://hub.example.com/x?y").as_deref(), Some("https://hub.example.com"));
        assert_eq!(normalize_hub("http://10.0.0.5:8770").as_deref(), Some("http://10.0.0.5:8770"));
        assert_eq!(normalize_hub("HTTPS://Hub.Example.com").as_deref(), Some("https://Hub.Example.com"));
        assert_eq!(
            normalize_hub("curl.exe -L -o x https://h.example/bin/it-ai-windows.exe && x --relay https://h.example --relay-token htok_1").as_deref(),
            Some("https://h.example")
        );
        assert_eq!(normalize_hub(""), None);
        assert_eq!(normalize_hub("ftp://h"), None);
        assert_eq!(normalize_hub("not a; host"), None);
    }

    #[test]
    fn tokens() {
        assert_eq!(extract_token(" htok_b4d9 ").as_deref(), Some("htok_b4d9"));
        assert_eq!(extract_token("'htok_b4d9'").as_deref(), Some("htok_b4d9"));
        assert_eq!(extract_token("env HIVE_RELAY_TOKEN='htok_b4d9' /x --relay h").as_deref(), Some("htok_b4d9"));
        assert_eq!(extract_token("other-token-1").as_deref(), Some("other-token-1"));
        assert_eq!(extract_token(""), None);
        assert_eq!(extract_token("two words"), None);
        assert_eq!(extract_token("htok_"), None);
    }

    #[test]
    fn the_child_gets_the_hub_and_the_recommended_mode() {
        assert_eq!(child_args(&[], Some("https://h")), s(&["--relay", "https://h", "--persist", "--background"]));
        // A chosen mode is kept, and nothing is added.
        assert_eq!(child_args(&s(&["--relay", "https://h", "--ttl", "60"]), None), s(&["--relay", "https://h", "--ttl", "60"]));
        assert_eq!(child_args(&s(&["--relay", "https://h", "--install"]), None), s(&["--relay", "https://h", "--install"]));
        assert_eq!(child_args(&s(&["--relay", "https://h", "--background"]), None), s(&["--relay", "https://h", "--background"]));
        // An empty --relay-token on the command line is dropped (the token goes in the env).
        assert_eq!(
            child_args(&s(&["--relay", "https://h", "--relay-token", ""]), None),
            s(&["--relay", "https://h", "--persist", "--background"])
        );
    }
}
