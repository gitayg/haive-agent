// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! Command lines without their secrets. Errs towards hiding too much.

const HIDE: &str = "***";

fn secret_name(s: &str) -> bool {
    let s = s.to_lowercase();
    ["token", "secret", "passw", "pwd", "apikey", "api-key", "api_key", "access-key", "access_key", "accesskey", "auth", "bearer", "credential", "private", "webhook", "cookie"]
        .iter()
        .any(|k| s.contains(k))
        || s.trim_start_matches(['-', '/']) == "key"
        || s.ends_with("_key")
        || s.ends_with("-key")
}

/// Long and mixed, like a token; not a path, a file name or a dashed word.
fn random_looking(s: &str) -> bool {
    let t = s.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    t.len() >= 20
        && !t.contains("://")
        && t.split(['/', '\\', '.', ':', ',', ';']).any(|p| {
            p.len() >= 20 && p.chars().any(|c| c.is_ascii_digit()) && p.chars().any(|c| c.is_ascii_alphabetic()) && p.matches(['-', '_']).count() * 6 < p.len()
        })
}

/// `scheme://user:pass@host/path?query` keeps the scheme, host and path.
fn url(w: &str) -> Option<String> {
    let i = w.find("://")?;
    let (head, rest) = w.split_at(i + 3);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(end);
    let host = host.rsplit_once('@').map(|(_, h)| format!("{HIDE}@{h}")).unwrap_or_else(|| host.into());
    let (path, more) = match tail.find(['?', '#']) {
        Some(q) => (&tail[..q], format!("?{HIDE}")),
        None => (tail, String::new()),
    };
    let path = path.split('/').map(|p| if random_looking(p) { HIDE } else { p }).collect::<Vec<_>>().join("/");
    Some(format!("{}{host}{path}{more}", head))
}

pub fn mask(cmd: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    // How many following words are the value of a secret-looking option.
    let mut hide = 0;
    // Inside a quoted secret with spaces in it, up to the closing quote.
    let mut until: Option<char> = None;
    let opens = |v: &str| v.chars().next().filter(|q| ['"', '\''].contains(q) && !(v.len() > 1 && v.ends_with(*q)));
    for w in cmd.split_whitespace() {
        if let Some(q) = until {
            if w.contains(q) {
                until = None;
            }
            continue;
        }
        // The option before took no value (`--noauth --port 80`): another option is not its secret.
        if hide > 0 && w.strip_prefix("--").is_some_and(|x| x.starts_with(|c: char| c.is_ascii_alphabetic())) {
            hide = 0;
        }
        if hide > 0 {
            hide -= 1;
            // `Authorization: Bearer xyz`: the scheme is not the secret.
            let scheme = ["bearer", "basic", "token"].contains(&w.trim_matches(['"', '\'']).to_lowercase().as_str());
            if scheme {
                hide = 1;
            } else {
                until = opens(w);
            }
            out.push(if scheme { w.into() } else { HIDE.into() });
            continue;
        }
        if let Some(u) = url(w) {
            out.push(u);
            continue;
        }
        if let Some(i) = w.find(['=', ':']) {
            let (k, v) = (&w[..i], &w[i + 1..]);
            if secret_name(k) {
                out.push(format!("{}{}", &w[..=i], if v.is_empty() { "" } else { HIDE }));
                hide = usize::from(v.is_empty());
                until = opens(v);
                continue;
            }
        }
        // curl -u user:pass, and options such as --token xyz.
        if w == "-u" || w == "--user" || (w.starts_with('-') && secret_name(w)) {
            out.push(w.into());
            hide = 1;
            continue;
        }
        out.push(if random_looking(w) { HIDE.into() } else { w.into() });
    }
    out.join(" ")
}

#[cfg(test)]
mod option_tests {
    #[test]
    fn an_option_after_a_secret_looking_one_stays_readable() {
        assert_eq!(super::mask("x --noauth --port 80"), "x --noauth --port 80");
        assert!(!super::mask("x --token abc123 --port 80").contains("abc123"));
        assert!(!super::mask("x --noauth --token abc123").contains("abc123"));
    }
}
