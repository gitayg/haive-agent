// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The file formats the developer-machine check reads. Pure, so every platform's
//! parsers are tested on every platform.
#![cfg_attr(windows, allow(dead_code))]
use std::path::PathBuf;

/// (name, uid, home) from /etc/passwd.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn passwd(t: &str) -> Vec<(String, u32, PathBuf)> {
    t.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.first()?.to_string(), f.get(2)?.parse().ok()?, PathBuf::from(f.get(5)?)))
        })
        .collect()
}

/// nvm.sh answers `--version` with `nvm_echo '0.40.1'`.
pub fn nvm_version(t: &str) -> String {
    t.split("nvm_echo '")
        .skip(1)
        .filter_map(|s| s.split('\'').next())
        .find(|v| v.split('.').count() == 3 && v.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())))
        .unwrap_or_default()
        .to_string()
}

/// `"ripgrep 14.1.0 (registry+…)" = ["rg"]` lines of ~/.cargo/.crates.toml.
pub fn cargo_crates(t: &str) -> Vec<(String, String)> {
    t.lines()
        .filter_map(|l| {
            let mut w = l.strip_prefix('"')?.split_whitespace();
            Some((w.next()?.to_string(), w.next()?.to_string()))
        })
        .collect()
}

pub struct Key {
    pub options: String,
    pub algo: String,
    pub blob: String,
    pub comment: String,
}

/// One authorized_keys line: `[options] type base64 [comment]`; options may hold quoted spaces.
pub fn authorized_key(l: &str) -> Option<Key> {
    let l = l.trim();
    if l.is_empty() || l.starts_with('#') {
        return None;
    }
    let is_algo = |w: &str| w.starts_with("ssh-") || w.starts_with("ecdsa-") || w.starts_with("sk-");
    let mut rest = l;
    let mut options = "";
    if !is_algo(l.split_whitespace().next()?) {
        let (mut quoted, mut esc) = (false, false);
        let end = l.char_indices().find(|(_, c)| {
            let stop = c.is_whitespace() && !quoted;
            if *c == '"' && !esc {
                quoted = !quoted;
            }
            esc = *c == '\\';
            stop
        })?;
        options = &l[..end.0];
        rest = l[end.0..].trim_start();
    }
    let mut w = rest.split_whitespace();
    let algo = w.next().filter(|a| is_algo(a))?;
    let blob = w.next()?;
    Some(Key { options: options.into(), algo: algo.into(), blob: blob.into(), comment: w.collect::<Vec<_>>().join(" ") })
}

/// Values of `keys` in a unit or .desktop file, in file order.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn ini(t: &str, keys: &[&str]) -> Vec<String> {
    t.lines()
        .filter_map(|l| l.trim().split_once('='))
        .filter(|(k, v)| keys.contains(&k.trim()) && !v.trim().is_empty())
        .map(|(_, v)| v.trim().to_string())
        .collect()
}

pub struct Job {
    pub when: String,
    pub user: String,
    pub cmd: String,
}

/// Jobs of a crontab; `system` tables name the account after the schedule.
pub fn crontab(t: &str, system: bool) -> Vec<Job> {
    t.lines()
        .filter_map(|l| {
            let l = l.trim();
            let first = l.split_whitespace().next()?;
            // Comments, and `NAME=value` settings.
            if l.starts_with('#') || (!l.starts_with('@') && !l.starts_with(|c: char| c.is_ascii_digit() || c == '*')) {
                return None;
            }
            let n = if first.starts_with('@') { 1 } else { 5 };
            let w: Vec<&str> = l.split_whitespace().collect();
            let from = n + usize::from(system);
            if w.len() <= from {
                return None;
            }
            Some(Job { when: w[..n].join(" "), user: if system { w[n].into() } else { String::new() }, cmd: w[from..].join(" ") })
        })
        .collect()
}

#[cfg(any(target_os = "macos", test))]
pub struct Launchd {
    pub label: String,
    pub when: String,
    pub cmd: String,
}

/// A launchd job, XML or binary.
#[cfg(any(target_os = "macos", test))]
pub fn launchd(b: &[u8]) -> Option<Launchd> {
    let v: plist::Value = plist::Value::from_reader(std::io::Cursor::new(b)).ok()?;
    let d = v.as_dictionary()?;
    let s = |k: &str| d.get(k).and_then(|x| x.as_string()).unwrap_or_default().to_string();
    let args: Vec<&str> = d.get("ProgramArguments").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_string()).collect()).unwrap_or_default();
    // With both, Program is what runs and the first argument is only its name.
    let cmd = match (s("Program"), args.is_empty()) {
        (p, true) => p,
        (p, false) if p.is_empty() => args.join(" "),
        (p, false) => std::iter::once(p.as_str()).chain(args[1..].iter().copied()).collect::<Vec<_>>().join(" "),
    };
    let mut when = Vec::new();
    if let Some(n) = d.get("StartInterval").and_then(|x| x.as_signed_integer()) {
        when.push(format!("every {n} s"));
    }
    if d.contains_key("StartCalendarInterval") {
        when.push("on a calendar".into());
    }
    let label = s("Label");
    if label.is_empty() && cmd.is_empty() {
        return None;
    }
    Some(Launchd { label, when: when.join(", "), cmd })
}

#[cfg_attr(not(windows), allow(dead_code))]
pub struct Task {
    pub name: String,
    pub user: String,
    pub when: String,
    pub cmd: String,
}

fn unxml(s: &str) -> String {
    s.trim().replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn tag<'a>(x: &'a str, t: &str) -> Option<&'a str> {
    let a = x.find(&format!("<{t}>"))? + t.len() + 2;
    let b = x[a..].find(&format!("</{t}>"))?;
    Some(&x[a..a + b])
}

/// `schtasks /query /xml`: a `<!-- \Name -->` comment before each `<Task …>`. Its tables
/// are translated on a non-English Windows; the XML is not. Windows' own tasks
/// (`\Microsoft\…`) and disabled ones are left out.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn schtasks(t: &str) -> Vec<Task> {
    t.split("<!--")
        .skip(1)
        .filter_map(|part| {
            let (name, x) = part.split_once("-->")?;
            let name = unxml(name);
            let settings = tag(x, "Settings").unwrap_or_default();
            if name.starts_with("\\Microsoft\\") || tag(settings, "Enabled").map(str::trim) == Some("false") {
                return None;
            }
            let cmd: Vec<String> = x
                .split("<Exec>")
                .skip(1)
                .map(|e| format!("{} {}", unxml(tag(e, "Command").unwrap_or_default()), unxml(tag(e, "Arguments").unwrap_or_default())).trim().to_string())
                .collect();
            let trig = x.split_once("<Triggers>").and_then(|(_, r)| r.split_once("</Triggers>")).map(|(t, _)| t).unwrap_or_default();
            let when: Vec<&str> = [("<LogonTrigger", "at sign-in"), ("<BootTrigger", "at start"), ("<CalendarTrigger", "on a calendar"), ("<TimeTrigger", "at a time"), ("<EventTrigger", "on an event"), ("<IdleTrigger", "when idle"), ("<SessionStateChangeTrigger", "on lock or unlock")]
                .iter()
                .filter(|(k, _)| trig.contains(k))
                .map(|(_, w)| *w)
                .collect();
            Some(Task { name: name.trim_start_matches('\\').into(), user: tag(x, "UserId").map(unxml).unwrap_or_default(), when: when.join(", "), cmd: cmd.join("; ") })
        })
        .collect()
}
