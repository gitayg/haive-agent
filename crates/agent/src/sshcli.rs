// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! #43 `it-ai ssh` — an interactive terminal to a device over the shell relay the
//! browser already uses. Two modes:
//!   it-ai ssh http://device:7616                 (LAN-direct to the agent's /shell/*)
//!   it-ai ssh --hub https://hub --target relay://ID --cookie '<session>'
//!                                                (through the hub's /x/shell/* proxy)
//! The wire protocol is the agent's shell relay: POST /shell/open -> {sid}; GET
//! /shell/read?sid=&from= returns the bytes from `from` on (advance `from` by what you
//! read); POST /shell/input?sid= sends keystrokes; `X-Shell-Ended: 1` means the shell
//! exited. The local TTY is put in raw mode (Unix) so keys pass through unbuffered.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub struct Opts {
    pub base: String,
    pub target: Option<String>,
    pub cookie: Option<String>,
}

const USAGE: &str = "usage:\n  it-ai ssh <device-url>                       e.g. it-ai ssh http://192.168.1.5:7616\n  it-ai ssh --hub <url> --target <device> [--cookie <c> | --cookie-file <f>]\noptions:\n  --hub <url>          the hub base URL (sets hub mode)\n  --target <device>    the device, e.g. relay://<id> (hub mode)\n  --cookie <c>         session cookie for the hub (or $HIVE_HUB_COOKIE)\n  --cookie-file <f>    read the cookie from a file";

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut base: Option<String> = None;
    let mut hub: Option<String> = None;
    let mut target: Option<String> = None;
    let mut cookie = std::env::var("HIVE_HUB_COOKIE").ok().filter(|s| !s.is_empty());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Err(USAGE.to_string()),
            "--hub" => hub = it.next().cloned(),
            "--target" => target = it.next().cloned(),
            "--cookie" => cookie = it.next().cloned(),
            "--cookie-file" => {
                let f = it.next().ok_or("--cookie-file needs a path")?;
                cookie = Some(std::fs::read_to_string(f).map_err(|e| format!("{f}: {e}"))?.trim().to_string());
            }
            s if s.starts_with("--") => return Err(format!("unknown option {s}\n{USAGE}")),
            s => base = Some(s.to_string()),
        }
    }
    let base = hub.or(base).ok_or_else(|| format!("give a device URL, or --hub with --target\n{USAGE}"))?;
    if target.is_some() && base.is_empty() {
        return Err("hub mode needs --hub <url>".to_string());
    }
    Ok(Opts { base: base.trim_end_matches('/').to_string(), target, cookie })
}

/// The path prefix and query suffix for the chosen mode: device-direct `/shell/...`,
/// or hub `/x/shell/...?target=...`.
fn routes(o: &Opts) -> (String, String) {
    match &o.target {
        Some(t) => ("/x/shell".to_string(), format!("target={}", urlenc(t))),
        None => ("/shell".to_string(), String::new()),
    }
}

fn join(base: &str, path: &str, q: &[String]) -> String {
    let qs: Vec<&String> = q.iter().filter(|s| !s.is_empty()).collect();
    if qs.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{}", qs.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("&"))
    }
}

pub fn open_url(o: &Opts) -> String {
    let (p, t) = routes(o);
    join(&o.base, &format!("{p}/open"), &[t])
}
pub fn read_url(o: &Opts, sid: &str, from: usize) -> String {
    let (p, t) = routes(o);
    join(&o.base, &format!("{p}/read"), &[t, format!("sid={}", urlenc(sid)), format!("from={from}")])
}
pub fn input_url(o: &Opts, sid: &str) -> String {
    let (p, t) = routes(o);
    join(&o.base, &format!("{p}/input"), &[t, format!("sid={}", urlenc(sid))])
}
pub fn close_url(o: &Opts, sid: &str) -> String {
    let (p, t) = routes(o);
    join(&o.base, &format!("{p}/close"), &[t, format!("sid={}", urlenc(sid))])
}

/// Minimal percent-encoding for a query value (keeps it correct for relay://IDs).
fn urlenc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn req(agent: &ureq::Agent, method: &str, url: &str, cookie: Option<&str>) -> ureq::Request {
    let mut r = agent.request(method, url);
    if let Some(c) = cookie {
        r = r.set("Cookie", c);
    }
    r
}

pub fn run(args: &[String]) -> i32 {
    let o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let agent = ureq::AgentBuilder::new().timeout_read(Duration::from_secs(25)).build();
    let cookie = o.cookie.as_deref();

    // Open the shell.
    let sid = match req(&agent, "POST", &open_url(&o), cookie).call() {
        Ok(resp) => match resp.into_json::<serde_json::Value>() {
            Ok(v) => match v.get("sid").and_then(|s| s.as_str()) {
                Some(s) => s.to_string(),
                None => {
                    eprintln!("it-ai ssh: the device did not open a shell: {v}");
                    return 1;
                }
            },
            Err(e) => {
                eprintln!("it-ai ssh: bad open response: {e}");
                return 1;
            }
        },
        Err(e) => {
            eprintln!("it-ai ssh: could not reach {}: {e}", o.base);
            return 1;
        }
    };
    eprintln!("it-ai ssh: connected ({sid}). Ctrl-D or exit to quit.");

    let done = Arc::new(AtomicBool::new(false));
    let _raw = RawMode::enter();

    // stdin -> /shell/input
    {
        let (agent, o2, sid2, done2) = (agent.clone(), clone_opts(&o), sid.clone(), done.clone());
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut stdin = std::io::stdin();
            while !done2.load(Ordering::Relaxed) {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = req(&agent, "POST", &input_url(&o2, &sid2), o2.cookie.as_deref())
                            .send_bytes(&buf[..n]);
                    }
                }
            }
        });
    }

    // /shell/read -> stdout
    let mut from = 0usize;
    let mut stdout = std::io::stdout();
    let rc = loop {
        match req(&agent, "GET", &read_url(&o, &sid, from), cookie).call() {
            Ok(resp) => {
                let ended = resp.header("X-Shell-Ended") == Some("1");
                let mut bytes = Vec::new();
                if resp.into_reader().read_to_end(&mut bytes).is_ok() && !bytes.is_empty() {
                    let _ = stdout.write_all(&bytes);
                    let _ = stdout.flush();
                    from += bytes.len();
                }
                if ended {
                    break 0;
                }
            }
            Err(ureq::Error::Status(404, _)) => {
                eprintln!("\r\nit-ai ssh: session ended.");
                break 0;
            }
            Err(e) => {
                eprintln!("\r\nit-ai ssh: read error: {e}");
                break 1;
            }
        }
    };

    done.store(true, Ordering::Relaxed);
    let _ = req(&agent, "POST", &close_url(&o, &sid), cookie).call();
    rc
}

fn clone_opts(o: &Opts) -> Opts {
    Opts { base: o.base.clone(), target: o.target.clone(), cookie: o.cookie.clone() }
}

/// Puts the terminal into raw mode for the session and restores it on drop (Unix).
struct RawMode {
    #[cfg(unix)]
    prev: Option<libc::termios>,
}

impl RawMode {
    fn enter() -> RawMode {
        #[cfg(unix)]
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut t) == 0 {
                let prev = t;
                libc::cfmakeraw(&mut t);
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t);
                return RawMode { prev: Some(prev) };
            }
            return RawMode { prev: None };
        }
        #[cfg(not(unix))]
        RawMode {}
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(prev) = self.prev {
            unsafe {
                let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &prev);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn direct() -> Opts {
        Opts { base: "http://d:7616".into(), target: None, cookie: None }
    }
    fn hub() -> Opts {
        Opts { base: "https://hub".into(), target: Some("relay://abc".into()), cookie: Some("s=1".into()) }
    }

    #[test]
    fn device_direct_urls() {
        let o = direct();
        assert_eq!(open_url(&o), "http://d:7616/shell/open");
        assert_eq!(read_url(&o, "S1", 42), "http://d:7616/shell/read?sid=S1&from=42");
        assert_eq!(input_url(&o, "S1"), "http://d:7616/shell/input?sid=S1");
        assert_eq!(close_url(&o, "S1"), "http://d:7616/shell/close?sid=S1");
    }

    #[test]
    fn hub_urls_carry_the_encoded_target() {
        let o = hub();
        assert_eq!(open_url(&o), "https://hub/x/shell/open?target=relay%3A%2F%2Fabc");
        assert_eq!(read_url(&o, "S", 0), "https://hub/x/shell/read?target=relay%3A%2F%2Fabc&sid=S&from=0");
    }

    #[test]
    fn parse_modes_and_trims_slash() {
        let o = parse(&["http://d:7616/".into()]).unwrap();
        assert_eq!(o.base, "http://d:7616");
        assert!(o.target.is_none());
        let o = parse(&["--hub".into(), "https://h".into(), "--target".into(), "relay://x".into(), "--cookie".into(), "c=1".into()]).unwrap();
        assert_eq!(o.target.as_deref(), Some("relay://x"));
        assert_eq!(o.cookie.as_deref(), Some("c=1"));
        assert!(parse(&["--help".into()]).is_err());
        assert!(parse(&[]).is_err());
    }
}
