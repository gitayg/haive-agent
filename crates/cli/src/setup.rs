// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

// `itai login <hub>`: keep the hub's address and the token in ~/.it-ai/itai.json (this user only), so
// that they need not be in the environment, and make this program the one that opens `itai://` links.
//
// A link names a device of the hub that was logged in to and nothing else, `itai://screen/hc-…`: any
// web page can hold one, so it never carries an address, an option or a command.
use std::path::PathBuf;

use it_ai_direct::Controller;

type R = Result<(), Box<dyn std::error::Error>>;

fn file() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_default().join(".it-ai").join("itai.json")
}

pub fn done(r: R) {
    std::process::exit(match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {}", crate::jobs::redact_token(&e.to_string()));
            1
        }
    })
}

/// What was not given comes from the login: all of it, so that one hub's token never goes to another.
pub fn fill(hub: &mut String, token: &mut String, owner: &mut String) {
    let saved = std::fs::read(file()).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).unwrap_or_default();
    let s = |k: &str| saved[k].as_str().unwrap_or("").to_string();
    if !s("hub").is_empty() && (hub.is_empty() || hub.trim_end_matches('/') == s("hub")) {
        *hub = s("hub");
        if token.is_empty() {
            *token = s("token");
            if owner.is_empty() {
                *owner = s("owner");
            }
        }
    }
    if hub.is_empty() {
        *hub = "http://localhost:8770".into();
    }
}

fn hub_address(s: &str) -> Result<String, String> {
    let u = reqwest::Url::parse(s.trim()).map_err(|_| format!("{s} is not an address: write it as https://hub.example.com"))?;
    let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if u.scheme() != "https" && !(u.scheme() == "http" && local) {
        return Err("the hub's address must begin with https://, as your token is sent there".into());
    }
    if u.query().is_some() || u.fragment().is_some() || !u.username().is_empty() {
        return Err("give the hub's address alone, without ? or #".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// Does not show what is typed, where the terminal can do that.
fn ask_token() -> std::io::Result<String> {
    use std::io::Write;
    eprint!("Token (from the hub's dashboard; it is not shown as you paste it): ");
    std::io::stderr().flush()?;
    let echo = echo_off();
    let mut s = String::new();
    let r = std::io::stdin().read_line(&mut s);
    echo();
    eprintln!();
    r.map(|_| s.trim().to_string())
}

#[cfg(unix)]
fn echo_off() -> impl FnOnce() {
    let old = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        (libc::tcgetattr(0, &mut t) == 0).then(|| {
            let old = t;
            t.c_lflag &= !libc::ECHO;
            libc::tcsetattr(0, libc::TCSANOW, &t);
            old
        })
    };
    move || {
        if let Some(t) = old {
            unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) };
        }
    }
}

#[cfg(windows)]
fn echo_off() -> impl FnOnce() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: u32) -> *mut std::ffi::c_void;
        fn GetConsoleMode(h: *mut std::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: *mut std::ffi::c_void, mode: u32) -> i32;
    }
    const STDIN: u32 = -10i32 as u32;
    const ECHO: u32 = 4;
    let mut mode = 0;
    let ok = unsafe { GetConsoleMode(GetStdHandle(STDIN), &mut mode) != 0 && SetConsoleMode(GetStdHandle(STDIN), mode & !ECHO) != 0 };
    move || {
        if ok {
            unsafe { SetConsoleMode(GetStdHandle(STDIN), mode) };
        }
    }
}

pub async fn login(hub: &str, token: &str, owner: &str, client: reqwest::Client) -> R {
    let hub = hub_address(hub)?;
    let token = if token.is_empty() { ask_token()? } else { token.to_string() };
    if token.is_empty() {
        return Err("no token was given".into());
    }
    // The hub answers a wrong token with an error, before anything is saved.
    let url = it_ai_direct::hc1::hub_url(&hub, "cli", None)?;
    let ctl = Controller::new(url, token.clone(), owner.to_string(), client);
    let r = ctl.client().get(ctl.hub_url("agents", "")).send().await.map_err(|e| e.without_url().to_string())?;
    let st = r.status();
    let v: serde_json::Value = r.json().await.unwrap_or_default();
    let Some(l) = v["agents"].as_array().filter(|_| st.is_success()) else {
        return Err(format!("{hub} did not accept it: {}", v["error"].as_str().map(String::from).unwrap_or_else(|| format!("HTTP {}", st.as_u16()))).into());
    };
    save(&serde_json::json!({"hub": hub, "token": token, "owner": owner}))?;
    println!("Logged in to {hub}: {} device{}.", l.len(), if l.len() == 1 { "" } else { "s" });
    match link(true) {
        Ok(()) => println!("The dashboard's \"Open in itai\" now opens this program."),
        Err(e) => println!("\"Open in itai\" in the dashboard could not be set up: {e}. itai screen <device> works without it."),
    }
    Ok(())
}

fn save(v: &serde_json::Value) -> std::io::Result<()> {
    use std::io::Write;
    let p = file();
    std::fs::create_dir_all(p.parent().unwrap())?;
    // A new file, so that an old one's permissions do not stay.
    let _ = std::fs::remove_file(&p);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(&p)?.write_all(v.to_string().as_bytes())
}

pub fn logout() -> R {
    match std::fs::remove_file(file()) {
        Ok(()) => println!("Logged out."),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("You were not logged in."),
        Err(e) => return Err(format!("{}: {e}", file().display()).into()),
    }
    link(false).map_err(|e| format!("itai:// links still open this program: {e}").into())
}

fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    let o = std::process::Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if o.status.success() {
        return Ok(());
    }
    Err(format!("{cmd}: {}", String::from_utf8_lossy(&o.stderr).trim()))
}

fn me() -> Result<String, String> {
    let p = std::env::current_exe().and_then(|p| p.canonicalize()).map_err(|e| e.to_string())?;
    let p = p.to_str().ok_or("this program's path is not text")?.trim_start_matches(r"\\?\").to_string();
    // It is written into another program's file: nothing there may end the quotes.
    if p.contains(['"', '\'', '\\', '`', '$', '%', '\n']) && !cfg!(windows) || p.contains(['"', '\n', '%']) {
        return Err(format!("move this program to a folder with a plain name ({p})"));
    }
    Ok(p)
}

/// Make this program the one that opens `itai://` links for this user, or no longer.
#[cfg(windows)]
fn link(on: bool) -> Result<(), String> {
    const KEY: &str = r"HKCU\Software\Classes\itai";
    if !on {
        return if run("reg", &["query", KEY]).is_ok() { run("reg", &["delete", KEY, "/f"]) } else { Ok(()) };
    }
    let cmd = format!("\"{}\" open \"%1\"", me()?);
    run("reg", &["add", KEY, "/ve", "/d", "URL:itai live screen", "/f"])?;
    run("reg", &["add", KEY, "/v", "URL Protocol", "/d", "", "/f"])?;
    run("reg", &["add", &format!(r"{KEY}\shell\open\command"), "/ve", "/d", &cmd, "/f"])
}

/// macOS gives a link to an application only, so there is a small one that hands it on.
#[cfg(target_os = "macos")]
fn link(on: bool) -> Result<(), String> {
    const REGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
    let app = PathBuf::from(std::env::var_os("HOME").ok_or("no HOME")?).join("Applications").join("itai link.app");
    let path = app.to_str().ok_or("the home folder's path is not text")?;
    if app.exists() {
        let _ = run(REGISTER, &["-u", path]);
        std::fs::remove_dir_all(&app).map_err(|e| format!("{path}: {e}"))?;
    }
    if !on {
        return Ok(());
    }
    std::fs::create_dir_all(app.parent().unwrap()).map_err(|e| e.to_string())?;
    let script = format!("on open location u\n do shell script \"'{}' open \" & quoted form of u & \" >/dev/null 2>&1 &\"\nend open location", me()?);
    run("osacompile", &["-o", path, "-e", &script])?;
    let plist = format!("{path}/Contents/Info.plist");
    let urls = r#"[{"CFBundleURLName":"itai live screen","CFBundleURLSchemes":["itai"]}]"#;
    run("plutil", &["-insert", "CFBundleURLTypes", "-json", urls, &plist])?;
    run("plutil", &["-replace", "CFBundleIdentifier", "-string", "dev.moorai.itai-link", &plist])?;
    run("plutil", &["-replace", "LSUIElement", "-bool", "true", &plist])?;
    // What was signed has changed.
    run("codesign", &["--force", "--sign", "-", path])?;
    run(REGISTER, &["-f", path])
}

#[cfg(not(any(windows, target_os = "macos")))]
fn link(on: bool) -> Result<(), String> {
    let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share"))).ok_or("no HOME")?;
    let (dir, name) = (data.join("applications"), "itai-link.desktop");
    let f = dir.join(name);
    if !on {
        return match std::fs::remove_file(&f) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("{}: {e}", f.display())),
            _ => Ok(()),
        };
    }
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let text = format!("[Desktop Entry]\nType=Application\nName=itai live screen\nExec={} open %u\nNoDisplay=true\nTerminal=false\nMimeType=x-scheme-handler/itai;\n", exec(&me()?));
    std::fs::write(&f, text).map_err(|e| format!("{}: {e}", f.display()))?;
    run("xdg-mime", &["default", name, "x-scheme-handler/itai"])
}

/// The program as a .desktop file has it: in quotes only where it needs them, as xdg-open alone (without
/// a desktop's own opener) does not take them.
#[cfg(not(any(windows, target_os = "macos")))]
fn exec(p: &str) -> String {
    if p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b)) { p.into() } else { format!("\"{p}\"") }
}

/// The device a link names: `itai://screen/hc-…`, as the hub writes it.
fn device_of(link: &str) -> Option<String> {
    // A browser may add a slash.
    let id = link.strip_prefix("itai://screen/")?.trim_end_matches('/');
    (id.starts_with("hc-") && (4..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then(|| id.to_string())
}

pub async fn open(ctl: &Controller, link: &str) -> R {
    let id = device_of(link).ok_or("this is not a link that itai opens")?;
    let target = format!("relay://{id}");
    let l = ctl.agents().await;
    let name = l.as_ref().ok().and_then(|l| l.iter().find(|a| a.target() == target)).map(|a| a.name.clone()).unwrap_or(id);
    // `resolve` also keeps the list, by which a strict device is known.
    let _ = ctl.resolve(&name).await;
    crate::live::run(ctl, &target, &name, &crate::live::Opts { port: 0, open: true, view_only: false, page_first: true }).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_names_a_device_and_nothing_else() {
        assert_eq!(device_of("itai://screen/hc-b0feb99b").as_deref(), Some("hc-b0feb99b"));
        assert_eq!(device_of("itai://screen/hc-b0feb99b/").as_deref(), Some("hc-b0feb99b"));
        for l in ["itai://screen/", "itai://screen/hc-", "itai://screen/--hub=x", "itai://screen/hc-a?hub=x", "itai://screen/hc-a/../b", "itai://exec/hc-a", "itai://screen/hc-a%20b", "https://x/hc-a", "itai://screen/hc-a\" & calc"] {
            assert_eq!(device_of(l), None, "{l}");
        }
    }

    #[test]
    fn the_token_goes_over_https_only() {
        assert_eq!(hub_address("https://hub.example.com/").unwrap(), "https://hub.example.com");
        assert_eq!(hub_address("https://hub.example.com/launch/x/").unwrap(), "https://hub.example.com/launch/x");
        assert!(hub_address("http://localhost:8770").is_ok());
        for a in ["http://hub.example.com", "hub.example.com", "https://a:b@hub.example.com", "https://hub.example.com/?mtok=1", "file:///etc"] {
            assert!(hub_address(a).is_err(), "{a}");
        }
    }
}
