// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 Itay Glick

//! The developer-machine check (agent 3.47.0): what a software inventory misses.
//!
//! Editor extensions, developer tools installed under a home folder (nvm, uv, global
//! npm, pipx, cargo), things that start by themselves, SSH keys allowed to log in, and
//! scheduled jobs. Read-only, and it never runs a program it found: the agent is often
//! root or SYSTEM, and everything under a home folder belongs to someone else, so
//! versions come from the files the tools leave behind.
//!
//! What leaves the device: names, versions, paths, key fingerprints and comments, and
//! command lines with secret-looking parts replaced by `***`. Never a key, never the
//! contents of an `.env` file.
//!
//! Output: a `#dev` header, then one tab-separated row per item:
//! kind, name, version, user, source, path, detail, flag. A `note` row says what could
//! not be read, so an empty list is never mistaken for a clean one.
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;

#[cfg(any(target_os = "macos", test))]
mod macapps;
mod mask;
mod parse;
#[cfg(windows)]
mod win;

#[cfg(target_os = "macos")]
pub use macapps::packages as mac_packages;
use mask::mask;

pub const HEADER: &str = "#dev\tkind\tname\tversion\tuser\tsource\tpath\tdetail\tflag";
/// Largest file read, and most rows sent.
const MAX_FILE: u64 = 1024 * 1024;
const MAX_ROWS: usize = 4000;

#[derive(Default, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Row {
    kind: &'static str,
    name: String,
    version: String,
    user: String,
    source: String,
    path: String,
    detail: String,
    flag: String,
}

#[derive(Default)]
struct Out {
    rows: BTreeSet<Row>,
}

impl Out {
    fn add(&mut self, r: Row) {
        self.rows.insert(r);
    }
    fn note(&mut self, user: &str, path: &Path, why: &str) {
        self.add(Row { kind: "note", name: why.into(), user: user.into(), path: show(path), ..Row::default() });
    }
    fn text(&self) -> String {
        let mut s = String::from(HEADER);
        for r in self.rows.iter().take(MAX_ROWS) {
            s.push('\n');
            let cells = [r.kind, &r.name, &r.version, &r.user, &r.source, &r.path, &r.detail, &r.flag];
            s.push_str(&cells.map(clean).join("\t"));
        }
        if self.rows.len() > MAX_ROWS {
            s.push_str(&format!("\nnote\t{} more items not shown\t\t\t\t\t\t", self.rows.len() - MAX_ROWS));
        }
        s
    }
}

/// A cell on one line, without control characters, and not endless.
fn clean(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(400).collect();
    t.trim().to_string()
}

fn show(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// A regular file's text, up to MAX_FILE. A pipe or device is never opened (it would block).
fn read(p: &Path) -> std::io::Result<Vec<u8>> {
    if !std::fs::metadata(p)?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    let mut b = Vec::new();
    std::fs::File::open(p)?.take(MAX_FILE).read_to_end(&mut b)?;
    Ok(b)
}

fn read_text(p: &Path) -> Option<String> {
    read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn read_json(p: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&read(p).ok()?).ok()
}

/// Sorted entries of a folder; a refusal is noted, a missing folder is just empty.
fn list(o: &mut Out, user: &str, dir: &Path) -> Vec<PathBuf> {
    match std::fs::read_dir(dir) {
        Ok(d) => {
            let mut v: Vec<PathBuf> = d.flatten().map(|e| e.path()).collect();
            v.sort();
            v
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                o.note(user, dir, "not readable by the agent");
            }
            Vec::new()
        }
    }
}

fn base(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// One person's home folder.
struct Home {
    user: String,
    dir: PathBuf,
}

/// Homes on this device: accounts people use, root, and the agent's own.
fn homes() -> Vec<Home> {
    let mut v: Vec<Home> = Vec::new();
    #[cfg(target_os = "linux")]
    for (user, uid, dir) in read_text(Path::new("/etc/passwd")).map(|t| parse::passwd(&t)).unwrap_or_default() {
        if (uid == 0 || (1000..65534).contains(&uid)) && dir.is_dir() && dir != Path::new("/") {
            v.push(Home { user, dir });
        }
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let root = if cfg!(windows) { std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()) + "\\Users" } else { "/Users".into() };
        for d in std::fs::read_dir(root).into_iter().flatten().flatten() {
            let user = d.file_name().to_string_lossy().into_owned();
            let skip = ["Shared", "Public", "Default", "Default User", "All Users"].contains(&user.as_str()) || user.starts_with('.');
            // file_type does not follow links: "All Users" and friends are junctions.
            if !skip && d.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                v.push(Home { user, dir: d.path() });
            }
        }
        if cfg!(target_os = "macos") {
            v.push(Home { user: "root".into(), dir: "/var/root".into() });
        }
    }
    let own = PathBuf::from(crate::persistence::home());
    if own.is_dir() && !v.iter().any(|h| h.dir == own) {
        v.push(Home { user: base(&own), dir: own });
    }
    v
}

// ---- editor extensions ----

const EDITORS: &[(&str, &str)] = &[
    (".vscode", "VS Code"),
    (".vscode-insiders", "VS Code Insiders"),
    (".vscode-oss", "VSCodium"),
    (".vscode-server", "VS Code (remote)"),
    (".cursor", "Cursor"),
    (".cursor-server", "Cursor (remote)"),
    (".windsurf", "Windsurf"),
    (".windsurf-server", "Windsurf (remote)"),
    (".antigravity", "Antigravity"),
    (".trae", "Trae"),
];

fn extensions(o: &mut Out, h: &Home) {
    for (dir, editor) in EDITORS {
        let root = h.dir.join(dir).join("extensions");
        // Folders an update replaced stay on disk until the editor restarts.
        let gone = read_json(&root.join(".obsolete")).unwrap_or_default();
        for d in list(o, &h.user, &root) {
            let folder = base(&d);
            if gone.get(&folder).and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let Some(p) = read_json(&d.join("package.json")) else { continue };
            let s = |k: &str| p.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
            if s("name").is_empty() {
                continue;
            }
            let id = if s("publisher").is_empty() { s("name") } else { format!("{}.{}", s("publisher"), s("name")) };
            o.add(Row { kind: "extension", name: id, version: s("version"), user: h.user.clone(), source: editor.to_string(), path: show(&d), ..Row::default() });
        }
    }
}

// ---- developer tools ----

fn tool(o: &mut Out, user: &str, source: &str, name: &str, version: &str, path: &Path) {
    let detail = if version.is_empty() { "version not recorded" } else { "" };
    o.add(Row { kind: "tool", name: name.into(), version: version.into(), user: user.into(), source: source.into(), path: show(path), detail: detail.into(), ..Row::default() });
}

/// Global packages in a `node_modules` folder.
fn node_modules(o: &mut Out, user: &str, source: &str, dir: &Path) {
    for d in list(o, user, dir) {
        let n = base(&d);
        let pkgs = if n.starts_with('@') { list(o, user, &d) } else if n.starts_with('.') { Vec::new() } else { vec![d] };
        for p in pkgs {
            let Some(j) = read_json(&p.join("package.json")) else { continue };
            let s = |k: &str| j.get(k).and_then(|v| v.as_str()).unwrap_or_default();
            if !s("name").is_empty() {
                tool(o, user, source, s("name"), s("version"), &p);
            }
        }
    }
}

/// `<name>-<version>.dist-info` under a Python environment.
fn python_env(env: &Path, name: &str) -> String {
    let want = name.to_lowercase().replace(['-', '.'], "_");
    let mut libs = vec![env.join("Lib/site-packages")];
    libs.extend(std::fs::read_dir(env.join("lib")).into_iter().flatten().flatten().map(|d| d.path().join("site-packages")));
    libs.iter()
        .flat_map(|l| std::fs::read_dir(l).into_iter().flatten().flatten())
        .find_map(|e| {
            let f = e.file_name().to_string_lossy().into_owned();
            let (n, v) = f.strip_suffix(".dist-info")?.rsplit_once('-')?;
            (n.to_lowercase().replace(['-', '.'], "_") == want).then(|| v.to_string())
        })
        .unwrap_or_default()
}

fn tools(o: &mut Out, h: &Home) {
    let (u, d) = (h.user.as_str(), &h.dir);
    // nvm is a shell function: no package manager and no process list shows it.
    let nvm = d.join(".nvm");
    if let Some(t) = read_text(&nvm.join("nvm.sh")) {
        tool(o, u, "nvm", "nvm", &parse::nvm_version(&t), &nvm);
    }
    for v in list(o, u, &nvm.join("versions/node")) {
        tool(o, u, "nvm", "node", base(&v).trim_start_matches('v'), &v);
        node_modules(o, u, "npm (global)", &v.join("lib/node_modules"));
    }
    for (dir, src) in [
        (".npm-global/lib/node_modules", "npm (global)"),
        ("AppData/Roaming/npm/node_modules", "npm (global)"),
        (".bun/install/global/node_modules", "bun (global)"),
    ] {
        node_modules(o, u, src, &d.join(dir));
    }
    // uv's installer writes a receipt; a uv copied into place leaves none.
    let receipt = [".config/uv/uv-receipt.json", "AppData/Local/uv/uv-receipt.json"].iter().map(|p| d.join(p)).find(|p| p.is_file());
    let exe = [".local/bin/uv", ".local/bin/uv.exe", ".cargo/bin/uv"].iter().map(|p| d.join(p)).find(|p| p.is_file());
    if receipt.is_some() || exe.is_some() {
        let v = receipt.as_deref().and_then(read_json).and_then(|j| j.get("version")?.as_str().map(String::from)).unwrap_or_default();
        tool(o, u, "uv", "uv", &v, exe.as_deref().or(receipt.as_deref()).unwrap_or(d));
    }
    for (dir, src) in [
        (".local/share/uv/tools", "uv tool"),
        ("AppData/Roaming/uv/tools", "uv tool"),
        (".local/share/pipx/venvs", "pipx"),
        (".local/pipx/venvs", "pipx"),
        ("pipx/venvs", "pipx"),
    ] {
        for e in list(o, u, &d.join(dir)) {
            if e.is_dir() && !base(&e).starts_with('.') {
                tool(o, u, src, &base(&e), &python_env(&e, &base(&e)), &e);
            }
        }
    }
    let crates = d.join(".cargo/.crates.toml");
    for (n, v) in read_text(&crates).map(|t| parse::cargo_crates(&t)).unwrap_or_default() {
        tool(o, u, "cargo", &n, &v, &d.join(".cargo/bin"));
    }
}

// ---- SSH keys ----

fn ssh_keys(o: &mut Out, user: &str, file: &Path) {
    let b = match read(file) {
        Ok(b) => b,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                o.note(user, file, "not readable by the agent");
            }
            return;
        }
    };
    for l in String::from_utf8_lossy(&b).lines() {
        let Some(k) = parse::authorized_key(l) else { continue };
        let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(&k.blob) else { continue };
        let fp = base64::engine::general_purpose::STANDARD_NO_PAD.encode(it_ai_crypto::sha256(&blob));
        o.add(Row {
            kind: "ssh-key",
            name: if k.comment.is_empty() { "(no comment)".into() } else { k.comment },
            version: k.algo,
            user: user.into(),
            source: "authorized_keys".into(),
            path: show(file),
            detail: if k.options.is_empty() { format!("SHA256:{fp}") } else { format!("SHA256:{fp} options: {}", mask(&k.options)) },
            ..Row::default()
        });
    }
}

// ---- startup items and jobs ----

/// Why a person should look at this entry, or nothing. Hints, not verdicts.
fn flag(label: &str, cmd: &str, apple_here: bool) -> String {
    let c = cmd.to_lowercase().replace('\\', "/");
    let fetches = c.contains("curl ") || c.contains("wget ") || c.contains("invoke-webrequest") || c.contains("downloadstring") || c.contains("iwr ");
    let runs = ["| sh", "|sh", "| bash", "|bash", "| zsh", "iex", "invoke-expression", "$("].iter().any(|x| c.contains(x));
    let mut why = Vec::new();
    // Apple's own live under /System, so one here borrows the name.
    if apple_here && label.starts_with("com.apple.") {
        why.push("uses Apple's name outside /System");
    }
    if ["/tmp/", "/var/tmp/", "/dev/shm/", "/temp/", "/users/public/"].iter().any(|x| c.contains(x)) {
        why.push("runs from a temporary or shared folder");
    }
    if fetches && runs {
        why.push("downloads and runs code");
    }
    if c.contains("-encodedcommand") || c.contains(" -enc ") || c.contains("base64 -d") || c.contains("base64 --decode") {
        why.push("hides its command");
    }
    why.join("; ")
}

#[allow(clippy::too_many_arguments)]
fn runs(o: &mut Out, kind: &'static str, user: &str, source: &str, name: &str, when: &str, cmd: &str, path: &Path, apple: bool) {
    o.add(Row {
        kind,
        name: name.into(),
        version: when.into(),
        user: user.into(),
        source: source.into(),
        path: show(path),
        detail: mask(cmd),
        flag: flag(name, cmd, apple),
    });
}

#[cfg(any(target_os = "macos", test))]
fn launchd(o: &mut Out, user: &str, dir: &Path) {
    for f in list(o, user, dir) {
        if f.extension().is_none_or(|e| e != "plist") {
            continue;
        }
        match read(&f).ok().and_then(|b| parse::launchd(&b)) {
            Some(j) => runs(o, if j.when.is_empty() { "startup" } else { "job" }, user, "launchd", &j.label, &j.when, &j.cmd, &f, true),
            None => o.note(user, &f, "startup item could not be read"),
        }
    }
}

/// Unit files that live in `dir` itself. Links there point at a package's own units.
#[cfg(any(target_os = "linux", test))]
fn systemd(o: &mut Out, user: &str, dir: &Path) {
    for f in list(o, user, dir) {
        let n = base(&f);
        let timer = n.ends_with(".timer");
        if !(timer || n.ends_with(".service")) || !std::fs::symlink_metadata(&f).map(|m| m.is_file()).unwrap_or(false) {
            continue;
        }
        let t = read_text(&f).unwrap_or_default();
        let get = |k: &[&str]| parse::ini(&t, k).join("; ");
        if timer {
            let when = get(&["OnCalendar", "OnBootSec", "OnUnitActiveSec", "OnStartupSec", "OnActiveSec"]);
            runs(o, "job", user, "systemd timer", &n, &when, &get(&["Unit"]), &f, false);
        } else {
            runs(o, "startup", user, "systemd", &n, "", &get(&["ExecStartPre", "ExecStart", "ExecStartPost"]), &f, false);
        }
    }
}

#[cfg(unix)]
fn crontab(o: &mut Out, owner: Option<&str>, path: &Path, text: &str) {
    for j in parse::crontab(text, owner.is_none()) {
        let user = owner.map(String::from).unwrap_or(j.user);
        // A system table's file is named after what it is for; a person's holds many jobs.
        let name = match owner {
            None => base(path),
            Some(_) => j.cmd.split_whitespace().next().map(|p| base(Path::new(p))).unwrap_or_default(),
        };
        runs(o, "job", &user, "cron", &name, &j.when, &j.cmd, path, false);
    }
}

#[cfg(unix)]
fn cron(o: &mut Out) {
    if let Some(t) = read_text(Path::new("/etc/crontab")) {
        crontab(o, None, Path::new("/etc/crontab"), &t);
    }
    for f in list(o, "", Path::new("/etc/cron.d")) {
        if let Some(t) = read_text(&f) {
            crontab(o, None, &f, &t);
        }
    }
    let spool = if cfg!(target_os = "macos") { "/var/at/tabs" } else if Path::new("/var/spool/cron/crontabs").is_dir() { "/var/spool/cron/crontabs" } else { "/var/spool/cron" };
    let root = unsafe { libc::geteuid() } == 0;
    if root {
        for f in list(o, "", Path::new(spool)) {
            if let Some(t) = read_text(&f) {
                crontab(o, Some(&base(&f)), &f, &t);
            }
        }
    } else {
        // Without root only the agent's own table can be read.
        let me = base(Path::new(&crate::persistence::home()));
        if let Ok(c) = std::process::Command::new("/usr/bin/crontab").arg("-l").stdin(std::process::Stdio::null()).output() {
            crontab(o, Some(&me), &Path::new(spool).join(&me), &String::from_utf8_lossy(&c.stdout));
        }
        if Path::new(spool).is_dir() {
            o.note("", Path::new(spool), "other people's cron jobs need the agent to run as root");
        }
    }
}

#[cfg(target_os = "linux")]
fn autostart(o: &mut Out, user: &str, dir: &Path) {
    for f in list(o, user, dir) {
        if f.extension().is_some_and(|e| e == "desktop") {
            let t = read_text(&f).unwrap_or_default();
            if parse::ini(&t, &["Hidden"]).iter().any(|v| v == "true") {
                continue;
            }
            runs(o, "startup", user, "desktop autostart", &base(&f), "", &parse::ini(&t, &["Exec"]).join("; "), &f, false);
        }
    }
}

fn person(o: &mut Out, h: &Home) {
    if let Err(e) = std::fs::read_dir(&h.dir) {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            o.note(&h.user, &h.dir, "home folder not readable by the agent");
            return;
        }
    }
    extensions(o, h);
    tools(o, h);
    for f in ["authorized_keys", "authorized_keys2"] {
        ssh_keys(o, &h.user, &h.dir.join(".ssh").join(f));
    }
    #[cfg(target_os = "macos")]
    launchd(o, &h.user, &h.dir.join("Library/LaunchAgents"));
    #[cfg(target_os = "linux")]
    {
        systemd(o, &h.user, &h.dir.join(".config/systemd/user"));
        autostart(o, &h.user, &h.dir.join(".config/autostart"));
    }
    #[cfg(windows)]
    win::startup_folder(o, &h.user, &h.dir.join(r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
}

fn collect() -> String {
    let mut o = Out::default();
    for h in homes() {
        person(&mut o, &h);
    }
    #[cfg(unix)]
    {
        for d in ["/usr/local/lib/node_modules", "/usr/lib/node_modules", "/opt/homebrew/lib/node_modules"] {
            node_modules(&mut o, "", "npm (global)", Path::new(d));
        }
        cron(&mut o);
    }
    #[cfg(target_os = "macos")]
    for d in ["/Library/LaunchAgents", "/Library/LaunchDaemons"] {
        launchd(&mut o, "", Path::new(d));
    }
    #[cfg(target_os = "linux")]
    {
        systemd(&mut o, "", Path::new("/etc/systemd/system"));
        autostart(&mut o, "", Path::new("/etc/xdg/autostart"));
    }
    #[cfg(windows)]
    win::collect(&mut o);
    o.text()
}

/// The check, bounded: a home folder on a dead network drive must not hold up the
/// analysis loop, nor pile up a stuck thread every five minutes.
pub fn report() -> String {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUNNING: AtomicUsize = AtomicUsize::new(0);
    if RUNNING.fetch_add(1, Ordering::SeqCst) >= 3 {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        return "[error] earlier checks are still waiting on a slow disk".into();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(collect).unwrap_or_else(|_| "[error] the check failed".into());
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        let _ = tx.send(r);
    });
    rx.recv_timeout(std::time::Duration::from_secs(40)).unwrap_or_else(|_| "[error] timed out".into())
}

#[cfg(test)]
mod tests;
